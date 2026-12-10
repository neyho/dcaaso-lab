(ns lab.bench
  "Latency of the lab components: sign-in (authorization code + PKCE, client
   credentials), access decisions (in-process and POST /decide), gateway
   overhead against calling the service directly at several concurrencies,
   and anomaly scoring per event. Everything runs in one JVM on loopback; the
   load generator is the JDK HttpClient (HTTP/1.1, keep-alive), so it shares
   the CPU with the components it measures. Writes runs/<id>/bench.edn and
   bench.md."
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.java.shell :as shell]
   [clojure.pprint :as pp]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.anomaly :as anomaly]
   [lab.cast :as cast]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.features :as features]
   [lab.forest :as forest]
   [lab.gateway :as gateway]
   [lab.geo :as geo]
   [lab.idp :as idp]
   [lab.meta-security :as ms]
   [lab.run :as run]
   [lab.service :as service]
   [lab.sim :as sim]
   [lab.system :as system]
   [ring.util.codec :as codec])
  (:import
   (java.net URI)
   (java.net.http HttpClient HttpClient$Redirect HttpClient$Version HttpRequest HttpRequest$BodyPublishers
                  HttpResponse HttpResponse$BodyHandlers)
   (java.time Duration Instant)
   (java.util Base64 UUID)
   (java.util.concurrent.atomic AtomicLong)))

(def defaults
  "Requests per cell (:n), warm-up requests per cell (discarded), concurrency
   levels, the delays of the test service in the part that measures the gateway against a service that does some
   work, the API resource of the decision and gateway parts, and the port of the second gateway (engine in-process)."
  {:n {:warmup 100 :pkce 300 :client-credentials 1000 :decision 10000 :decide-http 2000 :gateway 3000 :scoring-passes 5}
   :concurrency {:auth [1 8] :decision [1 8] :decide-http [1 8 32] :gateway [1 8 32 64]}
   :service-delay-ms [5 20]
   :resource "/api/me"
   :gateway-inproc-port 8106})

;; --- load generator

(def client
  (delay (-> (HttpClient/newBuilder)
             (.version HttpClient$Version/HTTP_1_1)
             (.followRedirects HttpClient$Redirect/NEVER)
             (.connectTimeout (Duration/ofSeconds 5))
             .build)))

(defn send!
  "{:status :body :location} of one request {:method :url :headers :form :json}."
  [{:keys [method url headers form json]}]
  (let [body (cond form (codec/form-encode form) json (json/write-value-as-string json))
        b (.timeout (HttpRequest/newBuilder (URI/create url)) (Duration/ofSeconds 30))]
    (doseq [[k v] (cond-> headers
                    form (assoc "Content-Type" "application/x-www-form-urlencoded")
                    json (assoc "Content-Type" "application/json"))]
      (.header b k v))
    (.method b (str/upper-case (name (or method :get)))
             (if body (HttpRequest$BodyPublishers/ofString body) (HttpRequest$BodyPublishers/noBody)))
    (let [^HttpResponse r (.send ^HttpClient @client (.build b) (HttpResponse$BodyHandlers/ofString))]
      {:status (.statusCode r) :body (.body r) :location (.orElse (.firstValue (.headers r) "location") nil)})))

(defn ms-since [t0] (/ (- (System/nanoTime) t0) 1e6))

(defn stats
  "n, mean, nearest-rank median/p95/p99 and max of `xs`."
  [xs]
  (when (seq xs)
    {:n (count xs)
     :mean (/ (reduce + 0.0 xs) (count xs))
     :median (anomaly/quantile xs 0.5)
     :p95 (anomaly/quantile xs 0.95)
     :p99 (anomaly/quantile xs 0.99)
     :max (reduce max xs)}))

(defn load!
  "Calls (f i) for i below `n` from `c` threads, timing each call in ms. f
   returns an outcome, or {:outcome :steps {step ms}}. Summary
   {:n :concurrency :wall-s :rps :outcomes :ms (:steps)}."
  [n c f]
  (let [next-i (AtomicLong.)
        lat (double-array n)
        out (object-array n)
        work #(loop []
                (let [i (.getAndIncrement next-i)]
                  (when (< i n)
                    (let [t0 (System/nanoTime)
                          o (try (f i) (catch Exception e (str "error " (.getName (class e)))))]
                      (aset lat i (ms-since t0))
                      (aset out i o)
                      (recur)))))
        t0 (System/nanoTime)
        threads (mapv (fn [_] (future (work))) (range c))]
    (doseq [t threads] @t)
    (let [wall (/ (- (System/nanoTime) t0) 1e9)
          steps (keep #(when (map? %) (:steps %)) out)]
      (cond-> {:n n :concurrency c :wall-s wall :rps (/ n wall)
               :outcomes (into (sorted-map) (frequencies (map #(str (if (map? %) (:outcome %) %)) out)))
               :ms (stats (vec lat))}
        (seq steps) (assoc :steps (into {} (for [k (keys (first steps))] [k (stats (keep k steps))])))))))

(defn measure!
  "`load!` after `warmup` discarded calls at the same concurrency."
  [warmup n c f]
  (when (pos? warmup) (load! warmup c f))
  (assoc (load! n c f) :warmup warmup))

(defn in-us
  "Summary with its :ms latencies as :us."
  [r]
  (-> r
      (assoc :us (into {} (for [[k v] (:ms r)] [k (if (= k :n) v (* 1000.0 v))])))
      (dissoc :ms)))

;; --- requests

(defn headers-of [{:keys [ip user-agent]}] {"X-Forwarded-For" ip "User-Agent" user-agent})

(defn pkce!
  "Authorization code + PKCE sign-in of person `p` at `idp-url`, timed per
   step: {:outcome :steps {:authorize :login :token} :token}."
  [idp-url {:keys [id password] :as p}]
  (let [verifier (idp/random-token)
        step (fn [req]
               (let [t0 (System/nanoTime)
                     r (send! (update req :headers merge (headers-of p)))]
                 [r (ms-since t0)]))
        [a ta] (step {:url (str idp-url "/oauth/authorize?"
                                (codec/form-encode {"response_type" "code" "client_id" (:id cast/web-client)
                                                    "redirect_uri" cast/redirect-uri "scope" "openid"
                                                    "state" (idp/random-token 8) "nonce" (idp/random-token 8)
                                                    "code_challenge" (idp/s256 verifier) "code_challenge_method" "S256"}))})
        [l tl] (step {:method :post :url (str idp-url "/oauth/login") :headers {"Accept" "application/json"}
                      :form {"txn" (str (get (sim/query-of (:location a)) "txn")) "username" id "password" password}})
        [t tt] (step {:method :post :url (str idp-url "/oauth/token")
                      :form {"grant_type" "authorization_code" "client_id" (:id cast/web-client)
                             "code" (str (get (sim/query-of (:redirect (sim/body l))) "code"))
                             "redirect_uri" cast/redirect-uri "code_verifier" verifier}})
        token (:access_token (sim/body t))]
    {:outcome (if token "token" (str "failed " (:status a) "/" (:status l) "/" (:status t)))
     :steps {:authorize ta :login tl :token tt}
     :token token}))

(defn client-credentials!
  "Status of a client_credentials token request of machine `m`: HTTP Basic
   when `basic?`, else client_secret_post."
  [idp-url {:keys [id] :as m} basic?]
  (let [secret (cast/secret id)]
    (:status (send! {:method :post :url (str idp-url "/oauth/token")
                     :headers (cond-> (headers-of m)
                                basic? (assoc "Authorization" (str "Basic " (.encodeToString (Base64/getEncoder) (.getBytes (str id ":" secret) "UTF-8")))))
                     :form (cond-> {"grant_type" "client_credentials"}
                             (not basic?) (assoc "client_id" id "client_secret" secret))}))))

(defn context-of
  "Decision context of person `p` calling `resource`, as the gateway builds it."
  [{:keys [ip user-agent]} resource ts]
  (merge {:ts ts :request_id (str (UUID/randomUUID)) :ip ip :user_agent user-agent :device (ctx/device user-agent)
          :resource resource :method "GET"}
         (geo/locate ip)))

;; --- parts

(defn auth-part
  [urls {:keys [n concurrency]} people]
  (let [w (:warmup n)
        idp-url (:idp urls)]
    {:pkce (vec (for [c (:auth concurrency)]
                  (measure! w (:pkce n) c #(dissoc (pkce! idp-url (nth people (mod % (count people)))) :token))))
     :client-credentials (vec (for [c (:auth concurrency)]
                                (measure! w (:client-credentials n) c
                                          #(client-credentials! idp-url (nth cast/machines (mod % 2)) (even? (quot % 2))))))}))

(defn decision-part
  "In-process: token verification alone, the pure decision alone, and
   `engine/decision` (verify + decide + engine.decision log); then POST /decide."
  [{:keys [engine urls]} {:keys [n concurrency resource]} users]
  (let [w (:warmup n)
        k (count users)
        ts (str (Instant/now))
        token #(:token (nth users (mod % k)))
        ctxs (mapv #(context-of (:person %) resource ts) users)
        claims (mapv #(engine/verify engine (:token %)) users)
        rules @(:rules engine)]
    {:in-process
     (into [(assoc (in-us (measure! w (:decision n) 1 #(do (engine/verify engine (token %)) "verified")))
                   :what "verify token (RS256, cached JWKS)")
            (assoc (in-us (measure! w (:decision n) 1 #(:decision (engine/decide rules (claims (mod % k)) (ctxs (mod % k))))))
                   :what "decide (pure: access + context profile)")]
           (for [c (:decision concurrency)]
             (assoc (in-us (measure! w (:decision n) c #(:decision (engine/decision engine (token %) (ctxs (mod % k))))))
                    :what "decision (verify + decide + event log)")))
     :http
     (vec (for [c (:decide-http concurrency)]
            (assoc (measure! w (:decide-http n) c
                             #(let [{:keys [status body]} (send! {:method :post :url (str (:engine urls) "/decide")
                                                                  :json {:token (token %) :context (ctxs (mod % k))}})]
                                (str status " " (:decision (sim/body {:body body})))))
                   :what "POST /decide")))}))

(defn gateway-part
  "The same GET `resource` of signed-in people sent to the service directly and
   through each gateway, concurrency levels interleaved by target."
  [urls inproc-url {:keys [n concurrency resource]} users]
  (let [k (count users)
        req (fn [base i]
              (let [{:keys [person token]} (nth users (mod i k))]
                {:url (str base resource)
                 :headers (merge (headers-of person) {"Authorization" (str "Bearer " token) "X-Entity-Id" (:id person)})}))
        targets [["service direct" (:service urls)]
                 ["gateway, engine in-process" inproc-url]
                 ["gateway, engine over HTTP" (:gateway urls)]]]
    (vec (for [c (:gateway concurrency)
               [target base] targets]
           (do (events/clear!)
               (assoc (measure! (:warmup n) (:gateway n) c #(:status (send! (req base %)))) :target target))))))

(defn gateway-delay-part
  "The overhead of the gateway (engine over HTTP) against a test service that takes `delay` ms to answer, for each
   of :service-delay-ms; a service and a gateway are started for each, on ports from `port`, and stopped."
  [{:keys [engine-url idp-url]} dir port {:keys [n concurrency resource service-delay-ms]} users]
  (let [k (count users)
        req (fn [base j]
              (let [{:keys [person token]} (nth users (mod j k))]
                {:url (str base resource)
                 :headers (merge (headers-of person) {"Authorization" (str "Bearer " token) "X-Entity-Id" (:id person)})}))]
    (vec (mapcat
          (fn [[i delay]]
            (let [svc-port (+ port (* 2 i))
                  svc (service/start! {:port svc-port :delay-ms delay})
                  log (ms/open-log (io/file dir (str "decisions-delay-" delay ".ndjson")))
                  gw (gateway/start! {:port (inc svc-port) :upstream (system/base svc-port) :engine-url engine-url
                                      :jwks-url (str idp-url "/jwks.json") :issuer idp-url :decision-log log})]
              (try
                (vec (for [c (:gateway concurrency)
                           [target base] [["service direct" (system/base svc-port)]
                                          ["gateway, engine over HTTP" (system/base (inc svc-port))]]]
                       (do (events/clear!)
                           (assoc (measure! (:warmup n) (:gateway n) c #(:status (send! (req base %))))
                                  :target target :service-delay-ms delay))))
                (finally ((:stop gw)) ((:stop svc)) (ms/close-log log)))))
          (map-indexed vector service-delay-ms)))))

(defn test-start
  "Test-day start of the run that wrote `events-file`, from its results.edn."
  [events-file]
  (let [f (io/file (.getParentFile (io/file events-file)) "results.edn")]
    (when (.exists f) (:test-start (edn/read-string (slurp f))))))

(defn detector-part
  "Feature extraction (one streaming pass, best of 3), forest scoring and
   scoring with contributions per event; trained on the events before `until`
   (all when nil), timed on the events from it. Events of the external IdP
   are left out, as in lab.run."
  [evs until {:keys [n]}]
  (let [evs (vec (remove #(= "external-idp" (:component %)) evs))
        pass (fn [] (let [t0 (System/nanoTime) rows (features/rows evs)] [rows (ms-since t0)]))
        passes (vec (repeatedly 3 pass))
        rows (ffirst passes)
        feature-ms (reduce min (map second passes))
        t0 (System/nanoTime)
        model (anomaly/train evs (cond-> {} until (assoc :until until)))
        train-ms (ms-since t0)
        scored (if until (filterv #(>= (:t %) (features/millis until)) rows) rows)
        k (count scored)
        m (* k (:scoring-passes n))
        row #(nth scored (mod % k))]
    {:events (count evs)
     :rows (count rows)
     :train-rows (:rows model)
     :scored-rows k
     :until until
     :trees (count (get-in model [:forest :trees]))
     :sample (get-in model [:forest :sample])
     :train-ms train-ms
     :features {:pass-ms feature-ms :us-per-row (/ (* 1000.0 feature-ms) (count rows))}
     :score (in-us (measure! k m 1 #(do (forest/score (:forest model) (:x (row %))) "scored")))
     :explain (in-us (measure! k m 1 #(do (anomaly/score model (row %)) "explained")))}))

;; --- machine and report

(defn sh [& args]
  (try (let [{:keys [exit out]} (apply shell/sh args)] (when (zero? exit) (str/trim out))) (catch Exception _ nil)))

(defn machine []
  (let [rt (Runtime/getRuntime)]
    {:cpu (sh "sysctl" "-n" "machdep.cpu.brand_string")
     :cores (.availableProcessors rt)
     :memory-gb (some-> (sh "sysctl" "-n" "hw.memsize") parse-long (quot (* 1024 1024 1024)))
     :max-heap-mb (quot (.maxMemory rt) (* 1024 1024))
     :os (str/join " " (map #(System/getProperty %) ["os.name" "os.version" "os.arch"]))
     :rosetta (= "1" (sh "sysctl" "-n" "sysctl.proc_translated"))
     :load-avg (sh "sysctl" "-n" "vm.loadavg")
     :java (str (System/getProperty "java.vm.name") " " (System/getProperty "java.runtime.version")
                " (" (System/getProperty "java.vm.vendor") ")")
     :clojure (clojure-version)}))

(defn lat-row
  [label {:keys [n concurrency rps outcomes] :as r} unit]
  (let [{:keys [median p95 p99 max]} (r unit)]
    [label concurrency n (run/f3 median) (run/f3 p95) (run/f3 p99) (run/f3 max) (format "%.0f" (double rps))
     (str/join ", " (for [[o c] outcomes] (str o " ×" c)))]))

(def lat-header ["what" "conc." "N" "median" "p95" "p99" "max" "req/s" "outcomes"])

(defn by-conc [rs target] (into {} (for [r rs :when (= target (:target r))] [(:concurrency r) r])))

(defn report
  [{:keys [id machine setup auth decision gateway gateway-delay detector wall-s]}]
  (let [direct (by-conc gateway "service direct")]
    (str
     "# DCAASO A1 lab bench `" id "`\n\n"
     "Machine: " (:cpu machine) ", " (:cores machine) " cores, " (:memory-gb machine) " GB; " (:java machine)
     "; " (:os machine)
     (when (:rosetta machine) " (an x86_64 JVM translated by Rosetta 2 on Apple silicon, so absolute times are higher than on a native JVM)")
     "; max heap " (:max-heap-mb machine) " MB"
     (when-let [l (:load-avg machine)] (str "; load average at start " l " (other processes on the machine)"))
     ". Wall clock " (format "%.1f" (double wall-s)) " s.\n\n"
     "Setup: all lab components and the load generator in one JVM on loopback (lab.system on ports "
     (str/join ", " (for [[k v] (:ports setup)] (str (name k) " " v)))
     "). Load generator: " (:client setup) "; each of `conc.` threads sends its next request when the previous one returns "
     "(closed loop), latency measured at the client. " (:server setup) ". Event log: " (:event-log setup) (when (:decision-log setup) (str ". Decision log: " (:decision-log setup)))
     ". bcrypt cost " (:bcrypt-cost setup) ". Each cell: " (get-in setup [:n :warmup])
     " warm-up requests at the same concurrency (discarded), then N measured. Nearest-rank percentiles.\n\n"
     "## Authentication (lab IdP, ms)\n\n"
     (run/md-table lat-header
                   (concat (for [r (:pkce auth)] (lat-row "PKCE full flow (authorize + login + token)" r :ms))
                           (for [r (:pkce auth) [step label] [[:authorize "· GET /oauth/authorize"]
                                                              [:login "· POST /oauth/login (bcrypt)"]
                                                              [:token "· POST /oauth/token (code + verifier)"]]]
                             (lat-row label (assoc r :step (get-in r [:steps step])) :step))
                           (for [r (:client-credentials auth)] (lat-row "client_credentials (Basic / post alternating)" r :ms))))
     "\n\nStep rows: the same flows, per step (req/s and outcomes are of the whole flow).\n\n"
     "## Decision (lab.engine)\n\n"
     "In-process (µs):\n\n"
     (run/md-table lat-header (for [r (:in-process decision)] (lat-row (:what r) r :us)))
     "\n\nOver HTTP (ms):\n\n"
     (run/md-table lat-header (for [r (:http decision)] (lat-row (:what r) r :ms)))
     "\n\n## Gateway overhead (GET " (:resource setup) ", ms)\n\n"
     (run/md-table (conj lat-header "overhead median / p95 vs direct")
                   (for [r gateway
                         :let [d (direct (:concurrency r))]]
                     (conj (lat-row (:target r) r :ms)
                           (if (= "service direct" (:target r))
                             "—"
                             (str (run/f3 (- (get-in r [:ms :median]) (get-in d [:ms :median]))) " / "
                                  (run/f3 (- (get-in r [:ms :p95]) (get-in d [:ms :p95]))))))))
     "\n\n## Gateway overhead against a service that takes time to answer (GET " (:resource setup) ", ms)\n\n"
     "The same measurement with a test service that waits " (str/join " and " (map str (distinct (map :service-delay-ms gateway-delay)))) " ms before it answers, "
     "to put the overhead next to the time a service takes to do some work. Overhead % is the median overhead over the median of the service called directly.\n\n"
     (run/md-table (conj lat-header "overhead median / p95 vs direct" "overhead %")
                   (for [r gateway-delay
                         :let [d (first (filter #(and (= "service direct" (:target %)) (= (:concurrency r) (:concurrency %))
                                                      (= (:service-delay-ms r) (:service-delay-ms %))) gateway-delay))]]
                     (conj (lat-row (str (:target r) ", service " (:service-delay-ms r) " ms") r :ms)
                           (if (= "service direct" (:target r))
                             "—"
                             (str (run/f3 (- (get-in r [:ms :median]) (get-in d [:ms :median]))) " / "
                                  (run/f3 (- (get-in r [:ms :p95]) (get-in d [:ms :p95])))))
                           (if (= "service direct" (:target r))
                             "—"
                             (format "%.1f %%" (* 100.0 (/ (- (get-in r [:ms :median]) (get-in d [:ms :median])) (get-in d [:ms :median]))))))))
     "\n\n## Detector (lab.anomaly, µs per event)\n\n"
     (if-not detector
       "Not measured (no events).\n"
       (str "Events: " (:source detector) " (" (:events detector) " events, " (:rows detector) " scorable rows). "
            "Isolation Forest " (:trees detector) " trees, sample " (:sample detector) ", trained on " (:train-rows detector)
            " rows" (when (:until detector) (str " before " (:until detector) " (the run's simulated calendar)")) " in " (format "%.0f" (double (:train-ms detector)))
            " ms; timed on " (:scored-rows detector) " rows × " (get-in setup [:n :scoring-passes]) " passes.\n\n"
            (run/md-table ["what" "N" "median" "p95" "p99" "max" "mean"]
                          (concat
                           [["features (streaming, all rows, best of 3 passes)" (:rows detector) "" "" "" ""
                             (run/f3 (get-in detector [:features :us-per-row]))]]
                           (for [[k label] [[:score "score: forest risk"] [:explain "score + contributions (explanation)"]]
                                 :let [{:keys [n median p95 p99 max mean]} (get-in detector [k :us])]]
                             [label n (run/f3 median) (run/f3 p95) (run/f3 p99) (run/f3 max) (run/f3 mean)])))
            "\n"))
     "\n## Reading these numbers\n\n"
     "- One machine, one JVM: the load generator, five HTTP servers and the event log compete for the same cores, "
     "so latencies at high concurrency include client-side queueing. They show the relative cost of each step, not production capacity.\n"
     "- Max (and in-process p99) values include garbage-collection pauses and JIT compilation; median and p95 are the stable figures.\n"
     "- Sign-in latency is dominated by the bcrypt password check (cost " (:bcrypt-cost setup) ").\n"
     "- Gateway overhead = through-gateway minus direct, at the same concurrency: token verification, the decision, "
     "one extra hop to the service, and with the engine over HTTP a second hop.\n"
     "- Initial rules (version " (:rules-version setup) "): every measured decision is ALLOW for a signed-in person "
     "from a Croatian site, so every gateway request is forwarded.\n")))

;; --- run

(defn bench!
  "Starts lab.system (:ports as in lab.run) and a second gateway that asks the
   engine in-process (port :gateway-inproc-port), measures, stops, and writes
   runs/<id>/bench.edn and bench.md. :events-file (an earlier run's
   events.ndjson) feeds the detector part; without it the bench's own sign-in
   traffic does. :n and :concurrency override `defaults`. Returns the results."
  [{:keys [id ports runs-dir events-file] :as opts}]
  {:pre [(string? id)]}
  (let [{:keys [n concurrency resource gateway-inproc-port service-delay-ms]} (merge-with #(if (map? %1) (merge %1 %2) %2) defaults
                                                                         (select-keys opts (keys defaults)))
        params {:n n :concurrency concurrency :resource resource}
        dir (io/file (or runs-dir (config/get-in-config :runs-dir)) id)
        t0 (System/nanoTime)
        _ (doseq [f ["decisions.ndjson" "decisions-inproc.ndjson"]] (io/delete-file (io/file dir f) true))
        log (ms/open-log (io/file dir "decisions.ndjson"))
        log-inproc (ms/open-log (io/file dir "decisions-inproc.ndjson"))
        sys (system/start! {:ports ports :decision-log log})
        inproc (gateway/start! {:port gateway-inproc-port :upstream (get-in sys [:urls :service]) :engine (:engine sys)
                                :decision-log log-inproc})
        inproc-url (system/base gateway-inproc-port)
        people (cast/people)]
    (try
      (events/clear!)
      (let [users (vec (for [p people :let [{:keys [token]} (pkce! (get-in sys [:urls :idp]) p)]]
                         (do (assert token (str "no token for " (:id p))) {:person p :token token})))
            auth (auth-part (:urls sys) params people)
            own-evs (events/events)
            _ (events/clear!)
            decision (decision-part sys params users)
            _ (events/clear!)
            gw (gateway-part (:urls sys) inproc-url params users)
            _ (events/clear!)
            gw-delay (gateway-delay-part {:engine-url (get-in sys [:urls :engine]) :idp-url (get-in sys [:urls :idp])} dir
                                         (+ gateway-inproc-port 10) (assoc params :service-delay-ms service-delay-ms) users)
            _ (events/clear!)
            file? (and events-file (.exists (io/file events-file)))
            detector (some-> (detector-part (if file? (events/read-file events-file) own-evs)
                                            (when file? (test-start events-file))
                                            params)
                             (assoc :source (if file? (str events-file) "this bench's sign-in traffic")))
            r {:id id
               :created (str (Instant/now))
               :machine (machine)
               :setup (merge params
                             {:ports (assoc (:ports sys) :gateway-inproc gateway-inproc-port)
                              :client "JDK java.net.http.HttpClient, HTTP/1.1, keep-alive, no redirects"
                              :server "http-kit 2.8.0 servers (JDK 21: one virtual thread per request)"
                              :event-log (if (:file @events/state) "in memory and NDJSON file" "in memory only (no file)")
                              :decision-log "gateway decisions: hash-chained NDJSON file, written before the request is forwarded (lab.meta-security)"
                              :bcrypt-cost idp/work-factor
                              :rules-version (:version @(get-in sys [:engine :rules]))
                              :people (count users)})
               :auth auth
               :decision decision
               :gateway gw
               :gateway-delay gw-delay
               :detector detector
               :wall-s (/ (- (System/nanoTime) t0) 1e9)}]
        (io/make-parents (io/file dir "bench.edn"))
        (spit (io/file dir "bench.edn") (with-out-str (pp/pprint r)))
        (spit (io/file dir "bench.md") (report r))
        r)
      (finally
        ((:stop inproc))
        (system/stop! sys)
        (ms/close-log log)
        (ms/close-log log-inproc)
        (events/clear!)))))

(defn -main
  "clojure -M -m lab.bench <id> [events-file]"
  [id & [events-file]]
  (bench! {:id id :events-file events-file})
  (println (str (io/file (config/get-in-config :runs-dir) id "bench.md")))
  (shutdown-agents))
