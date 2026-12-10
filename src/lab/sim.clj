(ns lab.sim
  "Plays a session plan (data/plan-<run>.ndjson, written by the plan generator
   before anything runs) against a running lab.system, relayed the way a
   trusted loopback proxy would (X-Forwarded-For, User-Agent, X-Sim-Time,
   X-Request-Id). People sign in with authorization code + PKCE and call the
   API through the gateway; svc-01 and agt-01 use client credentials; partners
   sign in through the external IdP. Attack sessions (password spray,
   valid-account abuse, token replay) come from the plan like every other
   session. The simulator draws nothing itself: every time, address, device,
   resource and delay is in the plan. Every request is a ground-truth record
   keyed by its request id."
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.idp :as idp]
   [org.httpkit.client :as http]
   [ring.util.codec :as codec])
  (:import
   (java.io Writer)
   (java.time DayOfWeek Instant LocalDate ZoneOffset)))

(def start-date
  "First simulated business day, a Monday, of a simulated calendar: run dates
   are not the dates the experiment was executed."
  "2025-09-08")

(def minute 60000)

(def hour 3600000)

(def attacker-ua "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0")

(def script-ua "python-requests/2.32.3")

(def spray-password "Autumn2025!")

(defn business-days
  "Epoch ms of 00:00 UTC of the first `n` business days from `from` (yyyy-mm-dd)."
  [from n]
  (->> (iterate #(.plusDays ^LocalDate % 1) (LocalDate/parse from))
       (remove #(#{DayOfWeek/SATURDAY DayOfWeek/SUNDAY} (.getDayOfWeek ^LocalDate %)))
       (take n)
       (mapv #(.toEpochMilli (.toInstant (.atStartOfDay ^LocalDate %) ZoneOffset/UTC)))))

(def attack-profiles
  "Attack contexts of the plan generator, as the report describes them."
  {:foreign (str "password spray from a Lagos address with a script user agent at night; valid-account abuse of a "
                 "supervisor's account from Hanoi with another browser in the late evening; replay of an agt-01 "
                 "token from an address outside every lab site with a script user agent")
   :in-context (str "password spray from a Zagreb address with a common browser user agent (Chrome/Windows) in working "
                    "hours (`site-browser`); valid-account abuse with the victim's password from the victim's home site "
                    "range, user agent and working hours (`victim-context`); replay of an agt-01 token from another "
                    "Frankfurt address with the agent's user agent (`agent-site`) and from the agent's exact address and "
                    "user agent (`agent-exact`, indistinguishable by design)")})

;; --- plan

(defn millis [iso] (.toEpochMilli (Instant/parse iso)))

(defn load-plan
  "{:header :sessions} of a plan file: the header line, then one session per
   line with :t as epoch ms, in play order."
  [f]
  (let [[h & ss] (map #(json/read-value % json/keyword-keys-object-mapper) (remove str/blank? (line-seq (io/reader (io/file f)))))]
    {:header (:plan h)
     :sessions (mapv #(update % :t millis) ss)}))

(defn start!
  "Simulator against `urls` ({:idp :external :gateway}) for the plan in
   :plan-file (optional: sessions can also be given to `play!` directly).
   Truth records stay in :truth and go to :truth-file (NDJSON) when given;
   request ids are <prefix>-<n>."
  [{:keys [urls plan-file truth-file prefix]}]
  (let [w (when truth-file (io/make-parents truth-file) (io/writer truth-file))
        plan (when plan-file (load-plan plan-file))]
    {:urls urls
     :plan plan
     :attacks (some-> plan :header :attacks keyword)
     :prefix (or prefix "sim")
     :n (atom 0)
     :truth (atom [])
     :writer w
     :people (into {} (map (juxt :id identity)) (concat (cast/people) (cast/external-people)))
     :stop #(some-> ^Writer w .close)}))

;; --- requests

(defn record! [{:keys [truth ^Writer writer]} r]
  (swap! truth conj r)
  (when writer (locking writer (.write writer (str (json/write-value-as-string r) "\n")) (.flush writer))))

(def truth-keys [:actor :actor_kind :account :scenario :technique :is_anomaly :variant])

(defn send!
  "One request of `who` at simulated time `t` (epoch ms), with its truth record."
  [{:keys [n prefix] :as sim} who t req]
  (let [rid (format "%s-%06d" prefix (swap! n inc))
        ts (str (Instant/ofEpochMilli t))]
    (record! sim (merge {:request_id rid :sim_ts ts :step (:step who) :technique nil} (select-keys who truth-keys)))
    @(http/request (-> (merge {:method :get :follow-redirects false :as :text :timeout 10000} req)
                       (update :headers merge {"X-Forwarded-For" (:ip who) "User-Agent" (:ua who)
                                               "X-Sim-Time" ts "X-Request-Id" rid})))))

(defn location [resp] (get-in resp [:headers :location]))

(defn query-of [url] (let [q (second (str/split (str url) #"\?" 2))] (if q (codec/form-decode q) {})))

(defn body [resp] (try (json/read-value (:body resp) json/keyword-keys-object-mapper) (catch Exception _ nil)))

(defn url [sim k path] (str (get-in sim [:urls k]) path))

(defn authorize!
  "Opens a sign-in for the web client at the lab IdP; {:txn :verifier}."
  [sim who t]
  (let [verifier (idp/random-token)
        r (send! sim (assoc who :step "authorize") t
                 {:url (url sim :idp "/oauth/authorize")
                  :query-params {"response_type" "code" "client_id" (:id cast/web-client) "redirect_uri" cast/redirect-uri
                                 "scope" "openid" "state" (idp/random-token 8) "nonce" (idp/random-token 8)
                                 "code_challenge" (idp/s256 verifier) "code_challenge_method" "S256"}})]
    {:txn (get (query-of (location r)) "txn") :verifier verifier}))

(defn login!
  "Password step at IdP `k` (:idp or :external); the redirect URL on success, else nil."
  [sim who t k txn username password]
  (:redirect (body (send! sim (assoc who :step (if (= k :idp) "login" "external-login")) t
                          {:method :post :url (url sim k "/oauth/login") :headers {"Accept" "application/json"}
                           :form-params {"txn" txn "username" username "password" password}}))))

(defn exchange!
  "Code + PKCE verifier for an access token, sent from the browser (public client)."
  [sim who t redirect verifier]
  (:access_token (body (send! sim (assoc who :step "token") t
                              {:method :post :url (url sim :idp "/oauth/token")
                               :form-params {"grant_type" "authorization_code" "client_id" (:id cast/web-client)
                                             "code" (get (query-of redirect) "code") "redirect_uri" cast/redirect-uri
                                             "code_verifier" verifier}}))))

(defn client-credentials!
  "Access token of machine `id`: HTTP Basic when `basic?`, else client_secret in the form."
  [sim who t id basic?]
  (:access_token (body (send! sim (assoc who :step "token") t
                              (merge {:method :post :url (url sim :idp "/oauth/token")}
                                     (if basic?
                                       {:basic-auth [id (cast/secret id)] :form-params {"grant_type" "client_credentials"}}
                                       {:form-params {"grant_type" "client_credentials" "client_id" id
                                                      "client_secret" (cast/secret id)}}))))))

(defn browse!
  "GETs `paths` through the gateway with `token`, the planned `gaps` (ms) apart; the time after the last one."
  [sim who t token paths gaps]
  (reduce (fn [t [path gap]]
            (send! sim (assoc who :step "api") t {:url (url sim :gateway path) :headers {"Authorization" (str "Bearer " token)}})
            (+ t gap))
          t (map vector paths gaps)))

(defn sign-in!
  "Authorization code + PKCE in the browser of `who`, with a mistyped password
   first when `typo?`; the planned `waits` are the pauses between the steps
   (after authorize, [after the mistyped login], after login, after the token);
   [access-token t]."
  [sim who t username password typo? waits]
  (let [[w1 & ws] waits
        {:keys [txn verifier]} (authorize! sim who t)
        t (+ t w1)
        [t ws] (if typo?
                 (do (login! sim (assoc who :variant "typo") t :idp txn username (subs password 1))
                     [(+ t (first ws)) (rest ws)])
                 [t ws])
        [w2 w3] ws
        redirect (login! sim who t :idp txn username password)
        t (+ t w2)]
    [(when redirect (exchange! sim who t redirect verifier)) (+ t w3)]))

;; --- sessions

(defn machine [id] (some #(when (= id (:id %)) %) cast/machines))

(defn as-machine [{:keys [id ip user-agent]}]
  {:actor id :actor_kind "machine" :account id :scenario "normal" :variant "job" :is_anomaly false :ip ip :ua user-agent})

(defn attacker
  ([ip ua account scenario technique] (attacker ip ua account scenario technique nil))
  ([ip ua account scenario technique variant]
   (cond-> {:actor (str "attacker@" ip) :actor_kind "attacker" :account account :scenario scenario :technique technique
            :is_anomaly true :ip ip :ua ua}
     variant (assoc :variant variant))))

(defn person-of [sim id] (or (get-in sim [:people id]) (throw (ex-info (str "unknown person " id) {:id id}))))

(defmulti play! (fn [_ session] (keyword (:kind session))))

(defmethod play! :person [sim {:keys [t who person typo waits calls gaps]}]
  (let [{:keys [id password]} (person-of sim person)
        [token t] (sign-in! sim who t id password typo waits)]
    (when token (browse! sim who t token calls gaps))))

(defmethod play! :partner [sim {:keys [t who person calls gaps]}]
  (let [{:keys [id password]} (person-of sim person)
        {:keys [txn verifier]} (authorize! sim who t)
        start (send! sim (assoc who :step "federation-start") (+ t 2000)
                     {:url (url sim :idp "/federation/external/start") :query-params {"txn" txn}})
        ext (send! sim (assoc who :step "external-authorize") (+ t 2300) {:url (location start)})
        callback (login! sim who (+ t 15000) :external (get (query-of (location ext)) "txn") id password)
        redirect (when callback (location (send! sim (assoc who :step "federation-callback") (+ t 15400) {:url callback})))
        token (when redirect (exchange! sim who (+ t 16000) redirect verifier))]
    (when token (browse! sim who (+ t 18000) token calls gaps))))

(defmethod play! :svc-01 [sim {:keys [t who start_gap calls gaps]}]
  (when-let [token (client-credentials! sim who t "svc-01" true)]
    (browse! sim who (+ t start_gap) token calls gaps)))

(defmethod play! :agt-01 [sim {:keys [t who calls gaps replay]}]
  (when-let [token (client-credentials! sim who t "agt-01" false)]
    (let [t (browse! sim who (+ t 1000) token calls gaps)]
      (when replay
        (browse! sim (:who replay) (+ t (:delay replay)) token (:calls replay) (:gaps replay))))))

(defmethod play! :spray [sim {:keys [t who targets waits]}]
  (reduce (fn [t [username wait]]
            (let [{:keys [txn]} (authorize! sim who t)]
              (login! sim who (+ t 1200) :idp txn username spray-password)
              (+ t wait)))
          t (map vector targets waits)))

(defmethod play! :abuse [sim {:keys [t who person waits reads gaps]}]
  (let [{:keys [id password]} (person-of sim person)
        [token t] (sign-in! sim who t id password false waits)]
    (when token (browse! sim who t token reads gaps))))

;; --- days

(defn days
  "The dates (yyyy-mm-dd) of the plan, in order."
  [sim]
  (get-in sim [:plan :header :day_dates]))

(defn sessions-of [sim date] (filterv #(= date (:day %)) (get-in sim [:plan :sessions])))

(defn play-day!
  "Plays the planned sessions of `date`; sessions by kind."
  [sim date]
  (let [sessions (sessions-of sim date)]
    (doseq [s sessions] (play! sim s))
    (frequencies (map (comp keyword :kind) sessions))))

(defn sent-as-listed?
  "Whether the truth records of a run are exactly the requests listed in the
   generator's requests-<run>.csv (id, time, step, actor, scenario, ground
   truth, variant), in order. nil fields and a missing millisecond part compare equal."
  [requests-file truth]
  (let [[header & rows] (cast/read-csv requests-file)
        _ header
        norm-ts #(if (str/includes? % ".") % (str/replace % "Z" ".000Z"))
        listed (mapv (fn [r] [(:request_id r) (:ts r) (:step r) (:actor r) (:scenario r) (= "ANOMALY" (:ground_truth r)) (or (:variant r) "")]) (cons header rows))
        sent (mapv (fn [t] [(:request_id t) (norm-ts (:sim_ts t)) (:step t) (:actor t) (:scenario t) (boolean (:is_anomaly t)) (or (:variant t) "")]) truth)]
    (= listed sent)))

(defn stop! [sim] ((:stop sim)))
