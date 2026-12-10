(ns lab.outage
  "Meta-Security experiment (sub-activity 1.5): requests keep arriving at the gateway while the engine fails,
   first by going down (connection refused), then by hanging (it accepts and never answers), and then
   returns. Measures how long the gateway takes to decide passively, what the passive layer decides, how
   long it takes to return to the engine, and whether every decision is in the decision log.
   clojure -M -m lab.outage [run-id]  ->  runs/<run-id>/{results.edn,report.md,decisions.ndjson,events.ndjson}"
  (:refer-clojure :exclude [run!])
  (:require
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.config :as config]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.gateway :as gateway]
   [lab.meta-security :as ms]
   [lab.system :as system]
   [org.httpkit.client :as http]
   [org.httpkit.server :as server]))

(defn- now [] (System/currentTimeMillis))

(defn- token! [urls]
  (let [{:keys [body]} @(http/request {:method :post :url (str (:idp urls) "/oauth/token") :as :text
                                       :basic-auth ["svc-01" (cast/secret "svc-01")]
                                       :form-params {"grant_type" "client_credentials"}})]
    (:access_token (json/read-value body json/keyword-keys-object-mapper))))

(defn- call!
  [gateway-url token rid path]
  (let [t0 (now)
        {:keys [status]} @(http/request {:url (str gateway-url path) :timeout 15000
                                         :headers {"Authorization" (str "Bearer " token) "X-Request-Id" rid}})]
    {:rid rid :path path :status status :sent t0 :done (now)}))

(defn- start-load!
  "Sequential requests of svc-01, every `gap-ms`: three of four for what its role allows, one for what it does not."
  [gateway-url token gap-ms]
  (let [running (atom true)
        records (atom [])
        f (future (loop [n 0]
                    (when @running
                      (swap! records conj (call! gateway-url token (format "outage-%05d" n)
                                                 (if (zero? (mod n 4)) "/api/resource-01" "/api/resource-05")))
                      (Thread/sleep (long gap-ms))
                      (recur (inc n)))))]
    {:records records :stop (fn [] (reset! running false) @f)}))

(defn- await-mode [gw mode max-ms]
  (let [t0 (now)]
    (loop [] (cond (= mode (gateway/mode gw)) true (> (- (now) t0) max-ms) false :else (do (Thread/sleep 10) (recur))))))

(defn- case-result
  "Measures one failure: the requests sent from `t-fail` until `t-end` (after the engine is back and decided again),
   and the first one after the engine is restored at `t-restore`."
  [label records decisions t-fail t-restore t-end]
  (let [by-rid (into {} (map (juxt :request_id identity)) decisions)
        rs (for [r records :when (and (>= (:sent r) t-fail) (< (:sent r) t-end))] (assoc r :d (by-rid (:rid r))))
        passive (filter #(= "passive" (:mode (:d %))) rs)
        first-passive (first (filter #(= "passive" (:mode (:d %))) rs))
        back (first (filter #(and (>= (:sent %) t-restore) (= "proactive" (:mode (:d %)))) rs))]
    {:case label
     :requests (count (filter #(and (>= (:sent %) t-fail) (< (:sent %) t-restore)) rs))
     :switch-ms (some-> first-passive :done (- t-fail))
     :first-request-ms (some-> first-passive (#(- (:done %) (:sent %))))
     :back-ms (some-> back :done (- t-restore))
     :passive-decisions (into (sorted-map) (frequencies (map #(:decision (:d %)) passive)))
     :passive-statuses (into (sorted-map) (frequencies (map :status passive)))}))

(defn run!
  "Runs the experiment. Options: :run-id :ports :runs-dir, :warm-ms (traffic before the first failure),
   :outage-ms (how long each failure lasts), :gap-ms (between requests), :timeout-ms and :probe-ms (gateway)."
  [{:keys [run-id ports runs-dir warm-ms outage-ms gap-ms timeout-ms probe-ms]
    :or {run-id "outage" warm-ms 1500 outage-ms 4000 gap-ms 40 timeout-ms 2000 probe-ms 500}}]
  (let [dir (io/file (or runs-dir (config/get-in-config :runs-dir)) run-id)
        _ (doseq [f ["events.ndjson" "decisions.ndjson" "results.edn" "report.md"]] (io/delete-file (io/file dir f) true))
        _ (events/start-run! dir)
        log (ms/open-log (io/file dir "decisions.ndjson"))
        sys (system/start! {:ports ports :decision-log log :gateway {:timeout-ms timeout-ms :probe-ms probe-ms}})
        eng (atom (:engine sys))
        port (get-in sys [:ports :engine])
        opts (fn [] {:port port :rules @(:rules @eng) :issuer (get-in sys [:urls :idp])
                     :jwks-url (str (get-in sys [:urls :idp]) "/jwks.json")})
        gw (:gateway sys)
        load (start-load! (get-in sys [:urls :gateway]) (token! (:urls sys)) gap-ms)
        cases (atom [])
        stage (fn [label fail! restore!]
                (let [t-fail (now)]
                  (fail!)
                  (Thread/sleep (long outage-ms))
                  (let [t-restore (now)]
                    (restore!)
                    (await-mode gw :proactive (+ 3000 timeout-ms probe-ms))
                    (Thread/sleep (long (* 3 gap-ms)))
                    (swap! cases conj [label t-fail t-restore (now)]))))]
    (try
      (Thread/sleep (long warm-ms))
      (let [stub (atom nil)]
        (stage "engine down (connection refused)"
               #((:stop @eng))
               #(reset! eng (engine/start! (opts))))
        (stage "engine unresponsive (accepts the connection, never answers)"
               #(do ((:stop @eng)) (reset! stub (server/run-server (fn [req] (server/as-channel req {})) {:ip "127.0.0.1" :port port})))
               #(do (@stub :timeout 0) (reset! eng (engine/start! (opts))))))
      ((:stop load))
      (let [records @(:records load)
            decisions (filter #(= "decision" (:kind %)) (ms/entries log))
            rids (map :request_id (filter #(= "gateway.request" (:event %)) (events/events)))
            r {:run-id run-id
               :config {:gateway-timeout-ms timeout-ms :probe-ms probe-ms :outage-ms outage-ms :gap-ms gap-ms}
               :requests (count records)
               :cases (vec (for [[label t-fail t-restore t-end] @cases] (case-result label records decisions t-fail t-restore t-end)))
               :decision-log (ms/summary log rids)}]
        (spit (io/file dir "results.edn") (with-out-str (pp/pprint r)))
        (spit (io/file dir "report.md")
              (str "# DCAASO A1 Meta-Security experiment `" run-id "`\n\n"
                   "svc-01 sends " (:requests r) " requests through the gateway, one every " gap-ms " ms (three of four for what its role allows, "
                   "one for what it does not). The engine fails for " outage-ms " ms, twice, and then returns. Gateway: engine answer within "
                   timeout-ms " ms, probe every " probe-ms " ms. Target (application, Meta-Security): fallback in under 10 s, a log entry for 100 % of decisions.\n\n"
                   "| failure | requests during it | to passive mode (ms) | first request answered in (ms) | back to the engine (ms) | passive decisions | passive statuses |\n"
                   "|---|---|---|---|---|---|---|\n"
                   (str/join "\n" (for [c (:cases r)]
                                    (str "| " (str/join " | " [(:case c) (:requests c) (:switch-ms c) (:first-request-ms c) (:back-ms c)
                                                                (pr-str (:passive-decisions c)) (pr-str (:passive-statuses c))]) " |")))
                   "\n\nTo passive mode: from the moment the engine failed to the response of the first request the passive layer decided. "
                   "Back to the engine: from the moment the engine was restored to the response of the first request the engine decided again. "
                   "Passive decisions and statuses: the requests sent from the failure until the engine decided again.\n\n"
                   "Decision log: " (get-in r [:decision-log :entries]) " entries, hash chain "
                   (if (get-in r [:decision-log :chain :ok]) "intact" "**BROKEN**") "; "
                   (get-in r [:decision-log :coverage :logged]) " of " (get-in r [:decision-log :coverage :requests])
                   " gateway requests have a decision (" (format "%.1f%%" (* 100.0 (get-in r [:decision-log :coverage :share]))) "); "
                   "decided by " (pr-str (get-in r [:decision-log :by-decider])) "; mode changes " (get-in r [:decision-log :mode-changes]) ".\n"))
        r)
      (finally
        (ms/close-log log)
        (events/stop-run!)
        (try ((:stop @eng)) (catch Exception _))
        (system/stop! (dissoc sys :engine))))))

(def ports
  "Ports of the command line run. Not the defaults of lab.config: the experiment stops the engine, and whatever listens
   on the engine's port afterwards would answer in its place."
  {:idp 18721 :engine 18722 :gateway 18723 :service 18724 :external 18725})

(defn -main
  "clojure -M -m lab.outage [run-id]"
  [& [run-id]]
  (let [r (run! (cond-> {:ports ports} run-id (assoc :run-id run-id)))]
    (println (str (io/file (config/get-in-config :runs-dir) (:run-id r) "report.md")))
    (doseq [c (:cases r)] (println (select-keys c [:case :switch-ms :back-ms :passive-decisions])))
    (shutdown-agents)))
