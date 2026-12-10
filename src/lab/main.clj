(ns lab.main
  "One lab component per process, configured from the environment (see lab.config): what the container
   images run.
     clojure -M -m lab.main idp | external | engine | service | gateway | detector | ui
   starts that component and keeps running until the process is stopped. Its events go to
   $LAB_RUNS_DIR/$LAB_RUN_ID/events-<component>.ndjson (run id \"live\" by default); the gateway's
   decision log is decisions.ndjson in the same directory and continues after a restart.
     clojure -M -m lab.main sim <run-id> [days]            plays a plan against the components (lab.sandbox)
     clojure -M -m lab.main verify <run-id> [reference]    checks the merged events of that run; exit 1 when not ok
     clojure -M -m lab.main smoke [run-id] [days] [reference]   sim, then verify; defaults LAB_PLAN (r1), LAB_DAYS (all),
                                                                LAB_REFERENCE (none)
   (<run-id> names the plan; the files are in the run directory, $LAB_RUN_ID)."
  (:require
   [clojure.java.io :as io]
   [lab.config :as config]
   [lab.detector :as detector]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.gateway :as gateway]
   [lab.idp :as idp]
   [lab.meta-security :as ms]
   [lab.sandbox :as sandbox]
   [lab.service :as service]
   [lab.ui :as ui]))

(defn run-dir []
  (io/file (config/get-in-config :runs-dir) (or (config/env "LAB_RUN_ID") "live")))

(def components
  "Component name -> fn of the run directory that starts it and returns its instance (with :stop)."
  {"external" (fn [_] (idp/start! (merge (idp/external-seed)
                                         {:port (config/get-in-config :external :port) :issuer (config/url :external)
                                          :component "external-idp"})))
   "idp" (fn [_] (idp/start! (merge (idp/seed)
                                    {:port (config/get-in-config :idp :port) :issuer (config/url :idp)
                                     :providers (idp/providers (config/url :external) (config/url :idp))})))
   "engine" (fn [dir] (engine/start! {:port (config/get-in-config :engine :port) :events-fn #(events/read-dir dir)}))
   "service" (fn [_] (service/start! {:delay-ms (some-> (config/env "LAB_SERVICE_DELAY_MS") parse-long)}))
   "gateway" (fn [dir] (gateway/start! {:decision-log (ms/open-log (io/file dir "decisions.ndjson"))}))
   "detector" (fn [dir] (detector/start! dir {:poll-ms (or (some-> (config/env "LAB_DETECTOR_POLL_MS") parse-long) 200)}))
   "ui" (fn [dir] (ui/start! {:dir dir}))})

(defn start!
  "Starts component `name` with its events in `dir`; the instance."
  [name dir]
  (let [start (or (get components name) (throw (ex-info (str "Unknown component " name) {:known (sort (keys components))})))]
    (events/start-run! dir (str "events-" name ".ndjson"))
    (start dir)))

(defn -main
  [& [name & args]]
  (case name
    "sim" (let [[run-id days] args
                r (sandbox/play! {:run-id run-id :days (some-> days parse-long) :dir (run-dir)})]
            (println (pr-str (select-keys r [:run-id :days :requests :wall-s])))
            (shutdown-agents))
    "smoke" (let [[run-id days reference] args
                  run-id (or run-id (config/env "LAB_PLAN") "r1")
                  days (or days (config/env "LAB_DAYS"))
                  played (sandbox/play! {:run-id run-id :days (some-> days parse-long) :dir (run-dir)})
                  r (sandbox/verify (run-dir) (or reference (config/env "LAB_REFERENCE")))]
              (println (pr-str (select-keys played [:run-id :days :requests :wall-s])))
              (println (pr-str r))
              (shutdown-agents)
              (System/exit (if (:ok r) 0 1)))
    "verify" (let [[_run-id reference] args
                   r (sandbox/verify (run-dir) reference)]
               (println (pr-str r))
               (shutdown-agents)
               (System/exit (if (:ok r) 0 1)))
    (let [dir (run-dir)
          c (start! name dir)]
      (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable (fn [] ((:stop c)) (events/stop-run!))))
      (println name "listening, events in" (str dir))
      @(promise))))
