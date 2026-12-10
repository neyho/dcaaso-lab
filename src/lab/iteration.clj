(ns lab.iteration
  "Iterative testing of the detector (sub-activity 1.7): variants of the detector of the ZNS2 report (\"v1\"), each
   trained on the training days of a stored run and scoring its test days, from the events and the ground truth
   the run stored, so a comparison changes nothing but the variant. Two kinds of variants: a lower threshold (the
   quantile of the training scores it is taken at) and added features (lab.features :feature-set: whether the
   entity has requested the resource before, how many different resources it requested in the last ten minutes).
     clojure -M -m lab.iteration [run-id ...]     (default r1 r2 r3)  ->  runs/iteration/{results.edn,report.md}"
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.events :as events]
   [lab.run :as run]))

(def variants
  "What is compared: the detector of the ZNS2 report (v1), the same features with a lower threshold (the quantile
   of the training scores that the threshold is taken at), and v1 plus what the entity reads."
  {"v1" {}
   "v1, threshold q0.98" {:quantile 0.98}
   "v1, threshold q0.95" {:quantile 0.95}
   "v1, threshold q0.90" {:quantile 0.90}
   "+ resources_10m" {:feature-set :breadth}
   "+ new_resource, resources_10m" {:feature-set :reads}})

(defn load-run
  "Events (without the partner's IdP), ground truth by request id and the first test day of a stored run."
  [run-id]
  (let [dir (io/file (config/get-in-config :runs-dir) run-id)]
    {:evs (remove #(= "external-idp" (:component %)) (events/read-file (io/file dir "events.ndjson")))
     :truth (with-open [r (io/reader (io/file dir "truth.ndjson"))]
              (into {} (map (fn [l] (let [t (json/read-value l json/keyword-keys-object-mapper)] [(:request_id t) t])))
                    (remove str/blank? (line-seq r))))
     :test-start (:test-start (edn/read-string (slurp (io/file dir "results.edn"))))}))

(defn compare-run
  "{version {:evaluation :incidents :findings}} of run `run-id`."
  [run-id]
  (let [{:keys [evs truth test-start]} (load-run run-id)]
    (into (sorted-map)
          (for [[v opts] variants
                :let [d (run/detection evs test-start truth opts)]]
            [v {:evaluation (select-keys (:evaluation d) [:confusion :precision :recall :f1 :fpr :per-scenario])
                :incidents (run/incidents truth test-start {:forest (:flagged d)} :scenario)
                :features (count (get-in d [:detector :names]))}]))))

(defn report [results]
  (str "# DCAASO A1 detector variants\n\n"
       "v1 is the detector of the ZNS2 report (9 features, threshold at the 0.99 quantile of the training scores). The threshold variants "
       "change only the quantile. `+ resources_10m` adds how many different resources the entity requested in the last ten minutes, "
       "`+ new_resource, resources_10m` also adds whether it has requested this resource before (in the last hour). "
       "Same events, same ground truth, same training days, same forest; only the named setting differs.\n\n"
       (str/join "\n\n"
                 (for [[run-id vs] results
                       :let [scenarios (sort (distinct (mapcat (comp keys :per-scenario :evaluation val) vs)))]]
                   (str "## " run-id "\n\n"
                        (run/md-table (concat ["version" "features" "TP" "FP" "TN" "FN" "precision" "recall" "F1" "FPR"]
                                              (for [s scenarios] (str "recall " s))
                                              (for [s scenarios] (str "incidents " s)))
                                      (for [[v {:keys [evaluation incidents features]}] vs]
                                        (concat [v features] (map (:confusion evaluation) [:tp :fp :tn :fn])
                                                (map #(run/f3 (evaluation %)) [:precision :recall :f1 :fpr])
                                                (for [s scenarios] (run/f3 (get-in evaluation [:per-scenario s :recall] 0.0)))
                                                (for [s scenarios] (str (get-in incidents [s :forest] 0) "/" (get-in incidents [s :n] 0)))))))))
       "\n"))

(defn -main
  [& run-ids]
  (let [ids (or (seq run-ids) ["r1" "r2" "r3"])
        results (into (sorted-map) (for [id ids] [id (compare-run id)]))
        dir (io/file (config/get-in-config :runs-dir) "iteration")]
    (.mkdirs dir)
    (spit (io/file dir "results.edn") (with-out-str (pp/pprint results)))
    (spit (io/file dir "report.md") (report results))
    (println (report results))
    (shutdown-agents)))
