(ns lab.gate
  "Evaluation gate (sub-activity 1.7): the numbers of a run are the numbers reported for it. A run's counts
   (confusion matrices of the detector, the baseline rule and the engine, incidents per scenario, decisions
   per outcome) are compared with data/reference-numbers.edn, taken from the runs of the ZNS2 report.
     clojure -M -m lab.gate check <run-id>...   compares runs/<run-id>/results.edn; exit 1 when a number differs
     clojure -M -m lab.gate write <run-id>...   writes the reference from those runs"
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [lab.config :as config]))

(def reference-file "data/reference-numbers.edn")

(defn numbers
  "The counts of a run's results that the report quotes."
  [r]
  {:requests (:requests r)
   :truth (:truth-counts r)
   :detector (get-in r [:detection :evaluation :confusion])
   :baseline (get-in r [:baseline :evaluation :confusion])
   :engine (into (sorted-map) (for [[k v] (:engine-detection r)] [k (:confusion v)]))
   :incidents (into (sorted-map) (for [[k v] (get-in r [:incidents :by-scenario])] [k (select-keys v [:n :forest :baseline :deny :deny-or-challenge])]))
   :decisions (select-keys (get-in r [:decisions :after]) [:n :all :normal :attack])
   :gateway (select-keys (get-in r [:gateway :after]) [:n :all :normal :attack])})

(defn results-of [run-id]
  (edn/read-string (slurp (io/file (config/get-in-config :runs-dir) run-id "results.edn"))))

(defn differences
  "[path expected actual] of every leaf where `actual` is not `expected`."
  ([expected actual] (differences [] expected actual))
  ([path expected actual]
   (if (and (map? expected) (map? actual))
     (mapcat #(differences (conj path %) (get expected %) (get actual %)) (sort-by str (distinct (concat (keys expected) (keys actual)))))
     (when (not= expected actual) [[path expected actual]]))))

(defn check
  "Differences between the numbers of run `run-id` and its reference; empty when they are the same."
  [run-id]
  (let [ref (get (edn/read-string (slurp reference-file)) run-id)]
    (if ref (vec (differences ref (numbers (results-of run-id)))) [[[:reference] :present nil]])))

(defn -main
  [command & run-ids]
  (case command
    "write" (do (spit reference-file (with-out-str (pp/pprint (into (sorted-map) (for [id run-ids] [id (numbers (results-of id))])))))
                (println "written" reference-file "for" run-ids))
    "check" (let [ds (into {} (for [id run-ids] [id (check id)]))]
              (doseq [[id d] ds]
                (println id (if (seq d) (str "DIFFERS in " (count d) " numbers") "same numbers as the report"))
                (doseq [[path expected actual] d] (println "  " path "expected" expected "got" actual)))
              (shutdown-agents)
              (System/exit (if (every? empty? (vals ds)) 0 1)))))
