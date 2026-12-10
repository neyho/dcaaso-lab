(ns lab.run-test
  "Baseline rule, decisions as detections and incidents on hand-made rows."
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.cast :as cast]
   [lab.features :as features]
   [lab.run :as run]))

(def test-start "2025-09-22T00:00:00Z")

(def chrome (nth cast/user-agents 0))
(def firefox (nth cast/user-agents 2))

(defn row [rid ts ip ua] {:request_id rid :ts ts :t (features/millis ts) :ip ip :user_agent ua})

(def rows
  [(row "t1" "2025-09-19T09:00:00Z" "100.64.1.1" chrome)
   (row "t2" "2025-09-19T02:00:00Z" "100.90.10.10" "svc-01/2.3 (Java 21)")
   (row "n1" "2025-09-22T09:00:00Z" "100.64.1.1" chrome)
   (row "n2" "2025-09-22T10:00:00Z" "100.64.9.9" chrome)
   (row "a1" "2025-09-22T11:00:00Z" "100.64.1.1" firefox)
   (row "a2" "2025-09-22T12:00:00Z" "100.90.10.10" "svc-01/2.4 (Java 21)")])

(defn attack [scenario variant actor ts] {:scenario scenario :variant variant :actor actor :sim_ts ts :is_anomaly true})

(def truth
  "request_id -> truth record, as lab.run builds it from truth.ndjson."
  (into {} (for [[rid r] {"t1" {:scenario "normal" :variant "office" :sim_ts "2025-09-19T09:00:00Z" :is_anomaly false}
                          "t2" {:scenario "normal" :variant "job" :sim_ts "2025-09-19T02:00:00Z" :is_anomaly false}
                          "n1" {:scenario "normal" :variant "office" :sim_ts "2025-09-22T09:00:00Z" :is_anomaly false}
                          "n2" {:scenario "normal" :variant "travel" :sim_ts "2025-09-22T10:00:00Z" :is_anomaly false}
                          "a0" (attack "valid-account-abuse" "v" "attacker@x" "2025-09-19T22:00:00Z")
                          "a1" (attack "valid-account-abuse" "v" "attacker@x" "2025-09-22T11:00:00Z")
                          "a1b" (attack "valid-account-abuse" "v" "attacker@x" "2025-09-22T11:01:00Z")
                          "a2" (attack "token-replay" "exact" "attacker@y" "2025-09-22T12:00:00Z")
                          "a3" (attack "token-replay" "site" "attacker@z" "2025-09-23T12:00:00Z")}]
             [rid (assoc r :request_id rid)])))

(deftest baseline-rule
  (let [{:keys [seen evaluation flagged]} (run/baseline rows test-start truth)]
    (is (= {:ips 2 :devices 2} seen))
    (is (= #{"n2" "a1"} flagged) "a new address or a new device family; a new version of a known device is not new")
    (is (= {:tp 1 :fp 1 :tn 1 :fn 1} (:confusion evaluation)))
    (is (= [0.5 0.5 0.5] ((juxt :precision :recall :fpr) evaluation)))
    (is (= {"token-replay" 0.0 "valid-account-abuse" 1.0} (update-vals (:per-scenario evaluation) :recall)))))

(deftest attack-labels
  (is (= ["valid-account-abuse/v" "token-replay" nil]
         (map run/attack-label [(truth "a1") (dissoc (truth "a2") :variant) (truth "n1")])))
  (is (= {"token-replay/exact" {:n 1 :forest 0} "valid-account-abuse/v" {:n 1 :forest 1}}
         (run/by-variant (drop 2 rows) truth {:forest #{"a1" "n2"}}))))

(deftest incidents
  (testing "one session per scenario, variant, actor and test day; detected when any of its requests is flagged"
    (let [flagged {:forest #{"a1b"} :deny #{"a2" "n1"}}]
      (is (= {"token-replay" {:n 2 :forest 0 :deny 1} "valid-account-abuse" {:n 1 :forest 1 :deny 0}}
             (run/incidents truth test-start flagged :scenario)))
      (is (= {"token-replay/exact" {:n 1 :forest 0 :deny 1} "token-replay/site" {:n 1 :forest 0 :deny 0}
              "valid-account-abuse/v" {:n 1 :forest 1 :deny 0}}
             (run/incidents truth test-start flagged run/attack-label)))))
  (testing "engine decisions as detections"
    (let [gw [{:request_id "n1" :decision "ALLOW"} {:request_id "n2" :decision "CHALLENGE"}
              {:request_id "a1" :decision "DENY"} {:request_id "a2" :decision "CHALLENGE"} {:request_id "a3"}]]
      (is (= [{:tp 1 :fp 0 :tn 2 :fn 2} {:tp 2 :fp 1 :tn 1 :fn 1}]
             (for [[_ os] run/decision-sets]
               (:confusion (run/as-detection (filter (comp os :decision) gw) gw truth))))))))
