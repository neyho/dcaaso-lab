(ns lab.sim-test
  "Attack contexts of the generated plans (no servers: the plan is read only)."
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.ctx :as ctx]
   [lab.geo :as geo]
   [lab.sim :as sim]))

(defn plan [f] (sim/load-plan (str "test/resources/" f)))

(defn attacks [{:keys [header sessions]}]
  (let [test-day (nth (:day_dates header) (:train_days header))
        p (filter #(= test-day (:day %)) sessions)]
    {:spray (first (filter #(= "spray" (:kind %)) p))
     :abuse (first (filter #(= "abuse" (:kind %)) p))
     :replays (keep :replay p)
     :clean (filter #(= (first (:day_dates header)) (:day %)) sessions)}))

(defn site-of [who] (:site (geo/locate (:ip who))))

(deftest plan-shape
  (let [{:keys [header sessions]} (plan "plan-foreign.ndjson")]
    (is (= ["foreign" 2 1 3] ((juxt :attacks :days :train_days :seed) header)))
    (is (= 2 (count (:day_dates header))))
    (is (every? #(and (string? (:day %)) (integer? (:t %)) (map? (:who %))) sessions))
    (testing "every session carries what the lab needs to play it, and nothing secret"
      (is (every? #(case (:kind %)
                     "person" (and (:person %) (contains? % :typo) (= (count (:calls %)) (count (:gaps %))) (<= 3 (count (:waits %)) 4))
                     "partner" (and (:person %) (= (count (:calls %)) (count (:gaps %))))
                     "svc-01" (and (:start_gap %) (= 1 (count (:calls %))))
                     "agt-01" (= (count (:calls %)) (count (:gaps %)))
                     "spray" (= (count (:targets %)) (count (:waits %)))
                     "abuse" (and (:person %) (= 3 (count (:waits %))) (= (count (:reads %)) (count (:gaps %))))
                     false)
                  sessions))
      (is (not-any? #(re-find #"(?i)secret|-pass!" (str %)) sessions)))))

(deftest foreign-attacks
  (let [{:keys [spray abuse replays clean]} (attacks (plan "plan-foreign.ndjson"))]
    (is (= ["Lagos" "Hanoi"] (map (comp site-of :who) [spray abuse])))
    (is (= ["unknown"] (map (comp site-of :who) replays)))
    (is (= #{"foreign"} (set (map (comp :variant :who) (concat [spray abuse] replays)))))
    (is (= 36 (count (:targets spray))))
    (is (<= 10 (count (:reads abuse)) 15))
    (is (empty? (filter #(or (:replay %) (#{"spray" "abuse"} (:kind %))) clean)) "a training day has no attacks")))

(deftest in-context-attacks
  (let [{:keys [spray abuse replays]} (attacks (plan "plan-in-context.ndjson"))
        {:keys [header]} (plan "plan-in-context.ndjson")
        agent (sim/machine "agt-01")
        by-variant (into {} (map (juxt (comp :variant :who) :who)) replays)]
    (is (= "in-context" (:attacks header)))
    (testing "spray from a lab site with a common browser"
      (is (= ["Zagreb" "Chrome/Windows" "site-browser" "T1110.003"]
             ((juxt site-of (comp ctx/device :ua) :variant :technique) (:who spray)))))
    (testing "abuse: the victim's account from its home site"
      (is (= (:person abuse) (get-in abuse [:who :account])))
      (is (= ["victim-context" "T1078"] ((juxt :variant :technique) (:who abuse)))))
    (testing "replay: another address of the agent's site, and the agent's exact address, with its user agent"
      (is (= #{"agent-site" "agent-exact"} (set (keys by-variant))))
      (is (= [(:ip agent) (:user-agent agent)] ((juxt :ip :ua) (by-variant "agent-exact"))))
      (is (= [(:site agent) (:user-agent agent)] ((juxt site-of :ua) (by-variant "agent-site"))))
      (is (not= (:ip agent) (:ip (by-variant "agent-site"))))
      (is (every? #(= ["token-replay" "T1550.001/T1528" true "agt-01"] ((juxt :scenario :technique :is_anomaly :account) %))
                  (vals by-variant))))))
