(ns lab.anomaly-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.anomaly :as anomaly]
   [lab.events :as events]
   [lab.features :as features])
  (:import
   (java.time Instant)
   (java.util Random)))

(def day-ms 86400000)

(def t0 (.toEpochMilli (Instant/parse "2026-10-01T00:00:00Z")))

(defn at [day hour minute] (+ t0 (* (dec day) day-ms) (* hour 3600000) (* minute 60000)))

(def devices ["Chrome/Windows" "Safari/macOS" "Firefox/Windows" "Safari/iOS"])

(def people
  (vec (for [i (range 12)]
         {:id (str "p" i) :ip (str "100.64." i ".10") :site "Zagreb" :country "HR"
          :device (devices (mod i 3)) :start (+ 7 (mod i 3))})))

(def bank {:id "svc-01" :ip "100.90.10.10" :site "Frankfurt" :country "DE" :device "svc-01"})
(def assistant {:id "agt-01" :ip "100.90.20.20" :site "Frankfurt" :country "DE" :device "agt-01"})
(def lagos {:ip "100.120.7.7" :site "Lagos" :country "NG" :device "python-requests" :user_agent "python-requests/2.32"})
(def hanoi {:ip "100.121.3.3" :site "Hanoi" :country "VN" :device "Safari/iOS"})

(defn ev [rid t event outcome entity ctx & {:as more}]
  (merge {:request_id rid :ts (str (Instant/ofEpochMilli t)) :event event :outcome outcome :entity_id entity}
         (select-keys ctx [:ip :site :country :device :user_agent]) more))

(defn session
  "Token then `calls` gateway requests of one entity, starting at t."
  [rnd who ctx t calls & {:keys [login?] :or {login? true}}]
  (let [jti (str who "-" t)
        rid #(str who "-" t "-" %)]
    (concat
     (when login? [(ev (rid "login") t "auth.login" "success" who ctx)])
     [(ev (rid "token") (+ t 20000) "auth.token" "success" who ctx :jti jti)]
     (for [c (range calls)]
       (ev (rid (str "call" c)) (+ t 60000 (* c 60000 (inc (.nextInt ^Random rnd 5)))) "gateway.request" "forwarded" who ctx :jti jti)))))

(defn normal-day [^Random rnd day]
  (concat
   (for [{:keys [id start] :as p} people
         :when (< (.nextDouble rnd) 0.7)
         :let [t (at day (+ start (.nextInt rnd 8)) (.nextInt rnd 60))]
         e (concat (when (< (.nextDouble rnd) 0.05)
                     [(ev (str id "-" t "-typo") (- t 40000) "auth.login" "failure" id p :reason "invalid_credentials")])
                   (session rnd id p t (inc (.nextInt rnd 4))))]
     e)
   (session rnd "svc-01" bank (at day 2 (.nextInt rnd 3)) 1 :login? false)
   (for [h [9 12 15] e (session rnd "agt-01" assistant (at day h (.nextInt rnd 30)) 2 :login? false)] e)))

(def attack-day 25)

(defn attacks []
  (let [spray (for [[i who] (map-indexed vector (concat (map :id people) ["admin" "test" "root"]))]
                (ev (str "spray-" i) (+ (at attack-day 3 0) (* i 20000)) "auth.login" "failure" who lagos
                    :reason (if (re-matches #"p\d+" who) "invalid_credentials" "unknown_entity")))
        abuse (concat [(ev "abuse-login" (at attack-day 1 30) "auth.login" "success" "p0" hanoi)
                       (ev "abuse-token" (at attack-day 1 31) "auth.token" "success" "p0" hanoi :jti "t-abuse")]
                      (for [c (range 10)]
                        (ev (str "abuse-read-" c) (+ (at attack-day 1 32) (* c 30000)) "gateway.request" "forwarded" "p0" hanoi :jti "t-abuse")))
        replay [(ev "replay-token" (at attack-day 13 0) "auth.token" "success" "agt-01" assistant :jti "t-replay")
                (ev "replay-legit" (at attack-day 13 1) "gateway.request" "forwarded" "agt-01" assistant :jti "t-replay")]
        replayed (for [c (range 5)]
                   (ev (str "replay-" c) (+ (at attack-day 13 20) (* c 60000)) "gateway.request" "forwarded" "agt-01" lagos :jti "t-replay"))]
    {:events (concat spray abuse replay replayed)
     :truth (merge (into {} (for [e spray] [(:request_id e) {:scenario "password-spray" :technique "T1110.003" :is_anomaly true}]))
                   (into {} (for [e abuse] [(:request_id e) {:scenario "valid-account-abuse" :technique "T1078" :is_anomaly true}]))
                   (into {} (for [e replayed] [(:request_id e) {:scenario "token-replay" :technique "T1550.001" :is_anomaly true}])))}))

(def lab
  (delay
    (let [rnd (Random. 11)
          normal (vec (mapcat #(normal-day rnd %) (range 1 29)))
          {:keys [truth] :as a} (attacks)
          all (into normal (:events a))
          model (anomaly/train all {:until (str (Instant/ofEpochMilli (at 21 0 0))) :seed 5})
          scored (anomaly/score-events model all {:from (str (Instant/ofEpochMilli (at 21 0 0)))})]
      {:events all :truth truth :model model :scored scored})))

(deftest train-without-labels
  (let [{:keys [model]} @lab]
    (is (= features/feature-names (:names model)))
    (is (= (count features/feature-names) (count (:medians model))))
    (is (= 0.99 (:quantile model)))
    (is (= :both (get-in model [:forest :constant-split])))
    (is (= :one-sided (get-in (anomaly/train (take 300 (:events @lab)) {:constant-split :one-sided}) [:forest :constant-split]))
        "train passes :constant-split to lab.forest")
    (is (< 0.5 (:threshold model) 1.0))
    (is (pos? (:rows model)))
    (testing "only rows before :until are used"
      (is (= (count (filter #(< (:t %) (at 21 0 0)) (features/rows (:events @lab))))
             (:rows model))))))

(deftest score-and-contributions
  (let [{:keys [model scored]} @lab
        by-id (into {} (map (fn [r] [(:request_id r) (merge r (anomaly/score model r))])) scored)
        normal (remove #(contains? (:truth @lab) (:request_id %)) scored)
        mean-normal (/ (reduce + (map :risk normal)) (count normal))]
    (is (every? #(<= 0.0 (:risk %) 1.0) scored))
    (testing "attacks score above the usual traffic"
      (doseq [rid ["abuse-login" "spray-14" "replay-0"]]
        (is (> (:risk (by-id rid)) (:threshold model)) rid))
      (is (< mean-normal 0.5)))
    (testing "contributions: one per feature, sorted, led by the deviating features"
      (let [{:keys [contributions]} (by-id "abuse-login")]
        (is (= (set features/feature-names) (set (map :feature contributions))))
        (is (= (sort-by - (map :contribution contributions)) (map :contribution contributions)))
        (is (#{"hour_dev" "new_country" "new_site" "new_device"} (:feature (first contributions)))))
      (is (#{"accounts_per_ip_1h" "fails_ip_1h"} (:feature (first (:contributions (by-id "spray-14"))))))
      (is (some #(and (= "token_ctx_mismatch" (:feature %)) (pos? (:contribution %)))
                (take 3 (:contributions (by-id "replay-0"))))))
    (testing "a feature at its median contributes nothing"
      (let [{:keys [contributions]} (by-id "abuse-login")]
        (is (zero? (:contribution (first (filter #(= "fails_ip_1h" (:feature %)) contributions)))))))))

(deftest detect-enrich-log-and-evaluate
  (events/clear!)
  (let [{:keys [model scored truth]} @lab
        findings (anomaly/findings model scored)
        logged (filter #(= "anomaly.finding" (:event %)) (events/events))
        by-id (into {} (map (juxt :request_id identity)) findings)
        result (anomaly/evaluate findings scored truth)]
    (is (= (count findings) (count logged)))
    (is (= (map #(dissoc % :logged) findings) (anomaly/findings model scored {:log? false})) "the same findings; only the logged ones carry :logged")
    (is (= (count logged) (count (filter #(= "anomaly.finding" (:event %)) (events/events)))) ":log? false logs nothing")
    (is (every? #(>= (:risk %) (:threshold model)) findings))
    (is (every? (comp :id :technique) findings))
    (testing "techniques from dominant contributions"
      (is (= "T1110.003" (get-in by-id ["spray-14" :technique :id])))
      (is (= "T1078" (get-in by-id ["abuse-login" :technique :id])))
      (is (= "T1550.001" (get-in by-id ["replay-0" :technique :id]))))
    (testing "TI hits for the Lagos range"
      (is (some #(= "100.120.0.0/16" (:indicator %)) (get-in by-id ["spray-14" :ti]))))
    (testing "evaluation on the test days"
      (is (= (count (keys truth)) (:positives result)))
      (is (>= (:recall result) 0.7))
      (is (<= (:fpr result) 0.05))
      (is (every? #(>= (:recall %) 0.5) (vals (:per-scenario result))))
      (is (pos? (get-in result [:scoring-us :mean]))))
    (println "synthetic evaluation:" (select-keys result [:n :positives :findings :confusion :precision :recall :f1 :fpr :per-scenario :technique-match :scoring-us :explain-us]))
    (println "model:" (select-keys model [:threshold :rows :medians :training-scores]))))

(deftest detect-over-events
  (events/clear!)
  (let [{:keys [model events]} @lab
        findings (anomaly/detect model events {:from (str (Instant/ofEpochMilli (at 21 0 0)))})]
    (is (seq findings))
    (is (= (set (map :request_id findings)) (set (map :request_id (events/events)))))
    (is (every? #{"anomaly"} (map :component (events/events))))))

(deftest evaluate-math
  (let [scored (concat (for [i (range 6)] {:request_id (str "a" i) :score_us 10.0})
                       (for [i (range 94)] {:request_id (str "n" i) :score_us 20.0}))
        truth (into {} (concat (for [i (range 4)] [(str "a" i) {:scenario "spray" :technique "T1110.003" :is_anomaly true}])
                               (for [i (range 4 6)] [(str "a" i) {:scenario "abuse" :technique "T1078" :is_anomaly true}])
                               [["n0" {:scenario "normal" :is_anomaly false}]]))
        findings [{:request_id "a0" :technique {:id "T1110.003"}}
                  {:request_id "a1" :technique {:id "T1110"}}
                  {:request_id "a2" :technique {:id "T1078"}}
                  {:request_id "a4" :technique {:id "T1078"}}
                  {:request_id "n0" :technique {:id "T1078"}}
                  {:request_id "n1" :technique {:id "T1078"}}]
        r (anomaly/evaluate findings scored truth)]
    (is (= {:tp 4 :fp 2 :tn 92 :fn 2} (:confusion r)))
    (is (= 6 (:positives r)))
    (is (== (/ 4 6) (:precision r)))
    (is (== (/ 4 6) (:recall r)))
    (is (< (Math/abs (- (/ 2 3) (:f1 r))) 1e-12))
    (is (== (/ 2 94) (:fpr r)))
    (is (= {"abuse" {:n 2 :detected 1 :recall 0.5} "spray" {:n 4 :detected 3 :recall 0.75}} (:per-scenario r)))
    (is (= {:n 4 :exact 0.5 :family 0.75} (:technique-match r)))
    (is (== 19.4 (get-in r [:scoring-us :mean])))
    (is (== 20.0 (get-in r [:scoring-us :p95])))
    (testing "no findings: ratios are 0.0, not errors"
      (is (= 0.0 (:precision (anomaly/evaluate [] scored truth)))))))

(deftest quantile-nearest-rank
  (is (= 99 (anomaly/quantile (range 1 101) 0.99)))
  (is (= 50 (anomaly/quantile (range 1 101) 0.5)))
  (is (= 1 (anomaly/quantile [1] 0.99)))
  (is (nil? (anomaly/quantile [] 0.5))))
