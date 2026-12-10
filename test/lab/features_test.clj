(ns lab.features-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.features :as features]))

(def home {:ip "100.64.1.10" :site "Zagreb" :country "HR" :device "Chrome/Windows"})
(def hanoi {:ip "100.121.3.3" :site "Hanoi" :country "VN" :device "Safari/iOS"})
(def lagos {:ip "100.120.7.7" :site "Lagos" :country "NG" :device "python-requests"})
(def hr-agent {:ip "100.90.20.20" :site "Frankfurt" :country "DE" :device "agt-01"})

(defn ev [rid ts event outcome entity ctx & {:as more}]
  (merge {:request_id rid :ts ts :event event :outcome outcome :entity_id entity} ctx more))

(def events
  (concat
   (for [d (range 1 7)]
     (ev (str "ana-" d) (format "2026-10-0%dT09:00:00Z" d) "auth.login" "success" "ana" home))
   [(ev "abuse-login" "2026-10-07T02:00:00Z" "auth.login" "success" "ana" hanoi)
    (ev "abuse-token" "2026-10-07T02:01:00Z" "auth.token" "success" "ana" hanoi :jti "t-ana")
    (ev "abuse-read" "2026-10-07T02:05:00Z" "gateway.request" "forwarded" "ana" hanoi :jti "t-ana")
    (ev "spray-1" "2026-10-07T03:00:00Z" "auth.login" "failure" "ana" lagos)
    (ev "spray-2" "2026-10-07T03:00:10Z" "auth.login" "failure" "ivan" lagos)
    (ev "spray-3" "2026-10-07T03:00:20Z" "auth.login" "failure" "marko" lagos)
    (ev "spray-4" "2026-10-07T03:00:30Z" "auth.login" "failure" "nobody" lagos)
    (ev "hr-token" "2026-10-07T10:00:00Z" "auth.token" "success" "agt-01" hr-agent :jti "t-hr")
    (ev "hr-call" "2026-10-07T10:01:00Z" "gateway.request" "forwarded" "agt-01" hr-agent :jti "t-hr")
    (ev "hr-replay" "2026-10-07T10:30:00Z" "gateway.request" "forwarded" "agt-01" lagos :jti "t-hr")
    {:request_id "x" :ts "2026-10-07T10:30:00Z" :event "engine.decision" :outcome "ALLOW"}]))

(defn by-id [rows] (into {} (map (fn [r] [(:request_id r) (zipmap features/feature-names (:x r))])) rows))

(deftest only-scorable-events-in-ts-order
  (let [rows (features/rows (shuffle events))]
    (is (= (count (remove #(= "engine.decision" (:event %)) events)) (count rows)))
    (is (= (sort (map :t rows)) (map :t rows)))
    (is (= (by-id rows) (by-id (features/rows events))) "order of input does not matter")
    (is (every? #(= (count features/feature-names) (count (:x %))) rows))))

(deftest new-context-and-hours
  (let [f (by-id (features/rows events))]
    (testing "fewer than 5 prior events: no hour or novelty signal"
      (is (= 0.0 (get-in f ["ana-5" "hour_dev"])))
      (is (= 0.0 (get-in f ["ana-5" "new_country"]))))
    (testing "usual context after enough history"
      (is (= [0.0 0.0 0.0 0.0] (map (f "ana-6") ["hour_dev" "new_country" "new_site" "new_device"]))))
    (testing "valid account at night from a new country, site and device"
      (is (< 6.99 (get-in f ["abuse-login" "hour_dev"]) 7.01))
      (is (= [1.0 1.0 1.0] (map (f "abuse-login") ["new_country" "new_site" "new_device"]))))
    (testing "a new context stays new within the novelty window"
      (is (= 1.0 (get-in f ["abuse-read" "new_country"])))
      (is (= 3.0 (get-in f ["abuse-read" "rate_entity_10m"]))))
    (testing "novelty-ms 0: new only on first sight"
      (let [f0 (by-id (features/rows events {:novelty-ms 0}))]
        (is (= 1.0 (get-in f0 ["abuse-login" "new_country"])))
        (is (= 0.0 (get-in f0 ["abuse-token" "new_country"])))))))

(deftest password-spray
  (let [f (by-id (features/rows events))]
    (is (= [1.0 2.0 3.0 4.0] (map #(get-in f [% "accounts_per_ip_1h"]) ["spray-1" "spray-2" "spray-3" "spray-4"])))
    (is (= [1.0 2.0 3.0 4.0] (map #(get-in f [% "fails_ip_1h"]) ["spray-1" "spray-2" "spray-3" "spray-4"])))
    (is (= 1.0 (get-in f ["spray-1" "fails_entity_1h"])))
    (is (= 1.0 (get-in f ["spray-1" "new_country"])) "ana has history: Lagos is new")
    (is (= 0.0 (get-in f ["spray-2" "new_country"])) "ivan has no history")
    (testing "failures leave the history untouched and age out after an hour"
      (let [later (features/rows (concat events [(ev "ana-later" "2026-10-07T04:30:00Z" "auth.login" "success" "ana" lagos)]))
            g (by-id later)]
        (is (= 1.0 (get-in g ["ana-later" "new_country"])))
        (is (= 0.0 (get-in g ["ana-later" "fails_entity_1h"])))
        (is (= 1.0 (get-in g ["ana-later" "accounts_per_ip_1h"])))))))

(deftest token-context-mismatch
  (let [f (by-id (features/rows events))]
    (is (= 0.0 (get-in f ["hr-call" "token_ctx_mismatch"])))
    (is (= 1.0 (get-in f ["hr-replay" "token_ctx_mismatch"])))
    (is (= 0.0 (get-in f ["abuse-read" "token_ctx_mismatch"])) "same context as its token")))

(deftest circular-hours
  (is (= 2.0 (features/circular-distance 23.0 1.0)))
  (is (= 12.0 (features/circular-distance 0.0 12.0)))
  (let [unit (fn [h] (let [a (/ (* 2 Math/PI h) 24)] {:sin (Math/sin a) :cos (Math/cos a)}))
        history (merge-with + (unit 23.0) (unit 1.0))]
    (is (< (features/circular-distance (features/usual-hour history) 0.0) 1e-9)
        "mean of 23:00 and 01:00 is midnight, not noon")))

(deftest reads-feature-sets
  (let [read (fn [rid ts resource] (ev rid ts "gateway.request" "forwarded" "ana" home :jti "t" :resource resource))
        evs (concat (for [d (range 1 7)] (read (str "me-" d) (format "2026-10-0%dT09:00:00Z" d) "/api/me"))
                    [(read "r1" "2026-10-07T09:00:00Z" "/api/me")
                     (read "r2" "2026-10-07T09:01:00Z" "/api/resource-01")
                     (read "r3" "2026-10-07T09:02:00Z" "/api/resource-03")
                     (read "r4" "2026-10-07T09:03:00Z" "/api/resource-01")
                     (read "late" "2026-10-07T09:20:00Z" "/api/resource-03")])
        by-set (fn [fs] (let [names (features/names-of {:feature-set fs})]
                          (into {} (for [r (features/rows evs {:feature-set fs})] [(:request_id r) (zipmap names (:x r))]))))
        v1 (by-set :v1) reads (by-set :reads) breadth (by-set :breadth)]
    (testing "the sets are the ZNS2 features plus what is read; the first nine columns are the ones of v1"
      (is (= 9 (count (features/names-of {}))))
      (is (= 11 (count (features/names-of {:feature-set :reads}))))
      (is (= 10 (count (features/names-of {:feature-set :breadth}))))
      (is (= features/feature-names (features/names-of {:feature-set :v1})))
      (is (= (map #(select-keys % features/feature-names) (vals (into (sorted-map) v1)))
             (map #(select-keys % features/feature-names) (vals (into (sorted-map) reads))))))
    (testing "new_resource: the first request of a resource the entity has not requested before (for an hour)"
      (is (= [0.0 0.0 1.0 1.0 1.0 1.0] (map #(get-in reads [% "new_resource"]) ["me-6" "r1" "r2" "r3" "r4" "late"]))
          "like the other novelty features, a resource stays new for an hour after its first use: r4 repeats r2, late repeats r3"))
    (testing "resources_10m: different resources in the last ten minutes, this request included"
      (is (= [1.0 1.0 2.0 3.0 3.0 1.0] (map #(get-in breadth [% "resources_10m"]) ["me-6" "r1" "r2" "r3" "r4" "late"]))))))
