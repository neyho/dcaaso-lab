(ns lab.system-test
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [lab.cast :as cast]
   [lab.events :as events]
   [lab.idp :as idp]
   [lab.run :as run]
   [lab.sim :as sim]
   [lab.system :as system])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(def ports {:idp 18401 :engine 18402 :gateway 18403 :service 18404 :external 18405})

(def day (first (sim/business-days sim/start-date 1)))

(defn by-rid [rids evs] (filter (comp (set rids) :request_id) evs))

(deftest sessions-through-the-system
  (events/clear!)
  (let [sys (system/start! {:ports ports})
        s (sim/start! {:urls (:urls sys) :prefix "smoke"})
        rids (fn [pred] (map :request_id (filter pred @(:truth s))))
        person (first (filter #(= :analyst (:role %)) (cast/people)))
        manager (first (filter #(= :supervisor (:role %)) (cast/people)))
        partner (first (idp/external-people))
        sessions [{:kind :person :t (+ day (* 9 sim/hour)) :person (:id person) :typo false :waits [5000 500 2000]
                   :calls ["/api/me" "/api/resource-02"] :gaps [20000 20000]
                   :who {:actor (:id person) :actor_kind "human" :account (:id person) :scenario "normal" :variant "office"
                         :is_anomaly false :ip (:ip person) :ua (:user-agent person)}}
                  {:kind :partner :t (+ day (* 10 sim/hour)) :person (:id partner) :calls ["/api/me"] :gaps [30000]
                   :who {:actor (:id partner) :actor_kind "partner" :scenario "normal" :variant "federated"
                         :is_anomaly false :ip (:ip partner) :ua (:user-agent partner)}}
                  {:kind :svc-01 :t (+ day (* 2 sim/hour)) :who (sim/as-machine (sim/machine "svc-01"))
                   :start_gap 1000 :calls ["/api/resource-05"] :gaps [0]}
                  {:kind :agt-01 :t (+ day (* 11 sim/hour)) :who (sim/as-machine (sim/machine "agt-01"))
                   :calls ["/api/resource-01"] :gaps [2000]
                   :replay {:who (sim/attacker "100.100.1.1" sim/script-ua "agt-01" "token-replay" "T1550.001/T1528")
                            :delay (* 20 sim/minute) :calls ["/api/resource-01" "/api/resource-03"] :gaps [10000 10000]}}
                  {:kind :spray :t (+ day (* 3 sim/hour)) :who (sim/attacker "100.120.1.1" sim/script-ua nil "password-spray" "T1110.003")
                   :targets [(:id person) "admin"] :waits [15000 15000]}
                  {:kind :abuse :t (+ day (* 22 sim/hour)) :person (:id manager) :waits [5000 500 2000]
                   :reads ["/api/resource-01" "/api/resource-03"] :gaps [3000 3000]
                   :who (sim/attacker "100.121.1.1" sim/attacker-ua (:id manager) "valid-account-abuse" "T1078")}]]
    (try
      (doseq [x sessions] (sim/play! s x))
      (let [evs (events/events)
            of (fn [event pred] (filter #(= event (:event %)) (by-rid (rids pred) evs)))
            gw (fn [pred] (map :outcome (of "gateway.request" pred)))]
        (testing "simulated time, request id and forwarded address reach the events"
          (let [truth (into {} (map (juxt :request_id identity)) @(:truth s))
                lab-evs (filter (comp truth :request_id) evs)]
            (is (seq lab-evs))
            (is (every? #(= (:ts %) (get-in truth [(:request_id %) :sim_ts])) lab-evs))
            (is (every? #(str/starts-with? (:ip %) "100.") lab-evs))))
        (testing "person: PKCE sign-in, then the API through the gateway"
          (let [pred #(= (:id person) (:actor %))]
            (is (= "success" (last (map :outcome (of "auth.login" pred)))))
            (is (= ["success"] (map :outcome (of "auth.token" pred))))
            (is (seq (gw pred)))
            (is (every? #{"forwarded" "denied"} (gw pred)))))
        (testing "partner: OIDC federation through the external IdP, then step-up (not HR)"
          (let [pred #(= (:id partner) (:actor %))
                fed (of "auth.federation" pred)]
            (is (= ["success"] (map :outcome fed)))
            (is (= (str "external:" (:id partner)) (:entity_id (first fed))))
            (is (= (get-in sys [:urls :external]) (:external_issuer (first fed))))
            (is (every? #{"challenged"} (gw pred)))))
        (testing "machines: client credentials, no profile yet -> forwarded"
          (is (= ["forwarded"] (gw #(= "svc-01" (:actor %)))))
          (is (every? #{"forwarded"} (gw #(and (= "agt-01" (:actor %)) (= "api" (:step %)))))))
        (testing "token replay is forwarded under the initial rules (nothing to compare with)"
          (is (= ["forwarded" "forwarded"] (gw #(= "token-replay" (:scenario %)))))
          (is (= #{"100.100.1.1"} (set (map :ip (of "gateway.request" #(= "token-replay" (:scenario %)))))))
          (is (= #{"python-requests"} (set (map :device (of "gateway.request" #(= "token-replay" (:scenario %))))))))
        (testing "spray: failures from the Lagos address"
          (is (= [["failure" "invalid_credentials" "NG"] ["failure" "unknown_entity" "NG"]]
                 (map (juxt :outcome :reason :country) (of "auth.login" #(= "password-spray" (:scenario %)))))))
        (testing "account abuse: valid login from Hanoi, reads challenged by the HUMAN country default"
          (is (= ["success"] (map :outcome (of "auth.login" #(= "valid-account-abuse" (:scenario %))))))
          (is (= ["challenged" "challenged"] (gw #(= "valid-account-abuse" (:scenario %))))))
        (testing "every engine decision matches a gateway request"
          (is (= (set (map :request_id (filter #(= "gateway.request" (:event %)) evs)))
                 (set (map :request_id (filter #(= "engine.decision" (:event %)) evs)))))))
      (finally
        (sim/stop! s)
        (system/stop! sys)))))

(deftest mini-run
  (let [dir (str (Files/createTempDirectory "lab-run" (make-array FileAttribute 0)))
        r (run/run! {:run-id "smoke" :plan "test/resources/plan-smoke.ndjson" :ports ports :runs-dir dir})
        f #(io/file dir "smoke" %)
        results (edn/read-string (slurp (f "results.edn")))
        ev (get-in results [:detection :evaluation])]
    (is (every? #(.exists ^java.io.File (f %)) ["plan.ndjson" "events.ndjson" "truth.ndjson" "results.edn" "report.md"]))
    (is (= (:requests r) (count (str/split-lines (slurp (f "truth.ndjson"))))))
    (testing "rules: proposal confirmed by the operator, decisions under both versions"
      (is (= "lab-operator" (get-in results [:rules :confirmed :by])))
      (is (= 2 (get-in results [:rules :confirmed :version])))
      (is (pos? (get-in results [:decisions :before :n])))
      (is (pos? (get-in results [:decisions :after :n])))
      (is (= (get-in results [:decisions :after :n]) (get-in results [:decisions :after-under-initial :n])))
      (testing "re-learning with the confirmed coverage reproduces the logged decisions"
        (is (= (select-keys (get-in results [:decisions :after]) [:normal :attack])
               (select-keys (get-in results [:decisions :sensitivity (get-in results [:rules :proposal :opts :coverage])])
                            [:normal :attack])))))
    (testing "detector trained on training days, evaluated on test days with attacks"
      (is (pos? (get-in results [:detection :detector :rows])))
      (is (< 0 (get-in results [:detection :detector :threshold]) 1))
      (is (pos? (:positives ev)))
      (is (= #{"password-spray" "valid-account-abuse" "token-replay"} (set (keys (:per-scenario ev)))))
      (is (every? #(<= 0.0 % 1.0) ((juxt :precision :recall :f1 :fpr) ev)))
      (is (= (:n ev) (reduce + (vals (:confusion ev))))))
    (testing "baseline, engine decisions and incidents next to the detector"
      (is (= [:foreign 0] ((juxt :attacks :train-attack-days) results)))
      (is (= (:n ev) (get-in results [:baseline :evaluation :n])))
      (is (= (get-in results [:gateway :after :n]) (get-in results [:engine-detection :deny :n])))
      (is (= {"password-spray" 1 "token-replay" 1 "valid-account-abuse" 1}
             (update-vals (get-in results [:incidents :by-scenario]) :n))
          "one test day, one session of each")
      (is (= #{"password-spray/foreign" "token-replay/foreign" "valid-account-abuse/foreign"}
             (set (keys (get-in results [:incidents :by-variant]))))))
    (is (every? #(str/includes? (slurp (f "report.md")) %) ["precision" "Baseline without ML" "## Incidents" "Attack profile `:foreign`"]))))

(deftest mini-run-in-context-contaminated
  (let [dir (str (Files/createTempDirectory "lab-run" (make-array FileAttribute 0)))
        r (run/run! {:run-id "smoke-ic" :plan "test/resources/plan-smoke-ic.ndjson" :ports ports :runs-dir dir})
        train-day (first (:train-attack-dates r))]
    (is (= [:in-context 1 ["2025-09-09"]] ((juxt :attacks :train-attack-days :train-attack-dates) r)))
    (is (pos? (reduce + (vals (get-in r [:decisions :before :attack])))) "attacks on the last training day, labelled")
    (is (= {"password-spray/site-browser" 1 "token-replay/agent-exact" 1 "token-replay/agent-site" 1
            "valid-account-abuse/victim-context" 1}
           (update-vals (get-in r [:incidents :by-variant]) :n))
        "incidents count test days only")
    (is (str/includes? (slurp (io/file dir "smoke-ic" "report.md"))
                       (str "Contaminated training: the same attack plan also ran on the last training day (" train-day ")")))))
