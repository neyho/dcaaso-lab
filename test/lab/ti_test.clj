(ns lab.ti-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.ti :as ti])
  (:import
   (java.time Instant)))

(def t (.toEpochMilli (Instant/parse "2026-10-20T03:00:00Z")))

(defn contribution [feature value median c] {:feature feature :value value :median median :contribution c})

(deftest technique-ids-exist-in-catalog
  (is (= "19.2" (:attack-version ti/attack)))
  (testing "every feed technique is in attack.edn"
    (is (every? ti/catalog (mapcat :techniques (:indicators ti/feed)))))
  (testing "every feature mapping resolves to a catalog technique"
    (is (every? #(some ti/technique %) (vals ti/by-feature))))
  (is (= {:id "T1110.003" :name "Password Spraying" :tactics ["credential-access"]
          :url "https://attack.mitre.org/techniques/T1110/003"}
         (ti/technique "T1110.003")))
  (is (nil? (ti/technique "T1110.001")) "not in the subset: fails_entity_1h falls back to T1110"))

(deftest indicator-matching
  (is (ti/in-cidr? "100.120.0.0/16" "100.120.7.7"))
  (is (not (ti/in-cidr? "100.120.0.0/16" "100.121.7.7")))
  (is (ti/in-cidr? "0.0.0.0/0" "8.8.8.8"))
  (is (ti/in-cidr? "100.90.10.10/32" "100.90.10.10"))
  (is (not (ti/in-cidr? "100.120.0.0/16" "::1")))
  (is (not (ti/in-cidr? "100.120.0.0/16" nil)))
  (is (= ["100.120.0.0/16"] (map :indicator (ti/hits {:ip "100.120.7.7" :user_agent "Mozilla/5.0" :t t}))))
  (is (= ["100.121.0.0/16" "python-requests"]
         (map :indicator (ti/hits {:ip "100.121.1.2" :user_agent "Python-Requests/2.32" :t t}))))
  (is (empty? (ti/hits {:ip "100.64.1.1" :user_agent "Mozilla/5.0" :t t})))
  (testing "indicators are not valid before :valid-from"
    (is (empty? (ti/hits {:ip "100.120.7.7" :t (.toEpochMilli (Instant/parse "2024-06-01T00:00:00Z"))})))))

(deftest techniques-from-dominant-contributions
  (let [login-fail {:event "auth.login" :outcome "failure"}
        login-ok {:event "auth.login" :outcome "success"}
        call {:event "gateway.request" :outcome "forwarded"}
        id #(:id (ti/technique-for {:contributions %1} %2 []))]
    (is (= "T1110.003" (id [(contribution "accounts_per_ip_1h" 12.0 1.0 0.2)] login-fail)))
    (is (= "T1110.003" (id [(contribution "fails_ip_1h" 12.0 0.0 0.2)] login-fail)))
    (is (= "T1110" (id [(contribution "fails_entity_1h" 6.0 0.0 0.2)] login-fail)))
    (is (= "T1550.001" (id [(contribution "token_ctx_mismatch" 1.0 0.0 0.3)] call)))
    (is (= "T1078" (id [(contribution "new_country" 1.0 0.0 0.3)] login-ok)))
    (is (= "T1078" (id [(contribution "hour_dev" 9.5 2.2 0.3)] call)))
    (testing "the most dominant mappable contribution wins"
      (is (= "T1550.001" (id [(contribution "rate_entity_10m" 9.0 2.0 0.4)
                              (contribution "token_ctx_mismatch" 1.0 0.0 0.3)
                              (contribution "new_country" 1.0 0.0 0.2)] call))))
    (testing "values below the usual level and non-positive contributions are skipped"
      (is (= "T1550.001" (id [(contribution "accounts_per_ip_1h" 0.0 1.0 0.4)
                              (contribution "token_ctx_mismatch" 1.0 0.0 0.3)] call)))
      (is (= "T1078" (id [(contribution "fails_ip_1h" 3.0 0.0 0.0)] call))))
    (testing "unusual context with failed authentication is not T1078"
      (is (= "T1110" (id [(contribution "new_country" 1.0 0.0 0.3)] login-fail))))
    (testing "TI techniques when no contribution maps"
      (is (= "T1110.003" (:id (ti/technique-for {:contributions []} login-fail [{:techniques ["T1110.003"]}])))))))

(deftest enrich-finding
  (let [row {:event "auth.login" :outcome "failure" :ip "100.120.7.7" :user_agent "python-requests/2.32" :t t}
        f (ti/enrich {:request_id "r1" :contributions [(contribution "accounts_per_ip_1h" 20.0 1.0 0.25)]} row)]
    (is (= "r1" (:request_id f)))
    (is (= #{:id :name :tactics :url} (set (keys (:technique f)))))
    (is (= "T1110.003" (get-in f [:technique :id])))
    (is (= #{"100.120.0.0/16" "python-requests"} (set (map :indicator (:ti f)))))
    (is (every? #(= "lab-simulated" (:source %)) (:ti f)))))
