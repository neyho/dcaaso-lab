(ns lab.outage-test
  "The engine fails and returns while requests keep coming (short version of lab.outage)."
  (:require
   [clojure.java.io :as io]
   [clojure.test :refer [deftest is testing]]
   [lab.meta-security :as ms]
   [lab.outage :as outage])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(deftest engine-fails-and-returns
  (let [dir (.toFile (Files/createTempDirectory "outage" (make-array FileAttribute 0)))
        r (outage/run! {:run-id "t" :runs-dir (str dir) :ports {:idp 18601 :engine 18602 :gateway 18603 :service 18604 :external 18605}
                        :warm-ms 300 :outage-ms 1200 :gap-ms 25 :timeout-ms 400 :probe-ms 100})
        [down hang] (:cases r)]
    (testing "both failures: passive in well under 10 s, ALLOW only for what the role grants, never CHALLENGE, back to the engine"
      (is (= 2 (count (:cases r))))
      (doseq [c [down hang]]
        (is (< 0 (:switch-ms c) 10000) (:case c))
        (is (< 0 (:back-ms c) 10000) (:case c))
        (is (pos? (get (:passive-decisions c) "ALLOW" 0)))
        (is (pos? (get (:passive-decisions c) "DENY" 0)))
        (is (not (contains? (:passive-decisions c) "CHALLENGE")))
        (is (= #{200 403} (set (keys (:passive-statuses c)))))))
    (testing "an engine that hangs costs the first request about the gateway's timeout"
      (is (<= 400 (:first-request-ms hang) 1500))
      (is (< (:first-request-ms down) 400)))
    (testing "a decision for every gateway request, chain intact, four mode changes (down, back, hang, back)"
      (let [{:keys [entries chain coverage mode-changes]} (:decision-log r)]
        (is (:ok chain))
        (is (= 1.0 (:share coverage)))
        (is (= (:requests r) (:requests coverage)))
        (is (= 4 mode-changes))
        (is (= (+ (:requests r) 4) entries))))
    (testing "the two failures do not share requests: their passive decisions are all the passive decisions of the log"
      (is (= (get-in r [:decision-log :by-decider "passive"])
             (reduce + (mapcat (comp vals :passive-decisions) [down hang])))))
    (testing "the file on disk verifies as well"
      (is (:ok (ms/verify-chain (ms/read-log (io/file dir "t" "decisions.ndjson"))))))))
