(ns lab.meta-security-test
  "Passive decisions and the decision log."
  (:require
   [clojure.java.io :as io]
   [clojure.test :refer [deftest is testing]]
   [lab.engine :as engine]
   [lab.meta-security :as ms])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(def copy (ms/rules-copy (engine/load-rules)))

(deftest passive-decisions
  (testing "the copy keeps the version, the role table, the data model and the label policy"
    (is (= #{:version :access :model :policy} (set (keys copy))))
    (is (= {:labels ["internal" "pii" "phi" "secret"] :acr {"internal" 0 "pii" 1 "phi" 2 "secret" 2} :passive-max "pii"}
           (:policy copy)))
    (is (= ["GET /api/me" "GET /api/resource-04/me"] (get-in copy [:access "user"]))))
  (testing "allowed only when the copy grants the roles the method and path; never CHALLENGE"
    (let [d (fn [roles method path] (ms/passive-decision copy {:sub "x" :roles roles :entity_type "HUMAN" :jti "j"} method path))]
      (is (= ["ALLOW" "passive" 1 "GET /api/me"] ((juxt :decision :mode :rules_version :permission) (d ["user"] "GET" "/api/me"))))
      (is (= "ALLOW" (:decision (d "user" "get" "/api/resource-04/me?x=1"))) "a single role string, any case, a query")
      (is (= "ALLOW" (:decision (d ["user" "auditor"] "GET" "/api/resource-04"))) "any of the roles")
      (is (= ["DENY" ["passive-not-permitted"]] ((juxt :decision #(mapv :rule (:reasons %))) (d ["user"] "GET" "/api/resource-02"))))
      (is (= "DENY" (:decision (d ["user"] "POST" "/api/me"))) "another method")
      (is (= "DENY" (:decision (d ["user"] "GET" "/api/me2"))) "prefixes match whole path segments")
      (is (= "DENY" (:decision (d [] "GET" "/api/me"))))
      (is (= "DENY" (:decision (ms/passive-decision {} {:roles ["user"]} "GET" "/api/me"))) "an empty copy allows nothing")
      (is (not-any? #(= "CHALLENGE" (:decision %))
                    (for [r [["user"] ["analyst"] ["auditor"] ["svc-01"] []]
                          p ["/api/me" "/api/resource-01" "/api/resource-04" "/nothing"]]
                      (d r "GET" p)))))))

(defn entry [i] {:kind "decision" :request_id (str "r" i) :ts "2026-10-05T09:00:00Z" :decision "ALLOW" :mode "proactive"
                 :reasons ["a" "b"] :nested {:z 1 :a [1 2.5 nil]}})

(deftest decision-log-chain
  (let [log (ms/open-log nil)
        es (mapv #(ms/append! log (entry %)) (range 5))]
    (is (= [1 2 3 4 5] (map :seq es)))
    (is (= ms/genesis (:prev (first es))))
    (is (= (map :hash (butlast es)) (map :prev (rest es))))
    (is (= {:ok true :n 5} (ms/verify-chain (ms/entries log))))
    (is (= {:ok true :n 0} (ms/verify-chain [])))
    (testing "a changed, removed, reordered or inserted entry is detected"
      (let [es (ms/entries log)]
        (is (= {:ok false :broken-at 3} (ms/verify-chain (assoc-in (vec es) [2 :decision] "DENY"))))
        (is (= {:ok false :broken-at 3} (ms/verify-chain (concat (take 2 es) (drop 3 es)))))
        (is (= {:ok false :broken-at 2} (ms/verify-chain (concat [(first es) (nth es 2) (nth es 1)] (drop 3 es)))))
        (is (= {:ok false :broken-at 1} (ms/verify-chain (rest es))) "the first entry cut off")))))

(deftest decision-log-file
  (let [dir (Files/createTempDirectory "metalog" (make-array FileAttribute 0))
        f (io/file (.toFile dir) "decisions.ndjson")
        log (ms/open-log f)]
    (doseq [i (range 3)] (ms/append! log (entry i)))
    (testing "an entry is in the file when append! returns; the file verifies after a round trip through JSON"
      (let [read (ms/read-log f)]
        (is (= 3 (count read)))
        (is (= {:ok true :n 3} (ms/verify-chain read)))))
    (ms/close-log log)
    (testing "coverage counts decisions of the given requests, not mode changes"
      (let [es (conj (ms/entries log) {:kind "mode_change" :request_id "r9"})]
        (is (= {:requests 4 :logged 3 :share 0.75} (ms/coverage es ["r0" "r1" "r2" "r3"])))
        (is (= 1.0 (:share (ms/coverage es []))))))))
