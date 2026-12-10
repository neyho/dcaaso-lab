(ns lab.main-test
  (:require
   [clojure.java.io :as io]
   [clojure.test :refer [deftest is testing]]
   [lab.ctx :as ctx]
   [lab.events]
   [lab.main :as main]
   [lab.meta-security :as ms])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(deftest trusted-proxy-ranges
  (let [in? (fn [spec addr] ((ctx/cidr spec) addr))]
    (is (in? "172.16.0.0/12" "172.18.0.5"))
    (is (not (in? "172.16.0.0/12" "172.32.0.1")))
    (is (in? "10.89.0.0/24" "10.89.0.77"))
    (is (not (in? "10.89.0.0/24" "10.89.1.77")))
    (is (in? "10.89.0.5" "10.89.0.5") "a single address")
    (is (not (in? "10.89.0.5" "10.89.0.6")))
    (is (in? "::1" "0:0:0:0:0:0:0:1") "IPv6 loopback in either spelling")
    (is (not (in? "10.0.0.0/8" "::1")) "an address of the other family")
    (is (not (in? "10.0.0.0/8" nil)))
    (is (not (in? "10.0.0.0/8" "lab.example.org")) "a host name is never resolved")
    (is (thrown? Exception (ctx/cidr "not-an-address"))))
  (testing "by default only loopback is a trusted proxy"
    (is (every? ctx/trusted-peer? ["127.0.0.1" "127.0.0.2" "0:0:0:0:0:0:0:1"]))
    (is (not-any? ctx/trusted-peer? ["100.64.1.1" "172.18.0.5" nil]))))

(deftest decision-log-continues-after-restart
  (let [dir (.toFile (Files/createTempDirectory "metalog" (make-array FileAttribute 0)))
        f (io/file dir "decisions.ndjson")
        e (fn [i] {:kind "decision" :request_id (str "r" i) :decision "ALLOW"})
        log1 (ms/open-log f)]
    (doseq [i (range 3)] (ms/append! log1 (e i)))
    (ms/close-log log1)
    (let [log2 (ms/open-log f)]
      (is (= 3 (count (ms/entries log2))) "the old entries are read back")
      (is (= 4 (:seq (ms/append! log2 (e 3)))) "the chain continues")
      (ms/close-log log2))
    (is (= {:ok true :n 4} (ms/verify-chain (ms/read-log f))))
    (testing "a tampered file is refused"
      (spit f (.replace (slurp f) "\"r1\"" "\"rX\""))
      (is (thrown-with-msg? Exception #"chain is broken" (ms/open-log f))))))

(deftest unknown-component
  (is (thrown-with-msg? Exception #"Unknown component" (main/start! "nope" (io/file "runs" "x")))))

(deftest merged-event-files
  (let [dir (.toFile (Files/createTempDirectory "events" (make-array FileAttribute 0)))
        w (fn [name lines] (spit (io/file dir name) (apply str (map #(str % "\n") lines))))]
    (w "events-gateway.ndjson" ["{\"event\":\"gateway.request\",\"ts\":\"2025-09-08T09:00:00Z\",\"logged\":\"2026-12-10T10:00:00.002000Z\"}"
                                "{\"event\":\"gateway.request\",\"ts\":\"2025-09-08T09:00:01.500Z\",\"logged\":\"2026-12-10T10:00:01.002000Z\"}"])
    (w "events-engine.ndjson" ["{\"event\":\"engine.decision\",\"ts\":\"2025-09-08T09:00:00Z\",\"logged\":\"2026-12-10T10:00:00.001000Z\"}"
                               "{\"event\":\"engine.decision\",\"ts\":\"2025-09-08T09:00:01.500Z\",\"logged\":\"2026-12-10T10:00:01.001000Z\"}"
                               "{\"event\":\"engine.deci"])
    (w "decisions.ndjson" ["{\"kind\":\"decision\"}"])
    (is (= ["engine.decision" "gateway.request" "engine.decision" "gateway.request"]
           (map :event (lab.events/read-dir dir)))
        "by simulated time, then by when it was written (a request's decision before the gateway's own entry); a half-written line and other files are skipped")
    (testing "events/events reads the directory once it is the source"
      (lab.events/use-dir! dir)
      (try (is (= 4 (count (lab.events/events))))
           (finally (lab.events/use-dir! nil))))))
