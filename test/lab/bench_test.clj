(ns lab.bench-test
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [lab.bench :as bench])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(def ports {:idp 18501 :engine 18502 :gateway 18503 :service 18504 :external 18505})

(defn ordered? [{:keys [median p95 p99 max]}] (<= median p95 p99 max))

(deftest stats-and-load
  (let [s (bench/stats (range 1 101))]
    (is (= {:n 100 :median 50 :p95 95 :p99 99 :max 100} (dissoc s :mean))))
  (let [r (bench/load! 50 4 #(if (even? %) "a" {:outcome "b" :steps {:x 1.0}}))]
    (is (= {"a" 25 "b" 25} (:outcomes r)))
    (is (= 50 (get-in r [:ms :n])))
    (is (= 25 (get-in r [:steps :x :n])))
    (is (= 4 (:concurrency r)))))

(deftest small-bench
  (let [dir (str (Files/createTempDirectory "bench" (make-array FileAttribute 0)))
        r (bench/bench! {:id "t" :runs-dir dir :ports ports :gateway-inproc-port 18506
                         :n {:warmup 2 :pkce 6 :client-credentials 8 :decision 20 :decide-http 8 :gateway 10 :scoring-passes 1}
                         :concurrency {:auth [1 2] :decision [1 2] :decide-http [1 4] :gateway [1 4]}})]
    (testing "authentication flows succeed"
      (is (every? #(= {"token" 6} (:outcomes %)) (get-in r [:auth :pkce])))
      (is (every? #(= {"200" 8} (:outcomes %)) (get-in r [:auth :client-credentials])))
      (is (= #{:authorize :login :token} (set (keys (:steps (first (get-in r [:auth :pkce]))))))))
    (testing "decisions are ALLOW, in-process and over HTTP"
      (is (= ["verified" "ALLOW" "ALLOW" "ALLOW"] (map (comp ffirst :outcomes) (get-in r [:decision :in-process]))))
      (is (every? #(= {"200 ALLOW" 8} (:outcomes %)) (get-in r [:decision :http]))))
    (testing "every target answers 200 at every concurrency"
      (is (= 6 (count (:gateway r))))
      (is (every? #(= {"200" 10} (:outcomes %)) (:gateway r)))
      (is (every? (comp ordered? :ms) (:gateway r))))
    (testing "the gateway against a service that takes time: every cell answers 200, the service takes at least its delay"
      (is (= 8 (count (:gateway-delay r))) "two delays x two targets x two concurrency levels")
      (is (every? #(= {"200" 10} (:outcomes %)) (:gateway-delay r)))
      (is (every? #(>= (get-in % [:ms :median]) (:service-delay-ms %)) (:gateway-delay r))))
    (testing "detector timed on the bench's own traffic"
      (is (pos? (get-in r [:detector :rows])))
      (is (ordered? (get-in r [:detector :score :us]))))
    (testing "files"
      (is (= (:gateway r) (:gateway (edn/read-string (slurp (io/file dir "t" "bench.edn"))))))
      (is (str/includes? (slurp (io/file dir "t" "bench.md")) "## Gateway overhead")))))
