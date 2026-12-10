(ns lab.gate-test
  (:require
   [clojure.edn :as edn]
   [clojure.test :refer [deftest is]]
   [lab.gate :as gate]))

(deftest differences-by-path
  (is (empty? (gate/differences {:a {:b 1 :c [1 2]}} {:a {:b 1 :c [1 2]}})))
  (is (= [[[:a :b] 1 2] [[:a :d] nil 3]] (gate/differences {:a {:b 1}} {:a {:b 2 :d 3}}))))

(deftest reference-holds-the-numbers-of-the-report
  (let [ref (edn/read-string (slurp gate/reference-file))]
    (is (= ["r1" "r2" "r3"] (keys ref)))
    (is (= [229 2 363 2] ((juxt :tp :fp :tn :fn) (get-in ref ["r1" :detector]))) "R1: 229 of 231 attack requests found")
    (is (= {"DENY" 79} (get-in ref ["r1" :decisions :attack])) "R1: the engine denies all 79 attack requests")
    (is (= [168 3 329 77] ((juxt :tp :fp :tn :fn) (get-in ref ["r2" :detector]))))
    (is (= [17 0 335 209] ((juxt :tp :fp :tn :fn) (get-in ref ["r3" :detector]))))))
