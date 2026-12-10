(ns lab.forest-test
  (:require
   [clojure.test :refer [deftest is testing]]
   [lab.forest :as forest])
  (:import
   (java.util Random)))

(defn gaussian-cloud [seed n]
  (let [rnd (Random. seed)]
    (vec (repeatedly n #(vector (.nextGaussian rnd) (.nextGaussian rnd))))))

(deftest c-matches-paper
  (is (= 0.0 (forest/c 1)))
  (is (= 1.0 (forest/c 2)))
  (testing "c(256) = 2H(255) - 2*255/256 ~ 10.24"
    (is (< 10.2 (forest/c 256) 10.3))))

(deftest outliers-score-higher
  (let [inliers (gaussian-cloud 7 1000)
        outliers [[6.0 6.0] [-7.0 5.0] [0.0 -8.0] [9.0 0.0]]
        model (forest/fit (into inliers outliers) {:trees 100 :sample 256 :seed 42})
        inlier-scores (map #(forest/score model %) inliers)
        mean-inlier (/ (reduce + inlier-scores) (count inlier-scores))
        outlier-scores (map #(forest/score model %) outliers)]
    (is (every? #(<= 0.0 % 1.0) (concat inlier-scores outlier-scores)))
    (is (< mean-inlier 0.5) "typical points score below 0.5")
    (is (every? #(> % 0.65) outlier-scores) "isolated points score high")
    (is (every? #(> % (apply max (map (fn [p] (forest/score model p)) [[0.0 0.0] [0.5 -0.5]]))) outlier-scores))
    (testing "score grows with distance from the cloud"
      (is (< (forest/score model [0.0 0.0]) (forest/score model [2.5 2.5]) (forest/score model [6.0 6.0]))))))

(deftest deterministic-for-seed
  (let [rows (gaussian-cloud 3 300)
        a (forest/fit rows {:trees 50 :sample 128 :seed 9})
        b (forest/fit rows {:trees 50 :sample 128 :seed 9})
        c (forest/fit rows {:trees 50 :sample 128 :seed 10})]
    (is (= a b))
    (is (= (forest/score a [3.0 -3.0]) (forest/score b [3.0 -3.0])))
    (is (not= (:trees a) (:trees c)))))

(deftest small-and-constant-data
  (testing "sample is capped by the number of rows"
    (is (= 10 (:sample (forest/fit (gaussian-cloud 1 10) {:seed 1})))))
  (testing "a value never seen in a constant column isolates on either side"
    (let [rows (mapv (fn [[a _]] [a 1.0]) (gaussian-cloud 2 500))
          model (forest/fit rows {:trees 100 :seed 1})
          typical (forest/score model [0.0 1.0])]
      (is (< typical 0.5))
      (is (> (forest/score model [0.0 2.0]) (+ typical 0.15)))
      (is (> (forest/score model [0.0 0.0]) (+ typical 0.15)))))
  (is (thrown? clojure.lang.ExceptionInfo (forest/fit [[1.0]] {}))))

(deftest constant-split-option
  (let [rows (mapv (fn [[a _]] [a 1.0]) (gaussian-cloud 2 500))
        both (forest/fit rows {:trees 100 :seed 1})
        paper (forest/fit rows {:trees 100 :seed 1 :constant-split :one-sided})
        typical (forest/score both [0.0 1.0])]
    (is (= [:both :one-sided] (map :constant-split [both paper])))
    (is (= typical (forest/score paper [0.0 1.0])) "same random draws: same paths for the constant value")
    (testing ":one-sided (Liu et al. 2008) isolates only values below the constant"
      (is (> (forest/score paper [0.0 0.0]) (+ typical 0.15)))
      (is (= typical (forest/score paper [0.0 2.0]))))
    (testing ":both isolates either side"
      (is (> (forest/score both [0.0 2.0]) (+ typical 0.15))))
    (is (thrown? clojure.lang.ExceptionInfo (forest/fit rows {:constant-split :left})))))
