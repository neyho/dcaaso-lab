(ns lab.detector-test
  "The detector as a process, on the synthetic days of the anomaly test written as event files."
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]
   [clojure.test :refer [deftest is testing]]
   [jsonista.core :as json]
   [lab.anomaly-test :as fx]
   [lab.detector :as detector]
   [lab.events :as events]
   [lab.notify :as notify])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)
   (java.time Instant)
   (java.util Random)))

(defn write-events! [dir file evs]
  (with-open [w (io/writer (io/file dir file) :append true)]
    (doseq [e evs]
      (.write w (str (json/write-value-as-string (assoc e :component "gateway" :logged (str (Instant/now)))) "\n")))))

(deftest live-detection
  (events/clear!)
  (let [dir (.toFile (Files/createTempDirectory "detector" (make-array FileAttribute 0)))
        rnd (Random. 7)
        dates (vec (for [d (range 25)] (str (.plusDays (java.time.LocalDate/parse "2026-10-01") d))))
        opts {:train-opts {:trees 50}}
        run-tick (fn [state] (detector/tick dir state opts))]
    (spit (io/file dir "plan.ndjson") (str (json/write-value-as-string {:plan {:train_days 24 :day_dates dates}}) "\n"))
    (is (= "2026-10-25T00:00:00Z" (detector/test-start dir)))
    (doseq [d (range 1 25)] (write-events! dir "events-gateway.ndjson" (fx/normal-day rnd d)))
    (testing "before the test days: no model, no findings"
      (let [{:keys [state findings]} (run-tick {:seen #{} :delivered #{}})]
        (is (empty? findings))
        (is (nil? (:model state)))))
    (write-events! dir "events-gateway.ndjson" (concat (fx/normal-day rnd 25) (:events (fx/attacks))))
    (let [{:keys [state findings]} (run-tick {:seen #{} :delivered #{}})
          ids (set (map :request_id findings))]
      (testing "from the first test event on, the model is trained on the training days and the attacks are found"
        (is (some? (:model state)))
        (is (some #(str/starts-with? % "spray-") ids))
        (is (some #(str/starts-with? % "abuse-") ids))
        (is (some #(str/starts-with? % "replay-") ids)))
      (testing "a finding says how long it took from the event to the finding"
        (is (every? #(and (number? (:reaction_ms %)) (<= 0 (:reaction_ms %) 10000)) findings))
        (is (= (count findings) (:n (detector/reaction-stats findings)))))
      (testing "each finding is an alert in notifications.ndjson"
        (let [sent (notify/read-sent dir)]
          (is (= (count findings) (count (filter #(= "alert" (:kind %)) sent))))
          (is (every? :message sent))))
      (testing "an event is scored once: another pass finds and sends nothing new"
        (let [again (run-tick state)]
          (is (empty? (:findings again)))
          (is (= (count (notify/read-sent dir)) (count findings))))))))

(deftest notifications
  (let [e {:event "meta.mode_changed" :component "gateway" :ts "2026-10-25T10:00:00Z" :logged "2026-12-10T10:00:00.000001Z"
           :from "proactive" :to "passive" :reason "no_response"}
        n (notify/notification e)]
    (is (= ["mode" "warning"] ((juxt :kind :severity) n)))
    (is (re-find #"proactive -> passive" (:message n)))
    (is (= "info" (:severity (notify/notification (assoc e :to "proactive")))))
    (is (nil? (notify/notification {:event "gateway.request"})))
    (is (= 1 (count (notify/derive-all [e {:event "gateway.request"}]))))))
