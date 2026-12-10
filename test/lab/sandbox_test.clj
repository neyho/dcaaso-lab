(ns lab.sandbox-test
  "The sandbox run and its check, against the components in this JVM."
  (:require
   [clojure.java.io :as io]
   [clojure.test :refer [deftest is testing]]
   [lab.events :as events]
   [lab.meta-security :as ms]
   [lab.sandbox :as sandbox]
   [lab.system :as system])
  (:import
   (java.nio.file Files)
   (java.nio.file.attribute FileAttribute)))

(def ports {:idp 18801 :engine 18802 :gateway 18803 :service 18804 :external 18805})

(defn run-one-day [dir]
  (events/start-run! dir)
  (let [log (ms/open-log (io/file dir "decisions.ndjson"))
        sys (system/start! {:ports ports :decision-log log})]
    (try
      (sandbox/play! {:run-id "r1" :days 1 :dir dir :urls (:urls sys)})
      (finally (system/stop! sys) (ms/close-log log) (events/stop-run!)))))

(deftest one-day-of-r1
  (let [dir (.toFile (Files/createTempDirectory "sandbox" (make-array FileAttribute 0)))
        r (run-one-day dir)
        v (sandbox/verify dir nil)]
    (testing "the plan's first day is played and the engine learns and confirms a proposal from the event log"
      (is (= [1 1] ((juxt :days :train-days) r)))
      (is (pos? (:requests r)))
      (is (pos? (get-in r [:proposal :basis :events])))
      (is (= "lab-operator" (get-in r [:proposal :confirmed :by]))))
    (testing "every decided gateway request has its engine decision, the decision log is intact and complete"
      (is (:ok v) (pr-str v))
      (is (pos? (get-in v [:gateway :requests])))
      (is (= (get-in v [:gateway :decided]) (get-in v [:gateway :joined]))))
    (testing "the same events are the same as themselves, and a changed decision is a difference"
      (let [events-file (io/file dir "events.ndjson")
            same (sandbox/verify dir events-file)
            altered (io/file dir "altered.ndjson")]
        (is (:ok same))
        (is (= (:requests (:reference same)) (:same (:reference same))))
        (spit altered (.replaceFirst (slurp events-file) "\"outcome\":\"forwarded\"" "\"outcome\":\"denied\""))
        (let [d (sandbox/verify dir altered)]
          (is (not (:ok d)))
          (is (= 1 (- (get-in d [:reference :requests]) (get-in d [:reference :same])))))))))

(deftest a-used-run-directory-is-refused
  (let [dir (.toFile (Files/createTempDirectory "sandbox" (make-array FileAttribute 0)))]
    (run-one-day dir)
    (let [e (try (run-one-day dir) nil (catch clojure.lang.ExceptionInfo e e))]
      (is (some? e) "a second play in the same directory would count the first one's events again")
      (is (re-find #"empty" (ex-message e))))))

(deftest broken-decision-log-is-not-ok
  (let [dir (.toFile (Files/createTempDirectory "sandbox" (make-array FileAttribute 0)))]
    (run-one-day dir)
    (spit (io/file dir "decisions.ndjson") (.replaceFirst (slurp (io/file dir "decisions.ndjson")) "\"ALLOW\"" "\"DENY\""))
    (let [v (sandbox/verify dir nil)]
      (is (not (:ok v)))
      (is (false? (get-in v [:decision-log :chain :ok]))))))
