(ns lab.notify
  "Basic notifications (sub-activity 1.7, UI & Communication): what a person should hear about, derived from
   the events: an anomaly finding is an alert, a change of the gateway's mode is a notice (the passive mode a
   warning). They are appended to notifications.ndjson in the run directory, which the dashboard shows, and,
   when a webhook URL is set (LAB_NOTIFY_WEBHOOK), posted to it as JSON. Chat and e-mail channels belong to
   activity 2."
  (:require
   [clojure.java.io :as io]
   [jsonista.core :as json]
   [lab.config :as config]
   [org.httpkit.client :as http]))

(defn id-of [e]
  (if (= "anomaly.finding" (:event e))
    (str "finding:" (:request_id e) ":" (:scored_event e))
    (str (:component e) ":" (:event e) "@" (:logged e))))

(defn notification
  "The notification for event `e`, nil when it is not one."
  [e]
  (case (:event e)
    "anomaly.finding"
    {:id (id-of e) :ts (:ts e) :kind "alert" :severity "high" :request_id (:request_id e)
     :message (format "Anomaly: %s from %s, risk %.2f (threshold %.2f)%s" (or (:entity_id e) "unknown entity") (:ip e)
                      (double (:risk e)) (double (:threshold e))
                      (if-let [t (:technique e)] (str ", " (:id t) " " (:name t)) ""))}
    "meta.mode_changed"
    {:id (id-of e) :ts (:ts e) :kind "mode" :severity (if (= "passive" (:to e)) "warning" "info")
     :message (format "Gateway %s -> %s mode (%s)" (:from e) (:to e) (:reason e))}
    nil))

(defn derive-all [evs] (vec (keep notification evs)))

(defn read-sent
  "Notifications already written to `dir`."
  [dir]
  (let [f (io/file dir "notifications.ndjson")]
    (if (.exists f)
      (with-open [r (io/reader f)]
        (into [] (keep #(try (json/read-value % json/keyword-keys-object-mapper) (catch Exception _ nil))) (line-seq r)))
      [])))

(defn deliver!
  "Appends `ns` to notifications.ndjson in `dir` and posts them to the webhook when one is set; the count.
   A webhook that does not answer does not stop the file."
  [dir ns]
  (when (seq ns)
    (with-open [w (io/writer (io/file dir "notifications.ndjson") :append true)]
      (doseq [n ns] (.write w (str (json/write-value-as-string n) "\n"))))
    (when-let [url (config/env "LAB_NOTIFY_WEBHOOK")]
      (future ; a slow webhook must not hold up the detector
        (doseq [n ns]
          @(http/request {:method :post :url url :timeout 2000 :headers {"Content-Type" "application/json"}
                          :body (json/write-value-as-string n)})))))
  (count ns))
