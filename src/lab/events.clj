(ns lab.events
  "Event log shared by every lab component: one JSON object per line in
   runs/<run>/events.ndjson, also kept in memory for the REPL.

   Keys are snake_case keywords. Common keys:
     :ts :event :component :outcome :reason :request_id
     :entity_id :entity_type :client_id :grant_type :jti
     :ip :user_agent :device :site :country :latency_ms"
  (:require
   [clojure.java.io :as io]
   [jsonista.core :as json])
  (:import
   (java.io Writer)
   (java.time Instant)))

(defonce state (atom {:events [] :writer nil :file nil}))

(def lock (Object.))

(defn now [] (str (Instant/now)))

(defn log!
  "Appends event `m`; :ts defaults to wall-clock time. Returns the event."
  [m]
  (let [e (cond-> m (nil? (:ts m)) (assoc :ts (now)))]
    (locking lock
      (when-let [^Writer w (:writer @state)]
        (.write w (str (json/write-value-as-string e) "\n"))
        (.flush w))
      (swap! state update :events conj e))
    e))

(defn events [] (:events @state))

(defn clear! [] (swap! state assoc :events []))

(defn stop-run!
  []
  (locking lock
    (when-let [^Writer w (:writer @state)] (.close w))
    (swap! state assoc :writer nil :file nil)))

(defn start-run!
  "Logs to <dir>/events.ndjson (appending) from now on; clears the in-memory log."
  [dir]
  (stop-run!)
  (let [f (io/file dir "events.ndjson")]
    (io/make-parents f)
    (locking lock
      (swap! state assoc :events [] :writer (io/writer f :append true) :file (str f)))
    (str f)))

(defn read-file
  "Events of an NDJSON file, as maps with keyword keys."
  [f]
  (with-open [r (io/reader (io/file f))]
    (mapv #(json/read-value % json/keyword-keys-object-mapper) (remove empty? (line-seq r)))))
