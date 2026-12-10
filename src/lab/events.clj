(ns lab.events
  "Event log shared by every lab component: one JSON object per line in
   runs/<run>/events.ndjson, also kept in memory for the REPL.

   One process, one file: a component started by lab.main writes events-<component>.ndjson, and `read-dir`
   merges the files of a run directory into one log, in the order the events happened (:ts, the simulated
   time of the request, then :logged, the wall-clock time the event was written).

   Keys are snake_case keywords. Common keys:
     :ts :logged :event :component :outcome :reason :request_id
     :entity_id :entity_type :client_id :grant_type :jti
     :ip :user_agent :device :site :country :latency_ms"
  (:require
   [clojure.java.io :as io]
   [jsonista.core :as json])
  (:import
   (java.io Writer)
   (java.time Instant)))

(defonce state (atom {:events [] :writer nil :file nil :dir nil}))

(def lock (Object.))

(defn now [] (str (Instant/now)))

(defn log!
  "Appends event `m`; :ts defaults to wall-clock time, :logged is always the wall-clock time of this call.
   Returns the event."
  [m]
  (let [e (cond-> (assoc m :logged (now)) (nil? (:ts m)) (assoc :ts (now)))]
    (locking lock
      (when-let [^Writer w (:writer @state)]
        (.write w (str (json/write-value-as-string e) "\n"))
        (.flush w))
      (swap! state update :events conj e))
    e))

(declare read-dir)

(defn events
  "The event log: this process's events, or, after `use-dir!`, the merged files of that run directory."
  []
  (if-let [dir (:dir @state)] (read-dir dir) (:events @state)))

(defn clear! [] (swap! state assoc :events []))

(defn use-dir!
  "From now on `events` reads the events of every component in `dir` (nil: this process's own events again)."
  [dir]
  (swap! state assoc :dir dir))

(defn stop-run!
  []
  (locking lock
    (when-let [^Writer w (:writer @state)] (.close w))
    (swap! state assoc :writer nil :file nil)))

(defn start-run!
  "Logs to <dir>/events.ndjson, or <dir>/<file-name>, (appending) from now on; clears the in-memory log."
  ([dir] (start-run! dir "events.ndjson"))
  ([dir file-name]
  (stop-run!)
  (let [f (io/file dir file-name)]
    (io/make-parents f)
    (locking lock
      (swap! state assoc :events [] :writer (io/writer f :append true) :file (str f)))
    (str f))))

(defn read-file
  "Events of an NDJSON file, as maps with keyword keys."
  [f]
  (with-open [r (io/reader (io/file f))]
    (mapv #(json/read-value % json/keyword-keys-object-mapper) (remove empty? (line-seq r)))))

(defn- read-lines
  "Events of an NDJSON file; a line that does not parse (one still being written) is skipped."
  [f]
  (with-open [r (io/reader f)]
    (into [] (keep #(try (json/read-value % json/keyword-keys-object-mapper) (catch Exception _ nil)))
          (remove empty? (line-seq r)))))

(defn read-dir
  "Events of every events*.ndjson in `dir`, in the order they happened. The order of events with the same
   :ts and :logged is the order of the files."
  [dir]
  (let [fs (sort-by #(.getName ^java.io.File %)
                    (filter #(re-matches #"events(-[\w.]+)?\.ndjson" (.getName ^java.io.File %)) (.listFiles (io/file dir))))
        instant #(try (Instant/parse (str %)) (catch Exception _ Instant/EPOCH))]
    (vec (sort-by (juxt (comp instant :ts) (comp instant :logged)) (mapcat read-lines fs)))))
