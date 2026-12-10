(ns lab.detector
  "The anomaly detector as a process (sub-activity 1.7, version 2). It reads the events of all components as
   they are written (lab.events/read-dir), trains the Isolation Forest on the events before the test days of the
   plan, and from then on logs an anomaly.finding for each new event at or above the threshold. A finding
   carries :reaction_ms, the time from the moment the component logged the event (:event_logged) to the moment
   the finding was logged, and every finding and every change of the gateway's mode is a notification (lab.notify).
   An event is scored once, with the history there is when it is first seen."
  (:require
   [clojure.java.io :as io]
   [jsonista.core :as json]
   [lab.anomaly :as anomaly]
   [lab.events :as events]
   [lab.features :as features]
   [lab.notify :as notify])
  (:import
   (java.time Duration Instant)))

(def not-scored
  "Components whose events are not the lab's own traffic: the partner's IdP and the detector itself."
  #{"external-idp" "anomaly"})

(defn test-start
  "Start of the test days of the plan in `dir` (plan.ndjson, put there by lab.sandbox), nil while there is none."
  [dir]
  (let [f (io/file dir "plan.ndjson")]
    (when (.exists f)
      (with-open [r (io/reader f)]
        (let [{:keys [train_days day_dates]} (:plan (json/read-value (first (line-seq r)) json/keyword-keys-object-mapper))]
          (when (< train_days (count day_dates)) (str (nth day_dates train_days) "T00:00:00Z")))))))

(defn- ms-between [from to] (/ (.toNanos (Duration/between from to)) 1e6))

(defn tick
  "One pass over the events of `dir`. `state` is {:model :seen :delivered :test-start}; returns the new state and
   the findings logged by this pass as {:state :findings}. :train-opts are options of lab.anomaly/train."
  [dir state {:keys [train-opts]}]
  (let [state (update state :test-start #(or % (test-start dir)))
        evs (remove #(not-scored (:component %)) (events/read-dir dir))
        ts (:test-start state)
        model (or (:model state)
                  (when (and ts (some #(and (features/scorable (:event %)) (>= (features/millis (:ts %)) (features/millis ts))) evs))
                    (let [t0 (System/nanoTime)
                          m (anomaly/train evs (assoc train-opts :until ts))]
                      (events/log! {:event "detector.model_trained" :component "anomaly" :ts ts :rows (:rows m) :threshold (:threshold m)
                                    :train_ms (/ (- (System/nanoTime) t0) 1e6)})
                      m)))]
    (if-not model
      (let [fresh (remove #(contains? (:delivered state) (:id %)) (notify/derive-all evs))]
        (notify/deliver! dir fresh)
        {:state (update state :delivered into (map :id) fresh) :findings []})
      (let [scored (anomaly/score-events model evs {:from ts})
            key-of (juxt :request_id :event)
            new-rows (remove #(contains? (:seen state) (key-of %)) scored)
            logged-at (into {} (for [e evs] [[(:request_id e) (:event e)] (:logged e)]))
            found (vec (for [f (anomaly/findings model new-rows {:log? false})
                             :let [logged (get logged-at [(:request_id f) (:scored_event f)])]]
                         (events/log! (cond-> f
                                        logged (assoc :event_logged logged
                                                      :reaction_ms (ms-between (Instant/parse logged) (Instant/now)))))))
            fresh (remove #(contains? (:delivered state) (:id %)) (notify/derive-all (concat (remove #(= "anomaly.finding" (:event %)) evs) found)))]
        (notify/deliver! dir fresh)
        {:state (assoc state :model model
                       :seen (into (:seen state) (map key-of) new-rows)
                       :delivered (into (:delivered state) (map :id) fresh))
         :findings found}))))

(defn start!
  "Runs `tick` every :poll-ms (default 200) until stopped; {:stop}. Notifications already in `dir` are not sent again."
  [dir {:keys [poll-ms] :or {poll-ms 200} :as opts}]
  (let [state (atom {:seen (into #{} (comp (filter #(= "anomaly.finding" (:event %))) (map (juxt :request_id :scored_event))) (events/read-dir dir))
                     :delivered (set (map :id (notify/read-sent dir)))})
        running (atom true)
        f (future
            (while @running
              (try (swap! state #(:state (tick dir % opts)))
                   (catch Exception e (binding [*out* *err*] (println "detector:" (ex-message e)))))
              (Thread/sleep (long poll-ms))))]
    {:state state :stop #(do (reset! running false) (future-cancel f))}))

(defn reaction-stats
  "{:n :median :p95 :max} of :reaction_ms over the findings in `evs`, nil when there are none."
  [evs]
  (let [xs (vec (keep :reaction_ms (filter #(= "anomaly.finding" (:event %)) evs)))]
    (when (seq xs)
      {:n (count xs) :median (anomaly/quantile xs 0.5) :p95 (anomaly/quantile xs 0.95) :max (reduce max xs)})))
