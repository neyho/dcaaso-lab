(ns lab.sandbox
  "The sandbox run (sub-activity 1.6, and the start of the integrated event flow of 2.1): a plan played against
   components that run as separate containers, whose events all go to one directory (lab.events/read-dir), and a
   check of what came out.
     clojure -M -m lab.main sim <run-id> [days]      play the plan (the first `days` days; default all)
     clojure -M -m lab.main verify <run-id> [reference-events.ndjson]"
  (:require
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [clojure.set :as set]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.anomaly :as anomaly]
   [lab.config :as config]
   [lab.detector :as detector]
   [lab.events :as events]
   [lab.features :as features]
   [lab.meta-security :as ms]
   [lab.run :as run]
   [lab.sim :as sim]))

(defn urls [] (into {} (for [k [:idp :external :engine :service :gateway]] [k (config/url k)])))

(defn propose-and-confirm!
  "The engine learns a profile proposal from the merged event log and `run/approver` confirms it, at simulated
   time `ts`; the engine's answer to the confirmation."
  [urls ts]
  (let [headers {"X-Sim-Time" ts}
        {:keys [status body]} (run/post-json (str (:engine urls) "/rules/proposals") headers {})
        _ (assert (= 201 status) (pr-str body))
        confirmed (run/post-json (str (:engine urls) "/rules/proposals/" (:id body) "/confirm") headers {:approver run/approver})]
    (assert (= 200 (:status confirmed)) (pr-str confirmed))
    (:body confirmed)))

(defn play!
  "Plays plan data/plan-<run-id>.ndjson against the components at :urls (default: their lab.config URLs): the
   training days, then the profile proposal and its confirmation, then the test days; with :days, only the first
   days of the plan (the proposal then comes after the last of them). Truth goes to truth.ndjson in :dir, a
   summary to sandbox.edn; the summary. A directory that already holds requests of this plan (an earlier play)
   is refused: their events would be counted with the new ones."
  [{:keys [run-id days dir urls] :or {urls (urls)}}]
  (when (or (.exists (io/file dir "plan.ndjson"))
            (some #(some-> (:request_id %) (str/starts-with? (str run-id "-"))) (events/read-dir dir)))
    (throw (ex-info (str "The run directory " dir " already holds a play (of plan " run-id " or another) from an earlier run; start from an empty one "
                         "(docker compose down -v, or kubectl delete -k k8s and apply it again)")
                    {:dir (str dir) :run-id run-id})))
  (let [plan-file (io/file (str "data/plan-" run-id ".ndjson"))
        {:keys [train_days day_dates]} (:header (sim/load-plan plan-file))
        n (min (or days (count day_dates)) (count day_dates))
        propose-at (str (nth day_dates (min n train_days (dec (count day_dates)))) "T00:00:00Z")
        truth-file (io/file dir "truth.ndjson")
        _ (io/delete-file truth-file true)
        _ (io/copy plan-file (io/file dir "plan.ndjson"))
        s (sim/start! {:urls urls :plan-file plan-file :truth-file truth-file :prefix run-id})
        t0 (System/nanoTime)]
    (try
      (let [[train test] (split-at train_days (take n day_dates))
            sessions (apply merge-with + (for [d train] (sim/play-day! s d)))
            proposal (propose-and-confirm! urls propose-at)
            sessions (apply merge-with + sessions (for [d test] (sim/play-day! s d)))
            r {:run-id run-id :days n :train-days (count train) :requests (count @(:truth s))
               :sessions (into (sorted-map) sessions)
               :proposal (-> (select-keys proposal [:id :basis :confirmed]) (assoc :changes (count (:changes proposal))))
               :wall-s (/ (- (System/nanoTime) t0) 1e9)}]
        (spit (io/file dir "sandbox.edn") (with-out-str (pp/pprint r)))
        r)
      (finally (sim/stop! s)))))

;; --- verification

(def signature-keys
  "What of an event must be the same wherever the components run: not times of writing, durations or token ids."
  [:event :component :outcome :reason :decision :status :entity_id :entity_type :grant_type :resource :method
   :ts :ip :user_agent :device :site :country :confidence :risk :rules_version :reasons])

(defn signature [e] (select-keys e signature-keys))

(defn by-request
  "request id -> the signatures of its events, in the order they happened; findings of the detector, which
   reads the events afterwards, are not part of what the components did."
  [evs rids]
  (let [rids (set rids)]
    (reduce (fn [m e] (cond-> m (and (rids (:request_id e)) (not= "anomaly" (:component e)))
                              (update (:request_id e) (fnil conj []) (signature e))))
            {} evs)))

(defn read-truth [dir]
  (with-open [r (io/reader (io/file dir "truth.ndjson"))]
    (mapv #(json/read-value % json/keyword-keys-object-mapper) (remove empty? (line-seq r)))))

(defn live-detection
  "The findings the detector process logged against those of the batch detection (the model trained on the
   training days, every event of the test days scored with the whole history) over the same events, and how
   quickly it reacted: for all findings, and for those on events the detector saw after its model was ready.
   nil when the plan's test days were not played."
  [dir evs truth]
  (when-let [ts (detector/test-start dir)]
    (when (some #(>= (features/millis (:sim_ts %)) (features/millis ts)) truth)
      (let [input (remove #(detector/not-scored (:component %)) evs)
            by-id (into {} (map (juxt :request_id identity)) truth)
            model (anomaly/train input {:until ts})
            scored (anomaly/score-events model input {:from ts})
            batch (anomaly/findings model scored {:log? false})
            live (filter #(= "anomaly.finding" (:event %)) evs)
            ready (some #(when (= "detector.model_trained" (:event %)) (:logged %)) evs)
            after-ready (filter #(and ready (:event_logged %) (pos? (compare (:event_logged %) ready))) live)
            ids #(set (map :request_id %))]
        {:live {:findings (count live) :confusion (:confusion (anomaly/evaluate live scored by-id))}
         :batch {:findings (count batch) :confusion (:confusion (anomaly/evaluate batch scored by-id))}
         :only-live (count (set/difference (ids live) (ids batch)))
         :only-batch (count (set/difference (ids batch) (ids live)))
         :reaction-ms {:all (detector/reaction-stats live) :after-model-ready (detector/reaction-stats after-ready)}}))))

(defn wait-for-detector
  "Waits (at most `wait-ms`) until the detector process has logged the findings of every test event the
   simulator sent, i.e. until its findings are those of the batch detection; the milliseconds waited."
  [dir wait-ms]
  (let [t0 (System/currentTimeMillis)
        truth (read-truth dir)]
    (loop []
      (let [d (live-detection dir (events/read-dir dir) truth)
            waited (- (System/currentTimeMillis) t0)]
        (if (or (nil? d) (zero? (+ (:only-live d) (:only-batch d))) (> waited wait-ms))
          waited
          (do (Thread/sleep 250) (recur)))))))

(defn verify
  "Checks the sandbox run in `dir`:
   - every gateway request that was decided has the engine's decision under the same request id and token id;
   - the gateway's decision log is an intact chain with an entry for every gateway request;
   - with `reference` (the events.ndjson of an in-process run of the same plan), every request has the same
     events, with the same content, as in that run;
   - when the test days were played, the detector process logged findings (see `live-detection`).
   {:ok ... :gateway :decision-log :reference :detector}."
  ([dir reference] (verify dir reference 15000))
  ([dir reference wait-ms]
  (let [waited (wait-for-detector dir wait-ms)
        evs (events/read-dir dir)
        rids (map :request_id (read-truth dir))
        gw (filter #(= "gateway.request" (:event %)) evs)
        decided (filter :decision gw)
        engine-by-rid (into {} (keep #(when (= "engine.decision" (:event %)) [(:request_id %) %])) evs)
        joined (filter #(let [d (engine-by-rid (:request_id %))] (and d (= (:jti d) (:jti %)) (= (:outcome d) (:decision %)))) decided)
        log-file (io/file dir "decisions.ndjson")
        log (when (.exists log-file) (ms/summary-of (ms/read-log log-file) (map :request_id gw)))
        ref (when reference
              (let [mine (by-request evs rids)
                    theirs (by-request (events/read-file reference) rids)
                    all (sort (set (concat (keys mine) (keys theirs))))
                    different (vec (remove #(= (mine %) (theirs %)) all))]
                {:requests (count all) :same (- (count all) (count different))
                 :different (vec (for [rid (take 5 different)] {:request_id rid :container (mine rid) :reference (theirs rid)}))}))
        r {:requests (count rids)
           :gateway {:requests (count gw) :decided (count decided) :joined (count joined)}
           :decision-log log
           :reference ref
           :detector (some-> (live-detection dir evs (read-truth dir)) (assoc :waited-ms waited))}
        d (:detector r)]
    (assoc r :ok (boolean (and (seq gw)
                               (= (count decided) (count joined))
                               (some-> log :chain :ok)
                               (= 1.0 (some-> log :coverage :share))
                               (or (nil? ref) (= (:requests ref) (:same ref)))
                               (or (nil? d)
                                   (and (zero? (+ (:only-live d) (:only-batch d)))
                                        (< (get-in d [:reaction-ms :all :max]) 2000)))))))))
