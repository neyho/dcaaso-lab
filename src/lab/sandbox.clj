(ns lab.sandbox
  "The sandbox run (sub-activity 1.6, and the start of the integrated event flow of 2.1): a plan played against
   components that run as separate containers, whose events all go to one directory (lab.events/read-dir), and a
   check of what came out.
     clojure -M -m lab.main sim <run-id> [days]      play the plan (the first `days` days; default all)
     clojure -M -m lab.main verify <run-id> [reference-events.ndjson]"
  (:require
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.events :as events]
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
   summary to sandbox.edn; the summary."
  [{:keys [run-id days dir urls] :or {urls (urls)}}]
  (let [plan-file (io/file (str "data/plan-" run-id ".ndjson"))
        {:keys [train_days day_dates]} (:header (sim/load-plan plan-file))
        n (min (or days (count day_dates)) (count day_dates))
        propose-at (str (nth day_dates (min n train_days (dec (count day_dates)))) "T00:00:00Z")
        truth-file (io/file dir "truth.ndjson")
        _ (io/delete-file truth-file true)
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

(defn verify
  "Checks the sandbox run in `dir`:
   - every gateway request that was decided has the engine's decision under the same request id and token id;
   - the gateway's decision log is an intact chain with an entry for every gateway request;
   - with `reference` (the events.ndjson of an in-process run of the same plan), every request has the same
     events, with the same content, as in that run.
   {:ok ... :gateway :decision-log :reference}."
  [dir reference]
  (let [evs (events/read-dir dir)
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
           :reference ref}]
    (assoc r :ok (boolean (and (seq gw)
                               (= (count decided) (count joined))
                               (some-> log :chain :ok)
                               (= 1.0 (some-> log :coverage :share))
                               (or (nil? ref) (= (:requests ref) (:same ref))))))))
