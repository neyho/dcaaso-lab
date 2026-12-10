(ns lab.anomaly
  "Unsupervised anomaly detector: an Isolation Forest over lab.features rows,
   a threshold taken from the training score distribution (no labels),
   per-feature contributions, ATT&CK/TI enrichment, and evaluation against
   the simulator's ground truth."
  (:require
   [clojure.string :as str]
   [lab.events :as events]
   [lab.features :as features]
   [lab.forest :as forest]
   [lab.ti :as ti]))

(def defaults
  "quantile: share of training events scored below the alert threshold.
   constant-split: lab.forest split rule for an attribute constant in a node."
  {:trees 100 :sample 256 :seed 20261006 :quantile 0.99 :constant-split :both})

(defn quantile
  "Nearest-rank q-quantile of `xs` (an observed value), nil when empty."
  [xs q]
  (let [v (vec (sort xs))
        n (count v)]
    (when (pos? n)
      (nth v (-> (Math/ceil (* q n)) long dec (max 0) (min (dec n)))))))

(defn- since [rows from] (if from (let [m (features/millis from)] (filterv #(>= (:t %) m) rows)) rows))

(defn- before [rows until] (if until (let [m (features/millis until)] (filterv #(< (:t %) m) rows)) rows))

(defn train
  "Model learned without labels from the rows of `events` (before :until,
   when given): {:forest :names :medians :threshold :quantile :features :rows}.
   Opts: :trees :sample :seed :constant-split :quantile :until, and lab.features opts."
  ([events] (train events {}))
  ([events opts]
   (let [{:keys [until] q :quantile :as opts} (merge defaults opts)
         fopts (merge features/defaults (select-keys opts (keys features/defaults)))
         names (features/names-of fopts)
         xs (mapv :x (before (features/rows events fopts) until))
         model (forest/fit xs opts)
         scores (mapv #(forest/score model %) xs)]
     {:forest model
      :names names
      :medians (mapv (fn [i] (quantile (map #(nth % i) xs) 0.5)) (range (count names)))
      :threshold (quantile scores q)
      :quantile q
      :features fopts
      :rows (count xs)
      :training-scores {:p50 (quantile scores 0.5) :p95 (quantile scores 0.95) :max (reduce max scores)}})))

(defn score
  "{:risk :contributions [{:feature :value :median :contribution}]} of a
   feature row. A contribution is the drop in risk when that feature alone is
   replaced by its training median; sorted largest first."
  [{:keys [forest names medians]} {:keys [x]}]
  (let [x (vec x)
        risk (forest/score forest x)]
    {:risk risk
     :contributions (->> (map (fn [i feature v m]
                                {:feature feature
                                 :value v
                                 :median m
                                 :contribution (if (== v m) 0.0 (- risk (forest/score forest (assoc x i m))))})
                              (range) names x medians)
                         (sort-by :contribution >)
                         vec)}))

(defn- elapsed-us [t0] (/ (- (System/nanoTime) t0) 1000.0))

(defn score-events
  "Scored rows of `events` (from :from on, when given; earlier events still
   build the history): each row plus :risk and :score_us; rows at or above
   the threshold also get :contributions and :explain_us."
  ([model events] (score-events model events {}))
  ([{:keys [forest threshold] :as model} events {:keys [from]}]
   (mapv (fn [{:keys [x] :as row}]
           (let [t0 (System/nanoTime)
                 risk (forest/score forest x)
                 row (assoc row :risk risk :score_us (elapsed-us t0))]
             (if (>= risk threshold)
               (let [t1 (System/nanoTime)
                     s (score model row)]
                 (assoc row :contributions (:contributions s) :explain_us (elapsed-us t1)))
               row)))
         (since (features/rows events (:features model)) from))))

(defn findings
  "Scored rows at or above the threshold, enriched by lab.ti as anomaly.finding
   events and logged unless :log? is false."
  ([model scored] (findings model scored {}))
  ([{:keys [threshold] :as model} scored {:keys [log?] :or {log? true}}]
   (vec (for [{:keys [risk] :as row} scored
              :when (>= risk threshold)]
          (cond-> (ti/enrich {:event "anomaly.finding"
                              :component "anomaly"
                              :ts (:ts row)
                              :request_id (:request_id row)
                              :entity_id (:entity_id row)
                              :scored_event (:event row)
                              :ip (:ip row)
                              :risk risk
                              :threshold threshold
                              :contributions (filterv (comp pos? :contribution)
                                                      (or (:contributions row) (:contributions (score model row))))}
                             row)
            log? events/log!)))))

(defn detect
  "Findings over `events` (opts as score-events)."
  ([model events] (detect model events {}))
  ([model events opts] (findings model (score-events model events opts))))

(defn- ratio [a b] (if (pos? b) (double (/ a b)) 0.0))

(defn- family [id] (first (str/split (str id) #"\.")))

(defn- technique-ids [t] (if (string? t) (str/split t #"\s*/\s*") (map str t)))

(defn evaluate
  "Detection quality of `findings` over all `scored` rows against `truth`
   (request_id -> {:scenario :technique :is_anomaly}; rows without truth
   count as normal). Undefined ratios are 0.0."
  [findings scored truth]
  (let [flagged (set (map :request_id findings))
        anomalous? #(boolean (get-in truth [% :is_anomaly]))
        cells (frequencies (map (fn [{:keys [request_id]}] [(anomalous? request_id) (contains? flagged request_id)]) scored))
        [tp fp tn fn'] (map #(get cells % 0) [[true true] [false true] [false false] [true false]])
        precision (ratio tp (+ tp fp))
        recall (ratio tp (+ tp fn'))
        positives (filter (comp anomalous? :request_id) scored)
        hits (for [{:keys [request_id technique]} findings
                   :when (anomalous? request_id)
                   :let [expected (technique-ids (get-in truth [request_id :technique]))
                         id (:id technique)]]
               {:exact (boolean (some #{id} expected))
                :family (boolean (some #(= (family id) (family %)) expected))})
        us (keep :score_us scored)
        explain-us (keep :explain_us scored)]
    {:n (count scored)
     :positives (count positives)
     :findings (count findings)
     :confusion {:tp tp :fp fp :tn tn :fn fn'}
     :precision precision
     :recall recall
     :f1 (ratio (* 2 precision recall) (+ precision recall))
     :fpr (ratio fp (+ fp tn))
     :per-scenario (into (sorted-map)
                         (for [[s rows] (group-by #(or (get-in truth [(:request_id %) :scenario]) "unknown") positives)
                               :let [d (count (filter (comp flagged :request_id) rows))]]
                           [s {:n (count rows) :detected d :recall (ratio d (count rows))}]))
     :technique-match {:n (count hits)
                       :exact (ratio (count (filter :exact hits)) (count hits))
                       :family (ratio (count (filter :family hits)) (count hits))}
     :scoring-us {:n (count us)
                  :mean (ratio (reduce + 0.0 us) (count us))
                  :p95 (or (quantile us 0.95) 0.0)}
     :explain-us {:n (count explain-us)
                  :mean (ratio (reduce + 0.0 explain-us) (count explain-us))
                  :p95 (or (quantile explain-us 0.95) 0.0)}}))
