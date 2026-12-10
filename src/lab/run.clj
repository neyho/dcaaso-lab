(ns lab.run
  "One lab experiment end to end: start the system, simulate the training
   days, let the engine propose context profiles and lab-operator confirm
   them, simulate the test days (with attacks, now under the learned
   profiles), train the anomaly detector on training-day events only, detect
   and evaluate on the test days next to a rule without ML and the engine's
   own decisions, per request and per incident. Writes runs/<id>/events.ndjson,
   truth.ndjson, results.edn and report.md."
  (:refer-clojure :exclude [run!])
  (:require
   [clojure.java.io :as io]
   [clojure.pprint :as pp]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.anomaly :as anomaly]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.engine :as engine]
   [lab.events :as events]
   [lab.features :as features]
   [lab.meta-security :as ms]
   [lab.sim :as sim]
   [lab.system :as system]
   [org.httpkit.client :as http])
  (:import
   (java.time Instant)))

(def approver "lab-operator")

(defn post-json [url headers body]
  (let [{:keys [status body error]} @(http/request {:method :post :url url :as :text :timeout 30000
                                                    :headers (merge {"Content-Type" "application/json"} headers)
                                                    :body (json/write-value-as-string body)})]
    (when error (throw error))
    {:status status :body (json/read-value body json/keyword-keys-object-mapper)}))

(defn propose-and-confirm!
  "Asks the engine over HTTP for a profile proposal learned from the event log,
   then confirms it as `approver`, both at simulated time `ts` (X-Sim-Time);
   the proposal as the engine keeps it. No person reviews it: this script is
   the approver."
  [{:keys [engine urls]} ts]
  (let [headers {"X-Sim-Time" ts}
        {:keys [status body]} (post-json (str (:engine urls) "/rules/proposals") headers {})
        _ (assert (= 201 status) (pr-str body))
        confirmed (post-json (str (:engine urls) "/rules/proposals/" (:id body) "/confirm") headers {:approver approver})]
    (assert (= 200 (:status confirmed)) (pr-str confirmed))
    (get @(:proposals engine) (:id body))))

;; --- summaries

(defn counts [f xs] (into (sorted-map) (frequencies (map f xs))))

(defn of-event [evs event] (filter #(= event (:event %)) evs))

(defn label
  "Truth label of a request: the attack scenario, or normal/<variant>."
  [truth rid]
  (let [{:keys [scenario variant]} (get truth rid)]
    (cond (nil? scenario) "untracked"
          (= scenario "normal") (str "normal/" variant)
          :else scenario)))

(defn table
  "Counts of (f x) over `xs`, overall, for normal vs attack, and by truth label."
  [f xs truth]
  {:n (count xs)
   :all (counts f xs)
   :normal (counts f (remove #(get-in truth [(:request_id %) :is_anomaly]) xs))
   :attack (counts f (filter #(get-in truth [(:request_id %) :is_anomaly]) xs))
   :by-label (into (sorted-map) (for [[l ys] (group-by #(label truth (:request_id %)) xs)] [l (counts f ys)]))})

(defn redecide
  "Decision `d` (an engine.decision event) taken again under `rules`."
  [rules roles-of {:keys [entity_id entity_type] :as d}]
  (:decision (engine/decide rules {:sub entity_id :entity_type entity_type :roles (roles-of entity_id)} d)))

(def coverages "Hour-window coverages compared on the same traffic." [0.9 0.95 1.0])

(defn profile-sensitivity
  "Test-day decisions `after` re-decided under profiles learned from the same
   training events `train-evs` with other hour-window coverages (opts as the
   confirmed proposal otherwise). Learning sees no labels; `truth` only splits
   the counts."
  [initial train-evs after roles-of truth opts]
  (into (sorted-map)
        (for [c coverages
              :let [p (engine/propose train-evs (assoc opts :coverage c :rules initial))
                    rules (update-in initial [:profiles :by-entity] merge (:profiles p))]]
          [c (-> (table #(redecide rules roles-of %) after truth)
                 (select-keys [:normal :attack])
                 (assoc :profiles (count (:profiles p))))])))

(defn latency
  [xs]
  (let [ms (keep :latency_ms xs)]
    (when (seq ms)
      {:n (count ms) :median (anomaly/quantile ms 0.5) :p95 (anomaly/quantile ms 0.95) :max (reduce max ms)})))

(defn latencies [evs]
  (into (sorted-map)
        (for [[k f] {"auth.login success (password, bcrypt)" #(and (= "auth.login" (:event %)) (= "idp" (:component %)) (= "success" (:outcome %)))
                     "auth.token authorization_code" #(and (= "auth.token" (:event %)) (= "idp" (:component %)) (= "authorization_code" (:grant_type %)) (= "success" (:outcome %)))
                     "auth.token client_credentials" #(and (= "auth.token" (:event %)) (= "idp" (:component %)) (= "client_credentials" (:grant_type %)) (= "success" (:outcome %)))
                     "auth.federation success" #(and (= "auth.federation" (:event %)) (= "success" (:outcome %)))
                     "engine.decision" #(= "engine.decision" (:event %))
                     "gateway.request forwarded (engine over HTTP)" #(and (= "gateway.request" (:event %)) (= "forwarded" (:outcome %)))}
              :let [l (latency (filter f evs))]
              :when l]
          [k l])))

(defn detector-summary [model]
  (-> (select-keys model [:names :medians :threshold :quantile :rows :training-scores :features])
      (assoc :forest (select-keys (:forest model) [:sample :dims :limit :seed :constant-split])
             :trees (count (get-in model [:forest :trees])))))

(defn finding-summary [truth f]
  {:request_id (:request_id f)
   :entity_id (:entity_id f)
   :scored_event (:scored_event f)
   :ts (:ts f)
   :risk (:risk f)
   :technique (get-in f [:technique :id])
   :ti (mapv :indicator (:ti f))
   :top (vec (for [c (take 3 (:contributions f))] [(:feature c) (:value c)]))
   :truth (label truth (:request_id f))})

(defn detection
  "Trains on events before `test-start`, scores the events from it on; the
   summary, the findings and the evaluation against `truth`."
  [evs test-start truth opts]
  (let [model (anomaly/train evs (assoc opts :until test-start))
        scored (anomaly/score-events model evs {:from test-start})
        found (anomaly/findings model scored)
        flagged (set (map :request_id found))]
    {:flagged flagged
     :detector (detector-summary model)
     :evaluation (anomaly/evaluate found scored truth)
     :flagged-by-label (into (sorted-map)
                             (for [[l rows] (group-by #(label truth (:request_id %)) scored)]
                               [l {:n (count rows) :flagged (count (filter (comp flagged :request_id) rows))}]))
     :flagged-by-event (into (sorted-map)
                             (for [[e rows] (group-by :event scored)]
                               [e {:n (count rows) :flagged (count (filter (comp flagged :request_id) rows))}]))
     :techniques (counts #(vector (label truth (:request_id %)) (get-in % [:technique :id])) found)
     :top-findings (->> (group-by #(label truth (:request_id %)) found)
                        (mapcat (fn [[_ fs]] (take 3 (sort-by :risk > fs))))
                        (sort-by :risk >)
                        (mapv #(finding-summary truth %)))}))

(def detection-keys [:n :positives :findings :confusion :precision :recall :f1 :fpr :per-scenario])

(defn as-detection
  "Evaluation of `flagged` (rows or requests with :request_id) among `xs`, as for the detector."
  [flagged xs truth]
  (select-keys (anomaly/evaluate flagged xs truth) detection-keys))

(defn baseline
  "Rule without ML on the detector's feature `rows`: a test row (from
   `test-start`) is flagged when its ip or its device (user-agent family)
   never appeared in a training-day row."
  [rows test-start truth]
  (let [m (features/millis test-start)
        train (filterv #(< (:t %) m) rows)
        test (filterv #(>= (:t %) m) rows)
        device (comp ctx/device :user_agent)
        ips (set (map :ip train))
        devices (set (map device train))
        found (filterv #(not (and (ips (:ip %)) (devices (device %)))) test)]
    {:rule "ip or device (user-agent family) never seen in a training-day row"
     :seen {:ips (count ips) :devices (count devices)}
     :evaluation (as-detection found test truth)
     :flagged (set (map :request_id found))}))

(def decision-sets
  "Engine decisions taken as a detection."
  (sorted-map :deny #{"DENY"} :deny-or-challenge #{"DENY" "CHALLENGE"}))

(defn attack-label
  "scenario/variant of an attack truth record, nil for normal traffic."
  [{:keys [scenario variant is_anomaly]}]
  (when is_anomaly (cond-> scenario variant (str "/" variant))))

(defn by-variant
  "Attack rows or requests of `xs` per attack-label, with how many of them
   each `flagged` set ({name #{request_id}}) holds."
  [xs truth flagged]
  (into (sorted-map)
        (for [[l ys] (group-by #(attack-label (get truth (:request_id %))) xs)
              :when l]
          [l (into {:n (count ys)} (for [[k ids] flagged] [k (count (filter (comp ids :request_id) ys))]))])))

(defn incident-of
  "Attack session of a truth record: scenario, variant, actor and simulated day."
  [{:keys [scenario variant actor sim_ts]}]
  [scenario variant actor (subs sim_ts 0 10)])

(defn incidents
  "Test-day attack sessions (incident-of truth records from `test-start`)
   grouped by (group truth-record): {:n sessions, name detected}, a session
   detected by a `flagged` set when that holds any of its requests."
  [truth test-start flagged group]
  (let [m (features/millis test-start)
        sessions (vals (group-by incident-of (filter #(and (:is_anomaly %) (>= (features/millis (:sim_ts %)) m)) (vals truth))))]
    (into (sorted-map)
          (for [[g ss] (group-by (comp group first) sessions)]
            [g (into {:n (count ss)}
                     (for [[k ids] flagged]
                       [k (count (filter #(some (comp ids :request_id) %) ss))]))]))))

(defn ablation
  "As `detection`, refit with the split rule of Liu et al. 2008 for an
   attribute constant in a node (only smaller values isolate); same rows,
   seed and threshold rule. Its findings are not logged."
  [evs test-start truth opts]
  (let [model (anomaly/train evs (assoc opts :until test-start :constant-split :one-sided))
        scored (anomaly/score-events model evs {:from test-start})]
    {:detector (detector-summary model)
     :evaluation (anomaly/evaluate (anomaly/findings model scored {:log? false}) scored truth)}))

;; --- report

(defn pct [x] (format "%.1f%%" (* 100.0 (double x))))

(defn f3 [x] (if (number? x) (format "%.3f" (double x)) (str x)))

(defn md-table [header rows]
  (str/join "\n" (concat [(str "| " (str/join " | " header) " |")
                          (str "|" (str/join "|" (repeat (count header) "---")) "|")]
                         (for [r rows] (str "| " (str/join " | " r) " |")))))

(def outcomes ["ALLOW" "CHALLENGE" "DENY"])

(defn outcome-row [l m] (into [l] (concat (for [o outcomes] (get m o 0)) [(reduce + (vals m))])))

(defn decision-section [title t]
  (str "**" title "**\n\n"
       (md-table (into ["traffic"] (concat outcomes ["total"]))
                 (concat [(outcome-row "all" (:all t)) (outcome-row "normal" (:normal t)) (outcome-row "attack" (:attack t))]
                         (for [[l m] (:by-label t)] (outcome-row (str "· " l) m))))
       "\n"))

(defn ablation-section
  [{:keys [detection ablation]}]
  (let [scenarios (distinct (mapcat (comp keys :per-scenario :evaluation) [detection ablation]))]
    (str "**Ablation: original Isolation Forest split rule.** When the chosen attribute is constant in a node, lab.forest "
         "isolates any other value, smaller or larger. In Liu et al. (2008) the split value is then that constant, so only smaller "
         "values are isolated. The detector is refit with the paper's rule (`:constant-split :one-sided`) on the same training "
         "and test rows, with the same seed (both forests draw the same random numbers, so they differ only in this rule) "
         "and the same threshold rule (quantile " (get-in detection [:detector :quantile]) " of its own training scores).\n\n"
         (md-table (concat ["split rule on a constant attribute" "threshold" "TP" "FP" "TN" "FN" "precision" "recall" "F1" "FPR"]
                           (for [s scenarios] (str "recall " s)))
                   (for [[l {:keys [detector] {:keys [confusion per-scenario] :as e} :evaluation}]
                         [["both sides (lab.forest default, used above)" detection] ["one-sided (Liu et al. 2008)" ablation]]]
                     (concat [l (f3 (:threshold detector))]
                             (map confusion [:tp :fp :tn :fn])
                             (map #(f3 (e %)) [:precision :recall :f1 :fpr])
                             (for [s scenarios] (f3 (get-in per-scenario [s :recall] 0.0))))))
         "\n\n")))

(defn detection-table
  "Confusion, ratios and recall per scenario of named evaluations [[name evaluation]]."
  [first-col named]
  (let [scenarios (sort (distinct (mapcat (comp keys :per-scenario second) named)))]
    (md-table (concat [first-col "flagged" "TP" "FP" "TN" "FN" "precision" "recall" "F1" "FPR"] (for [s scenarios] (str "recall " s)))
              (for [[l {:keys [confusion per-scenario findings] :as e}] named]
                (concat [l findings]
                        (map confusion [:tp :fp :tn :fn])
                        (map #(f3 (e %)) [:precision :recall :f1 :fpr])
                        (for [s scenarios] (f3 (get-in per-scenario [s :recall] 0.0))))))))

(defn attack-note [{:keys [attacks train-attack-days train-attack-dates]}]
  (str "Attack profile `" attacks "`: " (sim/attack-profiles attacks) ". "
       (if (pos? train-attack-days)
         (str "Contaminated training: the same attack plan also ran on the last "
              (if (= 1 train-attack-days) "training day" (str train-attack-days " training days")) " ("
              (str/join ", " train-attack-dates) "), labelled in truth; profile learning and detector training saw it without labels. ")
         "Attacks only on test days. ")))

(defn incident-section
  [{{:keys [by-scenario by-variant]} :incidents}]
  (let [scenario-of #(first (str/split % #"/" 2))
        multi (set (for [[s n] (frequencies (map scenario-of (keys by-variant))) :when (> n 1)] s))
        row (fn [l m] (into [l (:n m)] (for [k [:forest :baseline :deny :deny-or-challenge]] (str (get m k 0) "/" (:n m)))))]
    (str "## Incidents\n\n"
         "An incident is one attack session in truth: one scenario and variant, one actor, one simulated test day. "
         "It counts as detected when any of its requests is flagged: a scored row at or above the forest threshold, a row "
         "the baseline flags, a gateway request the engine denied (or denied or challenged). The password spray never "
         "reaches the gateway.\n\n"
         (md-table ["attack" "incidents" "forest" "baseline" "engine DENY" "engine DENY or CHALLENGE"]
                   (for [[s m] by-scenario
                         [l m] (cons [s m] (when (multi s)
                                             (for [[l m] by-variant :when (= s (scenario-of l))] [(str "· " l) m])))]
                     (row l m)))
         "\n\n")))

(defn report
  [{:keys [run-id days train-days seed sim-start test-start wall-s sessions rules decisions gateway detection idp latencies
           baseline engine-detection by-variant] :as r}]
  (let [{:keys [evaluation detector]} detection
        {:keys [confusion]} evaluation]
    (str
     "# DCAASO A1 lab run `" run-id "`\n\n"
     "Simulated " days " business days from " sim-start " (seed " seed "): " train-days " training days, "
     (- days train-days) " test days from " test-start ". All dates and times in this report are a simulated calendar "
     "(lab.sim), not the dates the run was executed. " (attack-note r) "Wall clock " (format "%.1f" wall-s) " s. "
     "Ports " (str/join ", " (for [[k v] (:ports r)] (str (name k) " " v))) "; Entra ID provider "
     (if (:entra r) "configured" "not configured (no tenant credentials)") ".\n\n"
     "Requests sent: " (:requests r) " (" (get-in r [:truth-counts :attack] 0) " attack requests). Sessions: "
     (str/join ", " (for [[k v] sessions] (str (name k) " " v))) ".\n\n"
     "## Identity (1.2)\n\n"
     (md-table ["event" "outcome" "count"]
               (for [[[e o] n] (:events idp)] [e o n]))
     "\n\nFederated (OIDC, external IdP) entities registered just in time: " (:jit idp) ".\n\n"
     "## Context profiles: proposal and confirmation (1.3)\n\n"
     "Proposal `" (get-in rules [:proposal :id]) "` learned from " (get-in rules [:proposal :basis :events])
     " successful token/forwarded events of the training days: " (get-in rules [:proposal :basis :entities])
     " entity profiles (of " (get-in rules [:proposal :basis :observed]) " entities observed), "
     (get-in rules [:proposal :changes]) " changes. Confirmed by `" (get-in rules [:confirmed :by])
     "`; rules version " (get-in rules [:initial-version]) " → " (get-in rules [:confirmed :version]) ". "
     "The confirmation is done by the run script (lab.run) under the name `" approver "`, with no human review of the proposal. "
     "Proposal and confirmation are logged at " (str/join " and " (distinct [(get-in rules [:proposal :created]) (get-in rules [:confirmed :at])]))
     " (simulated time: the end of the training days).\n\n"
     "Examples of learned profiles:\n\n"
     (str/join "\n" (for [[id p] (get-in rules [:examples])] (str "- `" id "` " (pr-str p))))
     "\n\n## Decisions before and after confirmation\n\n"
     (decision-section "Training days, initial rules (v1)" (:before decisions))
     "\n"
     (decision-section "Test days, learned profiles (v2)" (:after decisions))
     "\n"
     (decision-section "Same test-day requests re-decided under the initial rules (counterfactual)" (:after-under-initial decisions))
     "\nGateway outcomes, training days: " (pr-str (get-in gateway [:before :all])) "; test days: " (pr-str (get-in gateway [:after :all])) ".\n\n"
     "**Sensitivity: hour-window coverage of the learned profiles** (same training events, same test-day requests; "
     "the confirmed proposal used " (get-in rules [:proposal :opts :coverage]) ")\n\n"
     (md-table (into ["coverage" "profiles"] (concat (for [o outcomes] (str "normal " o)) (for [o outcomes] (str "attack " o))))
               (for [[c {:keys [profiles normal attack]}] (:sensitivity decisions)]
                 (into [c profiles] (concat (for [o outcomes] (get normal o 0)) (for [o outcomes] (get attack o 0))))))
     "\n\n"
     "**Engine decisions as detections** (test-day gateway requests, attack or normal from truth; the password spray "
     "never reaches the gateway)\n\n"
     (detection-table "positive decision" [["DENY" (:deny engine-detection)] ["DENY or CHALLENGE" (:deny-or-challenge engine-detection)]])
     "\n\nAttack requests per attack and variant (truth), flagged by the engine:\n\n"
     (md-table ["attack / variant" "requests" "DENY" "DENY or CHALLENGE"]
               (for [[l {:keys [n deny deny-or-challenge]}] (:requests by-variant)] [l n deny deny-or-challenge]))
     "\n\n"
     "## Anomaly detection (1.4)\n\n"
     "Isolation Forest, " (:trees detector) " trees, sample " (get-in detector [:forest :sample]) ", seed "
     (get-in detector [:forest :seed]) "; trained without labels on " (:rows detector) " training-day rows. "
     "Threshold = " (:quantile detector) " quantile of training scores = **" (f3 (:threshold detector)) "** "
     "(training p50 " (f3 (get-in detector [:training-scores :p50])) ", p95 " (f3 (get-in detector [:training-scores :p95]))
     ", max " (f3 (get-in detector [:training-scores :max])) ").\n\n"
     (md-table ["scored test rows" "attack rows" "findings" "TP" "FP" "TN" "FN" "precision" "recall" "F1" "FPR"]
               [[(:n evaluation) (:positives evaluation) (:findings evaluation) (:tp confusion) (:fp confusion) (:tn confusion) (:fn confusion)
                 (f3 (:precision evaluation)) (f3 (:recall evaluation)) (f3 (:f1 evaluation)) (f3 (:fpr evaluation))]])
     "\n\nPer attack scenario (recall):\n\n"
     (md-table ["scenario" "rows" "detected" "recall"]
               (for [[s {:keys [n detected recall]}] (:per-scenario evaluation)] [s n detected (f3 recall)]))
     "\n\n**Baseline without ML** on the same test rows: a row is flagged when its ip or its device (user-agent family) "
     "never appeared in a training-day row (seen there: " (get-in baseline [:seen :ips]) " addresses, "
     (get-in baseline [:seen :devices]) " devices).\n\n"
     (detection-table "detector" [["Isolation Forest" evaluation] ["baseline: unseen ip or device" (:evaluation baseline)]])
     "\n\nAttack rows per attack and variant (truth), flagged by each:\n\n"
     (md-table ["attack / variant" "rows" "forest" "baseline"]
               (for [[l {:keys [n forest baseline]}] (:rows by-variant)] [l n forest baseline]))
     "\n\nFlagged share by traffic label (false positives come from the normal/* rows):\n\n"
     (md-table ["label" "rows" "flagged" "share"]
               (for [[l {:keys [n flagged]}] (:flagged-by-label detection)] [l n flagged (pct (/ flagged (max 1 n)))]))
     "\n\nTechnique (ATT&CK v19.2 via lab.ti) on true positives: exact " (f3 (get-in evaluation [:technique-match :exact]))
     ", same family " (f3 (get-in evaluation [:technique-match :family])) " (n " (get-in evaluation [:technique-match :n]) "). "
     "Findings by truth label and assigned technique:\n\n"
     (md-table ["truth label" "technique" "findings"] (for [[[l t] n] (:techniques detection)] [l t n]))
     "\n\n"
     "Scoring time per event: mean " (f3 (get-in evaluation [:scoring-us :mean])) " µs, p95 " (f3 (get-in evaluation [:scoring-us :p95]))
     " µs; explanation (per finding) mean " (f3 (get-in evaluation [:explain-us :mean])) " µs.\n\n"
     "Highest-risk findings of each truth label:\n\n"
     (md-table ["risk" "event" "entity" "technique" "top contributions" "truth"]
               (for [f (:top-findings detection)]
                 [(f3 (:risk f)) (:scored_event f) (:entity_id f) (:technique f)
                  (str/join ", " (for [[k v] (:top f)] (str k "=" (f3 v)))) (:truth f)]))
     "\n\n"
     (ablation-section r)
     (incident-section r)
     "## Decision log (Meta-Security, 1.5)\n\n"
     "Every decision of the gateway is written to `decisions.ndjson` before it is carried out, each entry with the SHA-256 of the "
     "entry before it. " (get-in r [:decision-log :entries]) " entries, hash chain "
     (if (get-in r [:decision-log :chain :ok]) "intact" "**BROKEN**") "; "
     (get-in r [:decision-log :coverage :logged]) " of " (get-in r [:decision-log :coverage :requests]) " gateway requests have a decision ("
     (pct (get-in r [:decision-log :coverage :share])) "). Decided by: "
     (str/join ", " (for [[k v] (get-in r [:decision-log :by-decider])] (str k " " v))) "; mode changes: "
     (get-in r [:decision-log :mode-changes]) ".\n\n"
     "## Server-side latency from the event log (ms)\n\n"
     (md-table ["what" "n" "median" "p95" "max"]
               (for [[k {:keys [n median p95 max]}] latencies] [k n (f3 median) (f3 p95) (f3 max)]))
     "\n\nOne sequential simulator, all components in one JVM on loopback; not a load test (see lab.bench).\n\n"
     "## Reading these numbers\n\n"
     "- Traffic and attacks are synthetic (lab.sim, seeded). The three attack scenarios are the ones the features were designed for; "
     "the detection figures show the pipeline works end to end, not how it would fare against an adaptive attacker or real traffic.\n"
     "- Normal traffic carries benign noise on purpose (phone, another Croatian site, late evening, mistyped password, partners from abroad); "
     "the normal/* rows show what that noise costs in step-ups and false positives.\n"
     "- The detector threshold comes from training scores only; labels are used only to evaluate.\n"
     "- The baseline rule (unseen ip or device) needs no model. Where it matches the forest, the attacks differ from "
     "normal traffic by context alone; the forest adds something only where it catches what the lookup misses or "
     "flags less normal traffic.\n"
     (when (pos? (:train-attack-days r))
       (str "- On the contaminated training days the attacks were training traffic: the learned profiles and the "
            "forest's notion of normal include them.\n"))
     "- The profile proposal is confirmed automatically by the run script as `" approver "`; no person reviewed it.\n"
     (case (:sent-as-listed r)
       true "- The requests sent are exactly those listed in the generator's requests file.\n"
       false "- WARNING: the requests sent differ from the generator's requests file.\n"
       ""))))

;; --- run

(defn simulate!
  "Plays the plan's training days, proposes and confirms profiles at
   `test-start`, then plays its test days. {:initial :train-evs :proposal :sessions}."
  [sys s train test test-start]
  (let [initial @(get-in sys [:engine :rules])
        train-sessions (apply merge-with + (for [d train] (sim/play-day! s d)))
        train-evs (events/events)
        proposal (propose-and-confirm! sys test-start)
        test-sessions (apply merge-with + (for [d test] (sim/play-day! s d)))]
    {:initial initial :train-evs train-evs :proposal proposal
     :sessions (into (sorted-map) (merge-with + train-sessions test-sessions))}))

(defn results
  "Results of a finished simulation: identity, rules, decisions, detection."
  [sys {:keys [initial train-evs proposal sessions]} truth test-start detector]
  (let [evs (events/events)
        entities @(get-in sys [:idp :entities])
        roles-of #(get-in entities [% :roles])
        [before after] ((juxt filter remove) #(= (:version initial) (:rules_version %)) (of-event evs "engine.decision"))
        test-ms (features/millis test-start)
        [gw-before gw-after] ((juxt filter remove) #(< (features/millis (:ts %)) test-ms) (of-event evs "gateway.request"))
        profiles (:profiles proposal)
        detector-evs (remove #(= "external-idp" (:component %)) evs)
        detected (detection detector-evs test-start truth detector)
        rows (features/rows detector-evs)
        base (baseline rows test-start truth)
        engine-flagged (into (sorted-map) (for [[k os] decision-sets]
                                            [k (set (keep #(when (os (:decision %)) (:request_id %)) gw-after))]))
        flagged (merge {:forest (:flagged detected) :baseline (:flagged base)} engine-flagged)]
    {:requests (count truth)
     :truth-counts {:normal (count (remove :is_anomaly (vals truth))) :attack (count (filter :is_anomaly (vals truth)))
                    :by-label (counts #(label truth (:request_id %)) (vals truth))}
     :sessions sessions
     :idp {:events (counts (juxt :event :outcome) (filter #(and (= "idp" (:component %)) (str/starts-with? (:event %) "auth.")) evs))
           :failure-reasons (counts (juxt :event :reason) (filter #(and (= "idp" (:component %)) (= "failure" (:outcome %))) evs))
           :jit (count (filter #(= "jit" (:reason %)) (of-event evs "entity.registered")))}
     :rules {:initial-version (:version initial)
             :proposal (assoc (select-keys proposal [:id :created :opts :basis])
                              :changes (count (:changes proposal))
                              :profiles-by-type (counts #(some-> (get-in entities [% :type]) name) (keys profiles)))
             :confirmed (:confirmed proposal)
             :profiles profiles
             :examples (into (sorted-map) (select-keys profiles (concat ["svc-01" "agt-01"]
                                                                        (take 2 (remove #{"svc-01" "agt-01"} (keys profiles))))))}
     :decisions {:before (table :outcome before truth)
                 :after (table :outcome after truth)
                 :after-under-initial (table #(redecide initial roles-of %) after truth)
                 :sensitivity (profile-sensitivity initial train-evs after roles-of truth (dissoc (:opts proposal) :coverage))}
     :gateway {:before (table :outcome gw-before truth) :after (table :outcome gw-after truth)}
     :detection (dissoc detected :flagged)
     :baseline (dissoc base :flagged)
     :engine-detection (into (sorted-map) (for [[k ids] engine-flagged]
                                            [k (as-detection (filter (comp ids :request_id) gw-after) gw-after truth)]))
     :by-variant {:rows (by-variant (filter #(>= (:t %) test-ms) rows) truth (select-keys flagged [:forest :baseline]))
                  :requests (by-variant gw-after truth engine-flagged)}
     :incidents {:by-scenario (incidents truth test-start flagged :scenario)
                 :by-variant (incidents truth test-start flagged attack-label)}
     :ablation (ablation detector-evs test-start truth detector)
     :latencies (latencies evs)}))

(defn run!
  "Runs experiment :run-id over the session plan in :plan (default
   data/plan-<run-id>.ndjson, written by the plan generator): the plan's
   training days first, then its test days. Options: :ports (lab.system),
   :runs-dir, :detector (lab.anomaly train opts). Returns the results map."
  [{:keys [run-id plan ports runs-dir detector]}]
  {:pre [(string? run-id)]}
  (let [plan-file (io/file (or plan (str "data/plan-" run-id ".ndjson")))
        _ (assert (.exists plan-file) (str "no plan file " plan-file))
        {:keys [days train_days seed attacks train_attack_days day_dates]} (:header (sim/load-plan plan-file))
        dir (io/file (or runs-dir (config/get-in-config :runs-dir)) run-id)
        _ (doseq [f ["events.ndjson" "truth.ndjson" "plan.ndjson" "results.edn" "report.md" "decisions.ndjson"]] (io/delete-file (io/file dir f) true))
        events-file (events/start-run! dir)
        _ (io/copy plan-file (io/file dir "plan.ndjson"))
        t0 (System/nanoTime)
        decision-log (ms/open-log (io/file dir "decisions.ndjson"))
        sys (system/start! {:ports ports :decision-log decision-log})
        s (sim/start! {:urls (:urls sys) :plan-file plan-file :truth-file (io/file dir "truth.ndjson") :prefix run-id})
        [train test] (split-at train_days day_dates)
        test-start (str (first test) "T00:00:00Z")
        requests-file (io/file (.getParentFile plan-file) (str "requests-" run-id ".csv"))]
    (try
      (let [simulated (simulate! sys s train test test-start)
            truth (into {} (map (juxt :request_id identity)) @(:truth s))
            sent-as-listed (when (.exists requests-file) (sim/sent-as-listed? requests-file @(:truth s)))
            r (merge {:run-id run-id :days days :train-days train_days :seed seed
                      :requests-file (when (.exists requests-file) (str requests-file)) :sent-as-listed sent-as-listed
                      :attacks (keyword attacks) :train-attack-days train_attack_days
                      :train-attack-dates (vec (take-last train_attack_days train))
                      :sim-start (first day_dates) :test-start test-start
                      :ports (:ports sys) :entra (boolean (config/entra))
                      :files {:plan (str (io/file dir "plan.ndjson")) :events events-file :truth (str (io/file dir "truth.ndjson"))}}
                     (results sys simulated truth test-start (or detector {}))
                     {:decision-log (ms/summary decision-log (map :request_id (of-event (events/events) "gateway.request")))}
                     {:wall-s (/ (- (System/nanoTime) t0) 1e9)})]
        (spit (io/file dir "results.edn") (with-out-str (pp/pprint r)))
        (spit (io/file dir "report.md") (report r))
        r)
      (finally
        (sim/stop! s)
        (system/stop! sys)
        (ms/close-log decision-log)
        (events/stop-run!)))))

(defn -main
  "clojure -M -m lab.run <run-id> [plan-file]"
  [run-id & [plan]]
  (let [r (run! (cond-> {:run-id run-id} plan (assoc :plan plan)))]
    (println (str (io/file (config/get-in-config :runs-dir) run-id "report.md")))
    (println (select-keys (get-in r [:detection :evaluation]) [:precision :recall :f1 :fpr]))
    (shutdown-agents)))
