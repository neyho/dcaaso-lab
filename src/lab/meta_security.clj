(ns lab.meta-security
  "Meta-Security (sub-activity 1.5): the passive decision layer an enforcement
   point falls back to when the engine cannot be used, and the decision log.
   The passive layer needs no engine, no context and no AI: it allows a request
   only when the last confirmed copy of the rules grants the token's roles the
   method and path and no attribute read is labelled above the passive threshold,
   and denies everything else. It never answers CHALLENGE.
   The decision log is append-only: every entry carries the SHA-256 of the entry
   before it, so a changed, removed or reordered entry is detected by `verify-chain`."
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.dal :as dal]
   [lab.engine :as engine])
  (:import
   (java.io Writer)
   (java.security MessageDigest)))

(def genesis (apply str (repeat 64 "0")))

(defn rules-copy
  "What the passive layer keeps of the engine's rules: their version, the role -> permission table, the data model
   and the label policy (scale, highest label it may allow)."
  [rules]
  (-> (select-keys rules [:version :access :model])
      (assoc :policy (select-keys (:policy rules) [:labels :acr :passive-max]))
      (update :access update-keys name)
      dal/normalize))

(defn passive-decision
  "Decision of the passive layer for a token's `claims`, `method`, `path` and requested attributes `fields`
   (nil: the path's defaults), by the rules `copy` (see `rules-copy`): ALLOW only when the roles have the
   permission and no attribute read is labelled above the policy's :passive-max (an unlabelled one counts as
   the highest label). Same shape as an engine decision, with :mode \"passive\"."
  ([copy claims method path] (passive-decision copy claims method path nil))
  ([copy claims method path fields]
  (let [roles (let [r (:roles claims)] (if (string? r) [r] (vec r)))
        method (str/upper-case (or method "GET"))
        path (first (str/split (or path "") #"\?" 2))
        permission (engine/permitted copy roles method path)
        {:keys [labels passive-max]} (:policy copy)
        data (when permission (dal/assess copy roles path fields Long/MAX_VALUE))
        above? (and data (:top data) passive-max
                    (> (.indexOf ^java.util.List labels (:top data)) (.indexOf ^java.util.List labels passive-max)))
        allow? (and permission (not= "DENY" (:decision data)) (not above?))]
    (cond-> {:decision (if allow? "ALLOW" "DENY")
             :reasons (cond
                        (not permission)
                        [{:rule "passive-not-permitted" :attribute "permission" :expected (str method " " path) :actual roles}]
                        above?
                        (conj (:reasons data) {:rule "passive-label" :attribute "label" :expected (str "<= " passive-max) :actual (:top data)})
                        :else (vec (:reasons data)))
             :confidence 1.0
             :mode "passive"
             :entity_id (:sub claims) :entity_type (:entity_type claims) :client_id (:client_id claims)
             :jti (:jti claims) :rules_version (:version copy)}
      permission (assoc :permission permission)
      (and allow? data) (assoc :fields (:fields data) :labels (:labels data))))))

;; --- decision log

(defn- canon
  "`x` with every map sorted by key name, so the same entry always serialises to the same text."
  [x]
  (cond (map? x) (into (sorted-map) (for [[k v] x] [(name k) (canon v)]))
        (sequential? x) (mapv canon x)
        :else x))

(defn- sha256 [^String s]
  (apply str (for [b (.digest (MessageDigest/getInstance "SHA-256") (.getBytes s "UTF-8"))] (format "%02x" b))))

(defn- hash-of [entry] (sha256 (json/write-value-as-string (canon (dissoc entry :hash)))))

(defn read-log
  "Entries of a decision log file, with keyword keys."
  [file]
  (with-open [r (io/reader (io/file file))]
    (let [ls (vec (remove str/blank? (line-seq r)))
          parse #(json/read-value % json/keyword-keys-object-mapper)
          ;; a write cut short leaves a torn last line: dropped (the next append continues the chain from the entry before it)
          tail-ok (try (parse (peek ls)) true (catch Exception _ false))]
      (mapv parse (if (or tail-ok (empty? ls)) ls (pop ls))))))

(declare verify-chain)

(defn open-log
  "A decision log, in memory and, when `file` is given, in that file. An existing file is verified and
   continued, so the chain survives a restart; a broken one is refused. Every `append!` writes and
   flushes. Keep it separate from the operational event log."
  [file]
  (let [f (some-> file io/file)
        old (if (and f (.exists f)) (read-log f) [])
        check (verify-chain old)]
    (when-not (:ok check) (throw (ex-info "Decision log chain is broken" (assoc check :file (str f)))))
    (when f (io/make-parents f))
    {:file (some-> f str)
     :writer (when f (io/writer f :append true))
     :state (atom {:seq (count old) :hash (if (seq old) (:hash (peek old)) genesis) :entries old})}))

(defn append!
  "Appends `entry` (JSON values only) and returns it with :seq, :prev and :hash. The entry is
   in the file when this returns, so a decision can be carried out after it is logged."
  [{:keys [^Writer writer state]} entry]
  (locking state
    (let [{:keys [seq hash]} @state
          body (assoc entry :seq (inc seq) :prev hash)
          e (assoc body :hash (hash-of body))]
      (when writer (.write writer (str (json/write-value-as-string e) "\n")) (.flush writer))
      (swap! state #(-> % (assoc :seq (:seq e) :hash (:hash e)) (update :entries conj e)))
      e)))

(defn entries [log] (:entries @(:state log)))

(defn close-log [{:keys [^Writer writer]}] (some-> writer .close))

(defn verify-chain
  "{:ok true :n <entries>} when every entry follows its predecessor and carries the hash of its own
   content, else {:ok false :broken-at <seq of the first bad entry>}."
  [entries]
  (loop [[e & more] entries prev genesis i 1]
    (cond
      (nil? e) {:ok true :n (dec i)}
      (and (= prev (:prev e)) (= i (:seq e)) (= (:hash e) (hash-of e))) (recur more (:hash e) (inc i))
      :else {:ok false :broken-at i})))

(defn coverage
  "Share of `request-ids` that have a decision entry in `entries`: {:requests :logged :share}."
  [entries request-ids]
  (let [logged (set (keep #(when (= "decision" (:kind %)) (:request_id %)) entries))
        n (count request-ids)
        l (count (filter logged request-ids))]
    {:requests n :logged l :share (if (pos? n) (double (/ l n)) 1.0)}))

(defn summary-of
  "Entries, chain check, coverage of `request-ids`, decisions by mode and by decider, number of mode changes."
  [es request-ids]
  (let [ds (filter #(= "decision" (:kind %)) es)]
    {:entries (count es)
     :chain (verify-chain es)
     :coverage (coverage es request-ids)
     :by-mode (into (sorted-map) (frequencies (map :mode ds)))
     :by-decider (into (sorted-map) (frequencies (map :decided_by ds)))
     :mode-changes (- (count es) (count ds))}))

(defn summary [log request-ids] (summary-of (entries log) request-ids))
