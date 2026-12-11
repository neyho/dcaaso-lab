(ns lab.dal
  "Data Access & Labeling (sub-activity 1.5, stub). The data model lives in the rules (:model):
   each attribute of an entity has a set of classification labels and may deny reading to roles;
   each path of the test service reads one entity, by default a fixed list of attributes, and a
   request may name others (?fields=a,b). Labels are ordered (:labels in the policy); an attribute
   counts at its highest label, an attribute without a label at the highest label of the scale.
   A label asks for a level of proof of identity (acr, :acr in the policy): a token that does not
   reach it gets a CHALLENGE. Attributes the roles may not read are left out of the answer."
  (:require
   [clojure.string :as str]))

(defn- rank [labels l] (.indexOf ^java.util.List labels l))

(defn label-of
  "Effective label of attribute `a`: its highest label; the highest of the scale when it has none."
  [labels a]
  (let [ls (filter #(<= 0 (rank labels %)) (:classification a))]
    (if (seq ls) (apply max-key #(rank labels %) ls) (peek labels))))

(defn acr-level
  "Proof level of a token: its acr claim as a number, 1 when absent (a password or a client secret)."
  [claims]
  (or (some-> (:acr claims) str parse-long) 1))

(defn fields-param
  "Attribute names of a ?fields= query parameter, nil when absent."
  [query-string]
  (some->> (str query-string) (re-find #"(?:^|&)fields=([^&]*)") second
           (#(str/split % #",")) (map #(str/trim (java.net.URLDecoder/decode ^String % "UTF-8"))) (remove str/blank?) distinct vec not-empty))

(defn assess
  "What the data layer allows for `roles` reading `path` (the model's :paths entry) with the attributes `requested`
   (nil: the path's defaults), measured against proof level `level`. nil when the path has no model; else
   {:fields allowed attribute names :labels label -> attribute count :required level asked for
    :reasons [...] :decision \"ALLOW\"|\"CHALLENGE\"|\"DENY\"}. Unknown attributes are a DENY; attributes the roles
   may not read are dropped (and named in the reasons); nothing left to read is a DENY."
  [{:keys [model policy]} roles path requested level]
  (when-let [{:keys [entity fields]} (get-in model [:paths path])]
    (let [labels (:labels policy)
          attrs (get-in model [:entities entity])
          requested (or requested fields)
          unknown (remove #(contains? attrs %) requested)
          denied? (fn [f] (some (set (get-in attrs [f :denied-roles :read])) roles))
          dropped (filter denied? (remove (set unknown) requested))
          allowed (vec (remove (set (concat unknown dropped)) requested))
          lbl (into {} (for [f allowed] [f (label-of labels (get attrs f))]))
          required (reduce max 0 (map #(get (:acr policy) % 0) (vals lbl)))
          top (when (seq allowed) (apply max-key #(rank labels %) (vals lbl)))
          reasons (concat
                   (for [f unknown] {:rule "unknown-attribute" :attribute f :expected entity :actual nil})
                   (for [f dropped] {:rule "attribute-denied" :attribute f :expected "role without a read deny" :actual roles})
                   (when (and (seq allowed) (< level required))
                     [{:rule "sensitivity" :attribute "acr" :expected (str ">= " required " for " top) :actual (str level)}])
                   (when (and (empty? allowed) (empty? unknown))
                     [{:rule "no-readable-attribute" :attribute entity :expected "an attribute the roles may read" :actual nil}]))]
      {:fields allowed
       :labels (frequencies (vals lbl))
       :top top
       :required required
       :reasons (vec reasons)
       :decision (cond (or (seq unknown) (empty? allowed)) "DENY"
                       (< level required) "CHALLENGE"
                       :else "ALLOW")})))

(defn- kname [k] (if (keyword? k) (subs (str k) 1) (str k)))

(defn normalize
  "Rules read back from JSON (keyword keys) with the model's entity, attribute and path names and the acr
   table's labels as strings again, as in rules.edn."
  [rules]
  (cond-> rules
    (:model rules) (update :model (fn [{:keys [entities paths]}]
                                    {:entities (into {} (for [[e as] entities] [(kname e) (update-keys as kname)]))
                                     :paths (update-keys paths kname)}))
    (get-in rules [:policy :acr]) (update-in [:policy :acr] update-keys kname)))

(defn project
  "Only the attributes `fields` of `data` (a row or a vector of rows); `data` unchanged when `fields` is nil."
  [data fields]
  (let [ks (map keyword fields)]
    (cond (nil? fields) data
          (map? data) (select-keys data ks)
          (sequential? data) (mapv #(select-keys % ks) data)
          :else data)))
