(ns lab.engine
  "Contextual access decisions (sub-activity 1.3). Roles grant permissions;
   context profiles (entity -> role -> entity type) say when, where and from
   which device an entity normally works; a risk score can only escalate.
   Profiles are learned from the event log as proposals that a person confirms."
  (:require
   [clojure.edn :as edn]
   [clojure.java.io :as io]
   [clojure.set :as set]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.ctx :as ctx]
   [lab.dal :as dal]
   [lab.events :as events]
   [lab.jwt :as jwt]
   [org.httpkit.server :as http])
  (:import
   (java.time Instant LocalDateTime OffsetDateTime ZoneOffset)
   (java.util UUID)))

(defn load-rules
  "Rules from an EDN source, by default resources/lab/rules.edn."
  ([] (load-rules (io/resource "lab/rules.edn")))
  ([src] (edn/read-string (slurp src))))

(def levels ["ALLOW" "CHALLENGE" "DENY"])

(defn worst [a b] (if (> (.indexOf ^java.util.List levels b) (.indexOf ^java.util.List levels a)) b a))

(defn ms [t0] (/ (Math/round (/ (- (System/nanoTime) t0) 1e3)) 1e3))

(defn instant
  [ts]
  (cond
    (instance? Instant ts) ts
    (string? ts) (or (try (Instant/parse ts) (catch Exception _))
                     (try (.toInstant (OffsetDateTime/parse ts)) (catch Exception _))
                     (try (.toInstant (LocalDateTime/parse ts) ZoneOffset/UTC) (catch Exception _)))))

(defn hour "UTC hour of a timestamp, nil when absent or unreadable." [ts]
  (some-> ^Instant (instant ts) (.atOffset ZoneOffset/UTC) .getHour))

(defn in-hours?
  "`h` in [from to); wraps midnight when from > to."
  [[from to] h]
  (if (< from to) (and (<= from h) (< h to)) (or (>= h from) (< h to))))

(defn permitted
  "First permission of `roles` that covers `method` `path`; prefixes match whole segments."
  [rules roles method path]
  (first (for [role roles
               p (get-in rules [:access role])
               :let [[m prefix] (str/split p #" " 2)]
               :when (and (#{method "*"} m)
                          (or (= path prefix)
                              (str/starts-with? path (cond-> prefix (not (str/ends-with? prefix "/")) (str "/")))))]
           p)))

(defn profile-for
  "[level key profile] of the first profile found by entity, role, entity type."
  [{:keys [profiles]} {:keys [sub roles entity_type]}]
  (or (some->> (get-in profiles [:by-entity sub]) (vector "entity" sub))
      (some (fn [r] (some->> (get-in profiles [:by-role r]) (vector "role" r))) roles)
      (when entity_type
        (some->> (get-in profiles [:by-type (name entity_type)]) (vector "type" (name entity_type))))))

(def attributes [[:hours "hour"] [:countries "country"] [:sites "site"] [:devices "device"]])

(defn check
  "Profile attributes against the context: :usual, :unusual or :missing."
  [profile ctx]
  (for [[k attr] attributes
        :let [expected (get profile k)]
        :when expected
        :let [v (if (= k :hours) (hour (:ts ctx)) (get ctx (keyword attr)))
              v (when-not (and (string? v) (str/blank? v)) v)]]
    {:attribute attr
     :expected expected
     :actual v
     :status (cond
               (nil? v) :missing
               (if (= k :hours) (in-hours? expected v) (contains? (set expected) v)) :usual
               :else :unusual)}))

(defn- step-up
  "CHALLENGE asks for a stronger proof of identity, and a token that says the person gave a second factor (acr 2)
   is that proof: the decision becomes ALLOW, with the reasons that asked for it and the step-up. DENY stays."
  [{:keys [decision] :as result} claims]
  (if (and (= "CHALLENGE" decision) (<= 2 (dal/acr-level claims)))
    (-> result
        (assoc :decision "ALLOW")
        (update :reasons conj {:rule "step-up" :attribute "acr" :expected "2" :actual (str (:acr claims))}))
    result))

(defn decide
  "Pure decision for a token's `claims` in context `ctx` (:ts :country :site
   :device :resource :method, optional :risk 0..1):
   {:decision \"ALLOW\"|\"CHALLENGE\"|\"DENY\" :reasons [{:rule :attribute :expected :actual}] :confidence}."
  [rules claims ctx]
  (let [method (str/upper-case (or (:method ctx) "GET"))
        path (first (str/split (or (:resource ctx) "") #"\?" 2))
        roles (let [r (:roles claims)] (if (string? r) [r] (vec r)))
        policy (:policy rules)]
    (if-let [permission (permitted rules roles method path)]
      (let [[level k profile] (profile-for rules (assoc claims :roles roles))
            checks (check profile ctx)
            {unusual :unusual missing :missing} (group-by :status checks)
            by-count (:unusual policy)
            base (cond-> (nth by-count (min (count unusual) (dec (count by-count))))
                   (seq missing) (worst (:missing policy)))
            risk (:risk ctx)
            {rc :challenge rd :deny} (:risk policy)
            by-risk (when risk (cond (and rd (>= risk rd)) "DENY" (and rc (>= risk rc)) "CHALLENGE"))
            data (dal/assess rules roles path (:fields ctx) (dal/acr-level claims))]
        (-> (cond->
         {:decision (cond-> base by-risk (worst by-risk) data (worst (:decision data)))
          :reasons (vec (concat
                         (:reasons data)
                         (when-not profile
                           [{:rule "no-profile" :attribute "profile" :expected "entity, role or type profile" :actual nil}])
                         (for [{:keys [attribute expected actual]} unusual]
                           {:rule (str "unusual-" attribute) :attribute attribute :expected expected :actual actual})
                         (for [{:keys [attribute expected]} missing]
                           {:rule "missing-context" :attribute attribute :expected expected :actual nil})
                         (when by-risk
                           [{:rule "risk" :attribute "risk" :expected (str "< " (if (= by-risk "DENY") rd rc)) :actual risk}])))
          :confidence (if (seq checks) (/ (double (- (count checks) (count missing))) (count checks)) 1.0)
          :permission permission}
          profile (assoc :profile {:level level :key k})
          data (assoc :fields (:fields data) :labels (:labels data)))
            (step-up claims)))
      {:decision "DENY"
       :reasons [{:rule "not-permitted" :attribute "permission" :expected (str method " " path) :actual roles}]
       :confidence 1.0})))

;; Profile learning: AI proposes, a person confirms.

(defn learnable?
  "Successful sign-ins and forwarded requests of the lab itself; the external
   IdP's own events belong to another organisation."
  [{:keys [event outcome entity_id component]}]
  (and entity_id
       (not= "external-idp" component)
       (or (and (= event "auth.token") (= outcome "success"))
           (and (= event "gateway.request") (= outcome "forwarded")))))

(defn hours-window
  "Shortest [from to) arc of the clock covering `coverage` of `hours`; nil when it is the whole day."
  [hours coverage]
  (let [freq (frequencies hours)
        need (Math/ceil (* coverage (count hours)))
        [from len] (first (for [len (range 1 25)
                                :let [[from n] (apply max-key second
                                                      (for [from (range 23 -1 -1)]
                                                        [from (reduce + (for [i (range len)] (freq (mod (+ from i) 24) 0)))]))]
                                :when (>= n need)]
                            [from len]))]
    (when (and (seq hours) len (< len 24)) [from (mod (+ from len) 24)])))

(defn learn-profile
  "Profile of one entity's events, {} when nothing qualifies."
  [evs {:keys [min-count coverage]}]
  (let [seen (fn [k] (not-empty (set (for [[v n] (frequencies (remove str/blank? (keep k evs)))
                                           :when (>= n min-count)]
                                       v))))
        hours (hours-window (keep (comp hour :ts) evs) coverage)]
    (cond-> {}
      hours (assoc :hours hours)
      (seen :country) (assoc :countries (seen :country))
      (seen :site) (assoc :sites (seen :site))
      (seen :device) (assoc :devices (seen :device)))))

(def learn-defaults {:min-events 10 :min-count 2 :coverage 0.9})

(defn propose
  "Per-entity profiles learned from successful auth.token and forwarded
   gateway.request events; :changes compares them with (:rules opts).
   :created is (:ts opts), by default wall-clock time."
  [evs opts]
  (let [{:keys [min-events rules ts] :as opts} (merge learn-defaults opts)
        obs (filter learnable? evs)
        by-entity (group-by :entity_id obs)
        profiles (into (sorted-map)
                       (for [[id es] by-entity
                             :when (>= (count es) min-events)
                             :let [p (learn-profile es opts)]
                             :when (seq p)]
                         [id p]))
        current (get-in rules [:profiles :by-entity])]
    {:id (subs (str (UUID/randomUUID)) 0 8)
     :created (or ts (events/now))
     :opts (select-keys opts (keys learn-defaults))
     :basis {:events (count obs) :entities (count profiles) :observed (count by-entity)}
     :profiles profiles
     :changes (vec (for [[id p] profiles
                         :let [old (get current id)]
                         :when (not= old p)]
                     {:entity_id id :op (if old "update" "add") :from old :to p}))}))

(defn propose!
  "Learns a proposal from `evs` (default: the event log), keeps it in the engine,
   logs engine.rules_proposed at its :created time (opts :ts, default wall clock)."
  ([engine] (propose! engine (events/events) {}))
  ([{:keys [rules proposals]} evs opts]
   (let [p (propose evs (assoc opts :rules @rules))]
     (swap! proposals assoc (:id p) p)
     (events/log! (merge {:event "engine.rules_proposed" :component "engine" :proposal_id (:id p)
                          :changes (count (:changes p)) :ts (:created p)}
                         (:basis p)))
     p)))

(defn confirm!
  "Applies a pending proposal to the active rules on behalf of `approver` at
   :ts (default wall clock), logs engine.rules_confirmed; nil when unknown or
   already confirmed."
  ([engine id approver] (confirm! engine id approver {}))
  ([{:keys [rules proposals]} id approver {:keys [ts]}]
   (when-not (str/blank? approver)
     (when-let [p (get @proposals id)]
       (when-not (or (:confirmed p) (:rejected p))
         (let [r (swap! rules #(-> %
                                   (update-in [:profiles :by-entity] merge (:profiles p))
                                   (update :version (fnil inc 0))))
               at (or ts (events/now))
               p (assoc p :confirmed {:by approver :at at :version (:version r)})]
           (swap! proposals assoc id p)
           (events/log! {:event "engine.rules_confirmed" :component "engine" :proposal_id id :approver approver
                         :version (:version r) :entities (count (:profiles p)) :changes (count (:changes p)) :ts at})
           p))))))

(defn reject!
  "Rejects a pending proposal on behalf of `approver` (with an optional `reason`), logs engine.rules_rejected;
   the rules stay as they are. nil when unknown, confirmed or already rejected."
  ([engine id approver] (reject! engine id approver {}))
  ([{:keys [proposals]} id approver {:keys [ts reason]}]
   (when-not (str/blank? approver)
     (when-let [p (get @proposals id)]
       (when-not (or (:confirmed p) (:rejected p))
         (let [at (or ts (events/now))
               p (assoc p :rejected (cond-> {:by approver :at at} reason (assoc :reason reason)))]
           (swap! proposals assoc id p)
           (events/log! {:event "engine.rules_rejected" :component "engine" :proposal_id id :approver approver
                         :changes (count (:changes p)) :ts at})
           p))))))

;; Decision service

(def context-keys [:ts :request_id :ip :user_agent :device :site :country])

(defn verify
  "Claims of `token`, verified against the engine's JWKS, issuer and audience; throws when invalid."
  [{{:keys [jwks jwks-url issuer audience]} :opts} token]
  (let [ks (cond
             (fn? jwks) (jwks)
             (map? jwks) jwks
             :else (jwt/cached-jwks jwks-url (:kid (jwt/header token))))]
    (jwt/verify token ks (cond-> {:aud audience} issuer (assoc :iss issuer)))))

(defn degraded?
  "Whether the engine reports itself degraded (its :degraded option, an atom, holds true)."
  [{:keys [opts]}]
  (boolean (some-> (:degraded opts) deref)))

(defn health [engine] {:status "ok" :degraded (degraded? engine)})

(defn decision
  "Verifies `token`, decides for `ctx` with the active rules and logs engine.decision.
   An invalid token is DENY with :error \"invalid_token\"."
  [{:keys [rules opts] :as engine} token ctx]
  (let [t0 (System/nanoTime)
        ctx (dissoc ctx :risk)
        [claims err] (try [(verify engine token)] (catch Exception e [nil (or (ex-message e) (str e))]))
        risk (when-let [f (and claims (:risk-fn opts))] (f claims ctx))
        r @rules
        result (merge (if claims
                        (decide r claims (assoc ctx :risk risk))
                        {:decision "DENY" :error "invalid_token" :confidence 1.0
                         :reasons [{:rule "invalid-token" :attribute "token" :expected "valid signature, iss, aud, exp" :actual err}]})
                      {:entity_id (:sub claims) :entity_type (:entity_type claims) :client_id (:client_id claims)
                       :jti (:jti claims) :risk risk :rules_version (:version r)})
        result (cond-> (assoc result :latency_ms (ms t0))
                 (degraded? engine) (assoc :degraded true))]
    (events/log! (merge (select-keys ctx context-keys)
                        (select-keys result [:reasons :confidence :entity_id :entity_type :client_id :jti :risk :rules_version :latency_ms
                                             :fields :labels])
                        {:event "engine.decision" :component "engine" :outcome (:decision result)
                         :resource (:resource ctx) :method (:method ctx)}))
    result))

(defn- respond [status body]
  {:status status :headers {"Content-Type" "application/json"} :body (json/write-value-as-string body)})

(defn- body-json [req]
  (some-> (:body req) slurp not-empty (json/read-value json/keyword-keys-object-mapper)))

(defn handler
  [{:keys [rules proposals] :as engine}]
  (fn [{:keys [request-method uri] :as req}]
    (try
      (let [confirm (re-matches #"/rules/proposals/([^/]+)/confirm" uri)]
        (cond
          (and (= request-method :post) (= uri "/decide"))
          (let [{:keys [token context]} (body-json req)
                r (decision engine token context)]
            (respond (if (:error r) 401 200) r))

          (and (= request-method :get) (= uri "/health")) (respond 200 (health engine))
          (and (= request-method :get) (= uri "/rules")) (respond 200 @rules)
          (and (= request-method :get) (= uri "/rules/proposals")) (respond 200 (vec (vals @proposals)))

          (and (= request-method :post) (= uri "/rules/proposals"))
          (let [opts (-> (body-json req)
                         (set/rename-keys {:min_events :min-events :min_count :min-count})
                         (select-keys (keys learn-defaults))
                         (assoc :ts (:ts (ctx/context req))))]
            (respond 201 (propose! engine ((or (:events-fn (:opts engine)) events/events)) opts)))

          (and (= request-method :post) (re-matches #"/rules/proposals/([^/]+)/reject" uri))
          (let [id (second (re-matches #"/rules/proposals/([^/]+)/reject" uri))
                {:keys [approver reason]} (body-json req)]
            (cond
              (str/blank? approver) (respond 400 {:error "approver_required"})
              (reject! engine id approver {:ts (:ts (ctx/context req)) :reason reason}) (respond 200 (get @proposals id))
              :else (respond 404 {:error "unknown_or_decided_proposal"})))

          (and (= request-method :post) confirm)
          (let [approver (:approver (body-json req))]
            (cond
              (str/blank? approver) (respond 400 {:error "approver_required"})
              (confirm! engine (second confirm) approver {:ts (:ts (ctx/context req))}) (respond 200 (get @proposals (second confirm)))
              :else (respond 404 {:error "unknown_or_confirmed_proposal"})))

          :else (respond 404 {:error "not_found"})))
      (catch Exception e
        (respond 500 {:error "server_error" :message (ex-message e)})))))

(defn start!
  "Engine instance {:rules :proposals :opts :stop}; serves HTTP on :port when given.
   Options: :rules (default resources/lab/rules.edn), :jwks-url or :jwks (map or fn),
   :issuer, :audience, :risk-fn (fn [claims ctx] -> risk 0..1 or nil), :degraded (an atom;
   while it holds true, decisions and /health say the engine is degraded), :events-fn (the events
   a profile proposal is learned from, default this process's own)."
  [{:keys [port ip rules] :as opts}]
  (let [engine {:rules (atom (or rules (load-rules)))
                :proposals (atom {})
                :opts (merge {:audience (config/get-in-config :audience)
                              :issuer (config/get-in-config :idp :issuer)
                              :jwks-url (str (config/url :idp) "/jwks.json")}
                             (dissoc opts :rules))}
        stop (when port (http/run-server (handler engine) {:ip (or ip (config/bind)) :port port}))]
    (assoc engine :port port :stop (fn [] (when stop (stop :timeout 100))))))
