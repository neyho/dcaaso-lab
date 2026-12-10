(ns lab.features
  "Feature rows for the anomaly detector. Scorable events are replayed in :ts
   order and each one is described only by what came before it (streaming):
   the entity's usual hours and contexts, failures and accounts per address,
   token reuse from another context, and the entity's request rate. The other
   feature sets add what the entity reads: whether it has requested the resource
   before (new_resource) and how many different resources it requested in the
   last ten minutes (resources_10m)."
  (:import
   (clojure.lang PersistentQueue)
   (java.time Instant)))

(def feature-names
  ["hour_dev" "new_country" "new_site" "new_device"
   "fails_entity_1h" "fails_ip_1h" "accounts_per_ip_1h"
   "token_ctx_mismatch" "rate_entity_10m"])

(def feature-sets
  "Feature sets by name: :v1 is the set of the ZNS2 report; the others add what the entity reads."
  {:v1 feature-names
   :reads (into feature-names ["new_resource" "resources_10m"])
   :breadth (conj feature-names "resources_10m")})

(defn names-of
  "Names of the features of the set in `opts` (:feature-set, :v1 by default)."
  [{:keys [feature-set]}]
  (get feature-sets (or feature-set :v1)))

(def scorable #{"auth.login" "auth.token" "gateway.request"})

(def auth-events #{"auth.login" "auth.token"})

(def accepted
  "Outcomes whose context becomes the entity's history."
  #{"success" "forwarded"})

(def defaults
  "min-history: prior accepted events before hour/novelty features count.
   novelty-ms: a context value stays new for this long after its first
   accepted use (0 = new only on first sight).
   feature-set: a key of `feature-sets`."
  {:min-history 5 :novelty-ms 3600000 :feature-set :v1})

(def hour-ms 3600000)

(def ten-minutes-ms 600000)

(defn millis [ts] (if (number? ts) (long ts) (.toEpochMilli (Instant/parse ts))))

(defn hour-of-day [ms] (/ (mod ms 86400000) (double hour-ms)))

(defn circular-distance
  "Distance in hours between two hours of day, 0..12."
  [a b]
  (let [d (mod (Math/abs (- (double a) (double b))) 24.0)]
    (min d (- 24.0 d))))

(defn usual-hour
  "Circular mean hour of an entity's history, nil when hours cancel out."
  [{:keys [sin cos]}]
  (when (> (Math/hypot sin cos) 1e-9)
    (mod (/ (* 12.0 (Math/atan2 sin cos)) Math/PI) 24.0)))

(defn- slide
  "Queue of [t v] entries within (t - width, t], plus [t v] when `add?`."
  [q t width v add?]
  (let [q (loop [q (or q PersistentQueue/EMPTY)]
            (if (and (seq q) (<= (long (first (peek q))) (- t width))) (recur (pop q)) q))]
    (if add? (conj q [t v]) q)))

(defn- differs? [a b] (and (some? a) (some? b) (not= a b)))

(defn- feature-vector
  [{:keys [event jti ip device site country resource]} t id state {:keys [min-history novelty-ms feature-set]}]
  (let [{:keys [n seen] :as history} (get-in state [:entities id])
        known? (and id (>= (or n 0) min-history))
        novel (fn [k v]
                (if (and known? (some? v))
                  (let [first-seen (get-in seen [k v])]
                    (if (or (nil? first-seen) (< (- t first-seen) novelty-ms)) 1 0))
                  0))
        token (when (and (= event "gateway.request") jti) (get-in state [:tokens jti]))]
    (mapv {"hour_dev" (or (when known? (some->> (usual-hour history) (circular-distance (hour-of-day t)))) 0.0)
           "new_country" (novel :country country)
           "new_site" (novel :site site)
           "new_device" (novel :device device)
           "fails_entity_1h" (if id (count (get-in state [:fails-entity id])) 0)
           "fails_ip_1h" (if ip (count (get-in state [:fails-ip ip])) 0)
           "accounts_per_ip_1h" (if ip (count (into #{} (map second) (get-in state [:auth-ip ip]))) 0)
           "token_ctx_mismatch" (if (and token (or (differs? (:ip token) ip) (differs? (:device token) device))) 1 0)
           "rate_entity_10m" (if id (count (get-in state [:rate id])) 0)
           "new_resource" (if (= event "gateway.request") (novel :resource resource) 0)
           "resources_10m" (if id (count (into #{} (map second) (get-in state [:resources id]))) 0)}
          (names-of {:feature-set feature-set}))))

(defn- remember
  "Adds an accepted event to its entity's history and its token's context."
  [state {:keys [event outcome jti ip device site country resource]} t id]
  (if-not (and id (accepted outcome))
    state
    (let [angle (/ (* 2.0 Math/PI (hour-of-day t)) 24.0)
          first-seen (fn [m k v] (if (some? v) (update-in m [k v] #(or % t)) m))]
      (cond-> (update-in state [:entities id]
                         (fn [h]
                           (-> (or h {:n 0 :sin 0.0 :cos 0.0 :seen {}})
                               (update :n inc)
                               (update :sin + (Math/sin angle))
                               (update :cos + (Math/cos angle))
                               (update :seen #(-> % (first-seen :country country) (first-seen :site site) (first-seen :device device)
                                              (first-seen :resource (when (= event "gateway.request") resource)))))))
        (and (= event "auth.token") jti) (assoc-in [:tokens jti] {:ip ip :device device})))))

(defn rows
  "One row per scorable event, in :ts order:
   {:request_id :entity_id :event :ts :t :outcome :ip :user_agent :country :x [..]}
   with :x ordered as `feature-names`. Windowed counts include the event
   itself; history-based features use earlier accepted events only."
  ([events] (rows events {}))
  ([events opts]
   (let [opts (merge defaults opts)
         timed (sort-by first (for [e events :when (and (scorable (:event e)) (:ts e))] [(millis (:ts e)) e]))]
     (loop [[[t e] & more] timed
            state {}
            out (transient [])]
       (if-not e
         (persistent! out)
         (let [{:keys [event outcome ip]} e
               id (or (:entity_id e) (:username e)
                      (when (= "client_credentials" (:grant_type e)) (:client_id e)))
               auth? (contains? auth-events event)
               fail? (and auth? (= outcome "failure"))
               state (cond-> state
                       id (update-in [:rate id] slide t ten-minutes-ms id true)
                       id (update-in [:resources id] slide t ten-minutes-ms (:resource e) (and (= event "gateway.request") (some? (:resource e))))
                       id (update-in [:fails-entity id] slide t hour-ms id fail?)
                       ip (update-in [:fails-ip ip] slide t hour-ms id fail?)
                       ip (update-in [:auth-ip ip] slide t hour-ms id (and auth? (some? id))))
               row {:request_id (:request_id e)
                    :entity_id id
                    :event event
                    :ts (:ts e)
                    :t t
                    :outcome outcome
                    :ip ip
                    :user_agent (:user_agent e)
                    :country (:country e)
                    :x (mapv double (feature-vector e t id state opts))}]
           (recur more (remember state e t id) (conj! out row))))))))
