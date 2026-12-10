(ns lab.service
  "Test API behind the gateway, with no security logic of its own: it trusts
   the gateway and echoes the X-Entity-Id it was given. Data is static and synthetic."
  (:require
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.config :as config]
   [org.httpkit.server :as http]))

(defn data
  "Path -> response data; \"me\" paths are functions of the entity id."
  []
  (let [people (cast/people)
        by-id (into {} (map (juxt :id identity)) people)
        value (fn [i] (+ 1100 (* 45 (mod (* 7 i) 31))))]
    {"/api/me" (fn [id] (merge {:id id} (select-keys (by-id id) [:name :unit :site])))
     "/api/resource-01" (mapv #(select-keys % [:id :name :unit :site]) people)
     "/api/resource-02" (vec (map-indexed (fn [i p] {:owner (:id p) :kind (if (zero? (mod i 5)) "type-a" "type-b")
                                                      :since (str (- 2025 (mod i 9)) "-01-01")})
                                          people))
     "/api/resource-03" (vec (for [i (range 1 4)] {:id (str "item-" i) :title (str "Item " i)}))
     "/api/resource-04" (vec (map-indexed (fn [i p] {:owner (:id p) :period "2025-09" :value (value i)}) people))
     "/api/resource-04/me" (fn [id] {:id id :records (for [m ["2025-08" "2025-09"]] {:period m :value (value (count (str id)))})})
     "/api/resource-05" {:batch "2025-09" :records (count people)
                         :total (reduce + (map-indexed (fn [i _] (value i)) people))}}))

(defn handler
  "Ring handler of `routes`; :delay-ms makes every answer take that long (a service that does some work)."
  ([routes] (handler routes 0))
  ([routes delay-ms]
  (fn [{:keys [request-method uri headers]}]
    (when (pos? delay-ms) (Thread/sleep (long delay-ms)))
    (let [entity (get headers "x-entity-id")
          d (get routes uri)]
      (cond
        (nil? d) {:status 404 :headers {"Content-Type" "application/json"} :body "{\"error\":\"not_found\"}"}
        (not= request-method :get) {:status 405 :headers {"Content-Type" "application/json"} :body "{\"error\":\"method_not_allowed\"}"}
        :else {:status 200
               :headers (cond-> {"Content-Type" "application/json"} entity (assoc "X-Entity-Id" entity))
               :body (json/write-value-as-string
                      {:resource uri :entity_id entity :data (if (fn? d) (d entity) d)})})))))

(defn start!
  "Service instance {:port :stop} on :port (default from lab.config); :delay-ms as for `handler`."
  [{:keys [port ip delay-ms]}]
  (let [port (or port (config/get-in-config :service :port))
        stop (http/run-server (handler (data) (or delay-ms 0)) {:ip (or ip (config/bind)) :port port})]
    {:port port :stop #(stop :timeout 100)}))
