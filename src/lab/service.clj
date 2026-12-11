(ns lab.service
  "Test API behind the gateway, with no security logic of its own: it trusts
   the gateway, echoes the X-Entity-Id it was given and answers only the attributes
   named in X-Fields. Data is static and synthetic."
  (:require
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.cast :as cast]
   [lab.config :as config]
   [lab.dal :as dal]
   [lab.engine :as engine]
   [org.httpkit.server :as http]))

(defn person
  "Every attribute of the model's person `p` (number `i`), synthetic."
  [i p]
  (merge (select-keys p [:id :name :unit :site])
         {:email (str (:id p) "@lab.example") :phone (format "+385 1 555 %04d" i)
          :address (str "Lab Street " (inc i)) :birth_date (format "19%02d-%02d-%02d" (+ 60 (mod i 40)) (inc (mod i 12)) (inc (mod i 28)))
          :health_note (["none" "none" "allergy" "none" "chronic"] (mod i 5)) :sick_leave_days (mod (* 3 i) 11)
          :national_id (format "LAB%08d" (* 7919 (inc i)))}))

(defn data
  "Path -> response data; \"me\" paths are functions of the entity id. Rows carry every attribute of the
   model; what is answered is what the gateway's X-Fields allows (lab.dal), by default the path's defaults."
  []
  (let [people (cast/people)
        persons (vec (map-indexed person people))
        by-id (into {} (map (juxt :id identity)) persons)
        value (fn [i] (+ 1100 (* 45 (mod (* 7 i) 31))))
        account (fn [id] (str "HR00 LAB " (format "%010d" (Math/abs (hash id)))))]
    {"/api/me" (fn [id] (merge {:id id} (dissoc (by-id id) :id)))
     "/api/resource-01" persons
     "/api/resource-02" (vec (map-indexed (fn [i p] {:owner (:id p) :kind (if (zero? (mod i 5)) "type-a" "type-b")
                                                      :since (str (- 2025 (mod i 9)) "-01-01")
                                                      :notes (str "note " (inc i))})
                                          people))
     "/api/resource-03" (vec (for [i (range 1 4)] {:id (str "item-" i) :title (str "Item " i)}))
     "/api/resource-04" (vec (map-indexed (fn [i p] {:owner (:id p) :period "2025-09" :value (value i) :bank_account (account (:id p))})
                                          people))
     "/api/resource-04/me" (fn [id] (vec (for [m ["2025-08" "2025-09"]]
                                           {:owner id :period m :value (value (count (str id))) :bank_account (account id)})))
     "/api/resource-05" {:batch "2025-09" :records (count people)
                         :total (reduce + (map-indexed (fn [i _] (value i)) people))}}))

(defn handler
  "Ring handler of `routes`; :delay-ms makes every answer take that long (a service that does some work)."
  ([routes] (handler routes 0))
  ([routes delay-ms]
  (let [paths (get-in (engine/load-rules) [:model :paths])]
  (fn [{:keys [request-method uri headers]}]
    (when (pos? delay-ms) (Thread/sleep (long delay-ms)))
    (let [entity (get headers "x-entity-id")
          d (get routes uri)
          fields (or (some-> (get headers "x-fields") (str/split #",") not-empty)
                     (get-in paths [uri :fields]))]
      (cond
        (nil? d) {:status 404 :headers {"Content-Type" "application/json"} :body "{\"error\":\"not_found\"}"}
        (not= request-method :get) {:status 405 :headers {"Content-Type" "application/json"} :body "{\"error\":\"method_not_allowed\"}"}
        :else {:status 200
               :headers (cond-> {"Content-Type" "application/json"} entity (assoc "X-Entity-Id" entity))
               :body (json/write-value-as-string
                      {:resource uri :entity_id entity :data (dal/project (if (fn? d) (d entity) d) fields)})}))))))

(defn start!
  "Service instance {:port :stop} on :port (default from lab.config); :delay-ms as for `handler`."
  [{:keys [port ip delay-ms]}]
  (let [port (or port (config/get-in-config :service :port))
        stop (http/run-server (handler (data) (or delay-ms 0)) {:ip (or ip (config/bind)) :port port})]
    {:port port :stop #(stop :timeout 100)}))
