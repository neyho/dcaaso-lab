(ns lab.ui
  "Laboratory dashboard (sub-activity 1.7, UI & Communication): one server-rendered page over the lab's events.
   It shows the gateway's mode and the engine's rules version, the notifications, the profile proposals the
   engine has learned with accept and reject (\"AI proposes, human confirms\": the person who decides is named in
   the form and recorded by the engine), and the latest decisions with the rule that decided them, the mode in
   which they were taken and the ATT&CK technique of the finding on the same request. There is no sign-in: it
   is a stub for the lab network."
  (:require
   [clojure.java.io :as io]
   [clojure.string :as str]
   [jsonista.core :as json]
   [lab.config :as config]
   [lab.events :as events]
   [lab.notify :as notify]
   [org.httpkit.client :as http]
   [org.httpkit.server :as server]
   [ring.util.codec :as codec]))

(defn esc [s] (str/escape (str s) {\< "&lt;" \> "&gt;" \& "&amp;" \" "&quot;" \' "&#39;"}))

(defn- get-json
  "JSON of GET `url`, nil when it does not answer."
  [url]
  (let [{:keys [status body error]} @(http/request {:url url :as :text :timeout 2000})]
    (when (and (nil? error) (= 200 status))
      (json/read-value body json/keyword-keys-object-mapper))))

(defn post-json [url body]
  (let [{:keys [status body error]} @(http/request {:method :post :url url :as :text :timeout 5000
                                                    :headers {"Content-Type" "application/json"}
                                                    :body (json/write-value-as-string body)})]
    {:status (if error 502 status) :body body}))

(defn decisions
  "The latest `n` gateway decisions of `evs`, newest first, each with the rules that decided, the mode, and the
   technique of the anomaly finding on the same request."
  [evs n]
  (let [technique (into {} (for [e evs :when (and (= "anomaly.finding" (:event e)) (:technique e))]
                             [(:request_id e) (:technique e)]))]
    (vec (for [e (take n (reverse (filter #(and (= "gateway.request" (:event %)) (:decision %)) evs)))]
           {:ts (:ts e) :entity (:entity_id e) :request (str (:method e) " " (:resource e)) :decision (:decision e)
            :mode (:mode e) :rules (vec (or (seq (map :rule (:reasons e))) (some-> (:permission e) vector)))
            :technique (technique (:request_id e)) :request_id (:request_id e)}))))

(defn state
  "Everything the page shows."
  [{:keys [dir engine-url gateway-url]}]
  (let [evs (events/read-dir dir)]
    {:gateway (get-json (str gateway-url "/gateway/status"))
     :engine (get-json (str engine-url "/health"))
     :rules-version (:version (get-json (str engine-url "/rules")))
     :proposals (vec (sort-by :created #(compare %2 %1) (get-json (str engine-url "/rules/proposals"))))
     :notifications (vec (take-last 10 (notify/read-sent dir)))
     :decisions (decisions evs 15)}))

(defn- table [header rows]
  (str "<table><tr>" (apply str (for [h header] (str "<th>" (esc h) "</th>"))) "</tr>"
       (apply str (for [r rows] (str "<tr>" (apply str (for [c r] (str "<td>" c "</td>"))) "</tr>")))
       "</table>"))

(defn- proposal-status [p]
  (cond (:confirmed p) (str "confirmed by " (esc (get-in p [:confirmed :by])))
        (:rejected p) (str "rejected by " (esc (get-in p [:rejected :by])))
        :else "pending"))

(defn- proposal-form [p]
  (if (or (:confirmed p) (:rejected p))
    ""
    (let [form (fn [action label]
                 (str "<form method=\"post\" action=\"/proposals/" (esc (:id p)) "/" action "\" class=\"inline\">"
                      "<input name=\"approver\" placeholder=\"your name\" required> <button>" label "</button></form>"))]
      (str (form "confirm" "Accept") " " (form "reject" "Reject")))))

(defn page
  [{:keys [gateway engine rules-version proposals notifications decisions]}]
  (str "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>DCAASO lab</title>"
       "<style>body{font:14px system-ui,sans-serif;margin:1.5rem;color:#1b1f23}h1{font-size:1.3rem}h2{font-size:1.05rem;margin-top:1.6rem}"
       "table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #d0d7de;padding:.25rem .5rem;text-align:left;vertical-align:top}"
       ".passive{background:#fff1c2}.DENY{color:#b42318}.CHALLENGE{color:#b54708}.ALLOW{color:#1a7f37}.tag{border:1px solid #d0d7de;border-radius:4px;padding:0 .35rem}"
       "form.inline{display:inline}input{width:9rem}</style></head><body>"
       "<h1>DCAASO laboratory</h1>"
       "<p>Gateway: <span class=\"tag" (if (= "passive" (:mode gateway)) " passive" "") "\">"
       (esc (or (:mode gateway) "not reachable")) "</span>"
       (when (:since gateway) (str " since " (esc (:since gateway)))) " &middot; engine: " (esc (if engine (if (:degraded engine) "degraded" "ok") "not reachable"))
       " &middot; rules version " (esc (or rules-version (:rules_version gateway))) (when (and gateway (not engine)) " (the gateway's copy)")
       " &middot; decisions logged " (esc (:decisions gateway)) "</p>"
       "<h2>Notifications</h2>"
       (if (seq notifications)
         (table ["time" "kind" "message"] (for [n (reverse notifications)]
                                            [(esc (:ts n)) (str "<span class=\"tag" (when (= "warning" (:severity n)) " passive") "\">" (esc (:kind n)) "</span>") (esc (:message n))]))
         "<p>None.</p>")
       "<h2>Profile proposals</h2>"
       (if (seq proposals)
         (table ["id" "created" "learned from" "changes" "status" ""]
                (for [p proposals]
                  [(esc (:id p)) (esc (:created p)) (str (esc (get-in p [:basis :events])) " events, " (esc (get-in p [:basis :entities])) " entities")
                   (esc (count (:changes p))) (proposal-status p) (proposal-form p)]))
         (if engine "<p>None.</p>" "<p>The engine is not reachable.</p>"))
       "<h2>Latest decisions</h2>"
       (table ["time" "entity" "request" "decision" "mode" "rule" "ATT&CK"]
              (for [d decisions]
                [(esc (:ts d)) (esc (:entity d)) (esc (:request d)) (str "<span class=\"" (esc (:decision d)) "\">" (esc (:decision d)) "</span>")
                 (esc (:mode d)) (esc (str/join ", " (:rules d)))
                 (if-let [t (:technique d)] (str "<a href=\"" (esc (:url t)) "\">" (esc (:id t)) "</a> " (esc (:name t))) "")]))
       "</body></html>"))

(defn- html [status body] {:status status :headers {"Content-Type" "text/html; charset=utf-8" "Cache-Control" "no-store"} :body body})

(defn- redirect [] {:status 303 :headers {"Location" "/"} :body ""})

(defn same-origin?
  "A POST from this page: its Origin, when there is one, is the host the request was sent to."
  [{:keys [headers]}]
  (let [origin (get headers "origin")]
    (or (nil? origin) (= (some-> (re-find #"^https?://([^/]+)" origin) second) (get headers "host")))))

(defn handler
  [{:keys [engine-url] :as ui}]
  (fn [{:keys [request-method uri] :as req}]
    (try
      (cond
        (and (= :get request-method) (= "/" uri)) (html 200 (page (state ui)))
        (and (= :get request-method) (= "/api/state" uri))
        {:status 200 :headers {"Content-Type" "application/json"} :body (json/write-value-as-string (state ui))}
        (and (= :post request-method) (re-matches #"/proposals/([^/]+)/(confirm|reject)" uri))
        (let [[_ id action] (re-matches #"/proposals/([^/]+)/(confirm|reject)" uri)]
          (if-not (same-origin? req)
            (html 403 "<p>Forbidden.</p>")
            (let [approver (get (codec/form-decode (slurp (:body req))) "approver")
                  {:keys [status]} (post-json (str engine-url "/rules/proposals/" id "/" action) {:approver approver})]
              (if (= 200 status) (redirect) (html status (str "<p>The engine answered " status ".</p><p><a href=\"/\">Back</a></p>"))))))
        :else (html 404 "<p>Not found.</p>"))
      (catch Exception e (html 500 (str "<p>" (esc (ex-message e)) "</p>"))))))

(defn start!
  "Dashboard on :port (default lab.config) over the events in :dir, the engine at :engine-url and the gateway at
   :gateway-url (defaults from lab.config); {:port :stop}."
  [{:keys [dir port ip engine-url gateway-url]}]
  (let [ui {:dir dir :engine-url (or engine-url (config/url :engine)) :gateway-url (or gateway-url (config/url :gateway))}
        port (or port (config/get-in-config :ui :port))
        stop (server/run-server (handler ui) {:ip (or ip (config/bind)) :port port})]
    {:port port :stop #(stop :timeout 100)}))
