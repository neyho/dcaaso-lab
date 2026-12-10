(ns lab.ctx
  "Context of an HTTP request as the lab components record it. Requests from
   loopback come through the simulator, which acts as a trusted proxy: their
   X-Forwarded-For, X-Request-Id and X-Sim-Time headers are taken as given."
  (:require
   [clojure.string :as str]
   [lab.geo :as geo])
  (:import
   (java.time Instant)
   (java.util UUID)))

(defn loopback? [addr] (contains? #{"127.0.0.1" "0:0:0:0:0:0:0:1" "::1"} addr))

(defn header [req h] (get-in req [:headers h]))

(defn socket-peer
  "`req` with :remote-addr set to the socket peer. http-kit puts the
   X-Forwarded-For address there, which would hide (or fake) the trusted
   loopback proxy."
  [req]
  (if-let [addr (some->> (:async-channel req) str (re-find #"<->[^/]*/\[?([^\]]+?)\]?:\d+$") second)]
    (assoc req :remote-addr addr)
    req))

(defn trusted? [req] (loopback? (:remote-addr req)))

(defn client-ip
  [req]
  (let [xff (header req "x-forwarded-for")]
    (if (and xff (trusted? req))
      (str/trim (first (str/split xff #",")))
      (:remote-addr req))))

(defn device
  "Device family from a user agent: browser/OS for browsers, product name for programs."
  [ua]
  (when-not (str/blank? ua)
    (if (str/starts-with? ua "Mozilla/")
      (let [browser (cond
                      (str/includes? ua "Edg/") "Edge"
                      (str/includes? ua "Firefox/") "Firefox"
                      (str/includes? ua "Chrome/") "Chrome"
                      (str/includes? ua "Safari/") "Safari"
                      :else "Browser")
            os (cond
                 (str/includes? ua "iPhone") "iOS"
                 (str/includes? ua "Android") "Android"
                 (str/includes? ua "Windows") "Windows"
                 (str/includes? ua "Mac OS X") "macOS"
                 (str/includes? ua "Linux") "Linux"
                 :else "other")]
        (str browser "/" os))
      (first (str/split ua #"[/ ]")))))

(defn sim-time
  "X-Sim-Time of a trusted request, else wall-clock time (ISO-8601)."
  [req]
  (or (when (trusted? req) (header req "x-sim-time"))
      (str (Instant/now))))

(defn request-id
  [req]
  (or (when (trusted? req) (header req "x-request-id"))
      (str (UUID/randomUUID))))

(defn context
  "Keys every event of this request carries."
  [req]
  (let [req (socket-peer req)
        ip (client-ip req)
        ua (header req "user-agent")
        {:keys [site country]} (geo/locate ip)]
    {:ts (sim-time req)
     :request_id (request-id req)
     :ip ip
     :user_agent ua
     :device (device ua)
     :site site
     :country country}))
