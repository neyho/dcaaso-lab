(ns lab.forest
  "Isolation Forest (Liu, Ting, Zhou 2008). Random axis-parallel splits
   isolate rare points in fewer steps than common ones; the score is
   2^(-E[h(x)]/c(psi)). The model is plain data, deterministic for a seed."
  (:import
   (java.util Random)))

(def euler-gamma 0.5772156649015329)

(defn c
  "Average path length of an unsuccessful binary search tree search over n points."
  [n]
  (cond
    (> n 2) (- (* 2.0 (+ (Math/log (dec n)) euler-gamma)) (/ (* 2.0 (dec n)) n))
    (= n 2) 1.0
    :else 0.0))

(defn- subsample
  "psi distinct elements of `xs` (partial Fisher-Yates)."
  [^Random rnd xs psi]
  (let [n (count xs)
        idx (int-array (range n))]
    (dotimes [i psi]
      (let [j (+ i (.nextInt rnd (- n i)))
            t (aget idx i)]
        (aset idx i (aget idx j))
        (aset idx j t)))
    (mapv #(nth xs (aget idx %)) (range psi))))

(defn- spread
  "[lo hi] of attribute q over `xs`."
  [xs q]
  (let [vs (map #(aget ^doubles % (int q)) xs)]
    [(reduce min vs) (reduce max vs)]))

(defn- itree
  "Splits on a random attribute at a random value between its min and max in
   the node until a point is isolated or depth reaches `limit`. An attribute
   that is constant in the node isolates any other value when `split` is
   :both; when :one-sided it splits at that value, so only smaller values
   isolate (Liu et al. 2008). Both draw the same random numbers."
  [^Random rnd xs dims depth limit split]
  (if (or (>= depth limit) (<= (count xs) 1))
    {:size (count xs)}
    (let [q (.nextInt rnd (int dims))
          [lo hi] (spread xs q)]
      (if (== lo hi)
        (let [child (itree rnd xs dims (inc depth) limit split)]
          (if (= split :one-sided)
            {:q q :p lo :l {:size 0} :r child}
            {:q q :v lo :next child}))
        (let [p (+ lo (* (.nextDouble rnd) (- hi lo)))
              {l true r false} (group-by #(< (aget ^doubles % (int q)) p) xs)]
          {:q q
           :p p
           :l (itree rnd l dims (inc depth) limit split)
           :r (itree rnd r dims (inc depth) limit split)})))))

(def constant-splits #{:both :one-sided})

(defn fit
  "Forest of `trees` isolation trees, each grown on `sample` rows drawn
   without replacement. `rows` are equal-length numeric vectors.
   :constant-split :both (default) or :one-sided, see `itree`."
  [rows {:keys [trees sample seed constant-split] :or {trees 100 sample 256 seed 1 constant-split :both}}]
  (let [xs (mapv double-array rows)
        psi (min sample (count xs))
        _ (when (< psi 2) (throw (ex-info "Isolation forest needs at least 2 rows" {:rows (count xs)})))
        _ (when-not (constant-splits constant-split)
            (throw (ex-info "Unknown :constant-split" {:constant-split constant-split :allowed constant-splits})))
        dims (alength ^doubles (first xs))
        limit (long (Math/ceil (/ (Math/log psi) (Math/log 2))))
        rnd (Random. seed)]
    {:trees (vec (repeatedly trees #(let [r (Random. (.nextLong rnd))]
                                      (itree r (subsample r xs psi) dims 0 limit constant-split))))
     :sample psi
     :dims dims
     :limit limit
     :seed seed
     :constant-split constant-split}))

(defn path-length
  "h(x): edges from the root to x's external node, plus c(size) for the
   points left unseparated there."
  [tree ^doubles x]
  (loop [node tree e 0]
    (if-let [q (:q node)]
      (let [v (aget x (int q))]
        (if-let [only (:v node)]
          (if (== v (double only)) (recur (:next node) (inc e)) (inc e))
          (recur (if (< v (double (:p node))) (:l node) (:r node)) (inc e))))
      (+ e (c (:size node))))))

(defn score
  "Anomaly score of `x` in [0,1]: near 1 isolated early, below 0.5 normal."
  [{:keys [trees sample]} x]
  (let [xa (double-array x)
        mean-h (/ (transduce (map #(path-length % xa)) + 0.0 trees) (count trees))]
    (Math/pow 2.0 (- (/ mean-h (c sample))))))
