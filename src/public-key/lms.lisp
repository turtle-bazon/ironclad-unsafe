;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; lms.lisp -- LMS/HSS stateful hash-based signatures (RFC 8554).
;;;;
;;;; Direct translation of the Cisco hash-sigs reference implementation,
;;;; single-threaded portable paths, SHA-256 only.

(in-package :crypto-unsafe)


;;;
;;; Parameters.
;;;

(defstruct lms-params
  kind lm-type ots-type height w n ots-p ls)

(defparameter +lms-h5-w8-params+
  (make-lms-params :kind :lms-sha256-h5-w8 :lm-type 5 :ots-type 4
                   :height 5 :w 8 :n 32 :ots-p 34 :ls 0))

(defparameter +lms-h10-w4-params+
  (make-lms-params :kind :lms-sha256-h10-w4 :lm-type 6 :ots-type 3
                   :height 10 :w 4 :n 32 :ots-p 67 :ls 4))

(defparameter +lms-h10-w8-params+
  (make-lms-params :kind :lms-sha256-h10-w8 :lm-type 6 :ots-type 4
                   :height 10 :w 8 :n 32 :ots-p 34 :ls 0))

(defparameter +lms-h15-w8-params+
  (make-lms-params :kind :lms-sha256-h15-w8 :lm-type 7 :ots-type 4
                   :height 15 :w 8 :n 32 :ots-p 34 :ls 0))

(defparameter *lms-params* +lms-h5-w8-params+)

(defun lms-params-for-kind (kind)
  (case kind
    (:lms-sha256-h5-w8 +lms-h5-w8-params+)
    (:lms-sha256-h10-w4 +lms-h10-w4-params+)
    (:lms-sha256-h10-w8 +lms-h10-w8-params+)
    (:lms-sha256-h15-w8 +lms-h15-w8-params+)
    (otherwise (error "unknown LMS kind ~A" kind))))

(declaim (inline lms-height lms-ots-w lms-ots-n lms-ots-p lms-ots-ls
                 lms-lm-type lms-ots-type))

(defun lms-height () (lms-params-height *lms-params*))
(defun lms-ots-w () (lms-params-w *lms-params*))
(defun lms-ots-n () (lms-params-n *lms-params*))
(defun lms-ots-p () (lms-params-ots-p *lms-params*))
(defun lms-ots-ls () (lms-params-ls *lms-params*))
(defun lms-lm-type () (lms-params-lm-type *lms-params*))
(defun lms-ots-type () (lms-params-ots-type *lms-params*))

(defun lms-bytes (n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element 0))

(defun lms-put-u32 (v off x)
  (setf (aref v off) (ldb (byte 8 24) x))
  (setf (aref v (+ off 1)) (ldb (byte 8 16) x))
  (setf (aref v (+ off 2)) (ldb (byte 8 8) x))
  (setf (aref v (+ off 3)) (ldb (byte 8 0) x))
  (values))

(defun lms-put-u16 (v off x)
  (setf (aref v off) (ldb (byte 8 8) x))
  (setf (aref v (+ off 1)) (ldb (byte 8 0) x))
  (values))

(defun lms-get-u32 (v off)
  (logior (ash (aref v off) 24)
          (ash (aref v (+ off 1)) 16)
          (ash (aref v (+ off 2)) 8)
          (aref v (+ off 3))))

(defun lms-sha256 (parts)
  "The SHA-256 of the concatenation of PARTS, as a fresh 32-octet vector.
This runs once per chain step, millions of times per key generation, so
it uses the concrete state and the finalizer directly; PRODUCE-DIGEST
would allocate a second state just to finalize a copy."
  #+allegro
  (when (and *allegro-native-sha2-p*
             (null (rest parts))
             (typep (first parts) '(simple-array (unsigned-byte 8) (*))))
    (let ((in (first parts))
          (out (lms-bytes 32)))
      (declare (type (simple-array (unsigned-byte 8) (*)) in))
      (allegro-native-sha256-digest in 0 (length in) out 0)
      (return-from lms-sha256 out)))
  (let ((d (%make-sha256-digest))
        (out (lms-bytes 32)))
    (dolist (p parts)
      (update-digest d p))
    (finalize-sha256-state d out 0)
    out))


;;;
;;; Seed derivation: SHA-256(I || u32(q) || u16(j) || 0xff || seed).
;;;

(defstruct lms-seed-derive
  (ii (lms-bytes 16))
  (master (lms-bytes 32))
  (q 0 :type (unsigned-byte 32))
  (j 0 :type (unsigned-byte 32)))

(defun lms-derive (derive increment-j)
  (let ((buf (lms-bytes 55))
        (out nil))
    (replace buf (lms-seed-derive-ii derive))
    (lms-put-u32 buf 16 (lms-seed-derive-q derive))
    (lms-put-u16 buf 20 (lms-seed-derive-j derive))
    (setf (aref buf 22) #xFF)
    (replace buf (lms-seed-derive-master derive) :start1 23)
    (setf out (lms-sha256 (list buf)))
    (when increment-j
      (setf (lms-seed-derive-j derive)
            (logand (1+ (lms-seed-derive-j derive)) #xFFFFFFFF)))
    out))


;;;
;;; LM-OTS: coefficients, checksum, keygen, sign, verify-compute.
;;;

(defun lms-ots-coef (qq i w)
  (let ((bidx (truncate (* i w) 8)))
    (let ((dpb (truncate 8 w)))
      (let ((shift (* w (logand (lognot i) (1- dpb)))))
        (let ((mask (1- (ash 1 w))))
          (logand (ash (aref qq bidx) (- shift)) mask))))))

(defun lms-ots-checksum (qq n w ls)
  (let ((sum 0)
        (u (truncate (* 8 n) w))
        (max-digit (1- (ash 1 w))))
    (dotimes (i u)
      (incf sum (- max-digit (lms-ots-coef qq i w))))
    (ash sum ls)))

(defun lms-ots-gen-pubkey (ii q derive)
  (let* ((w (lms-ots-w))
         (n (lms-ots-n))
         (p (lms-ots-p))
         (pre (lms-bytes 22))
         (d (make-digest :sha256))
         (buf (lms-bytes (+ 23 n))))
    (replace pre ii)
    (lms-put-u32 pre 16 q)
    (setf (aref pre 20) #x80)
    (setf (aref pre 21) #x80)
    (update-digest d pre)
    (replace buf ii)
    (lms-put-u32 buf 16 q)
    (setf (lms-seed-derive-j derive) 0)
    (dotimes (i p)
      (lms-put-u16 buf 20 i)
      (let ((x (lms-derive derive (< i (1- p)))))
        (replace buf x :start1 23)
        (dotimes (j (1- (ash 1 w)))
          (setf (aref buf 22) j)
          (let ((h (lms-sha256 (list buf))))
            (replace buf h :start1 23)))
        (update-digest d (subseq buf 23 (+ 23 n)))))
    (produce-digest d)))
;;; LM-OTS sign/verify + LMS tree, chunk B.

(defun lms-ots-sign (ii q derive msg)
  (let* ((w (lms-ots-w))
         (n (lms-ots-n))
         (p (lms-ots-p))
         (ls (lms-ots-ls))
         (sig (lms-bytes (+ 4 n (* p n))))
         (pre (lms-bytes (+ 22 n)))
         (qq (lms-bytes (+ n 2)))
         (buf (lms-bytes (+ 23 n))))
    (lms-put-u32 sig 0 (lms-ots-type))
    (setf (lms-seed-derive-j derive) #xFFFFFFFD)
    (let ((rand (lms-derive derive nil)))
      (replace sig rand :start1 4 :end1 (+ 4 n)))
    (replace pre ii)
    (lms-put-u32 pre 16 q)
    (setf (aref pre 20) #x81)
    (setf (aref pre 21) #x81)
    (replace pre sig :start1 22 :start2 4 :end2 (+ 4 n))
    (let ((qqh (lms-sha256 (list pre msg))))
      (replace qq qqh))
    (lms-put-u16 qq n (lms-ots-checksum qq n w ls))
    (replace buf ii)
    (lms-put-u32 buf 16 q)
    (setf (lms-seed-derive-j derive) 0)
    (dotimes (i p)
      (lms-put-u16 buf 20 i)
      (let ((x (lms-derive derive (< i (1- p)))))
        (replace buf x :start1 23)
        (let ((a (lms-ots-coef qq i w)))
          (dotimes (j a)
            (setf (aref buf 22) j)
            (let ((h (lms-sha256 (list buf))))
              (replace buf h :start1 23)))
          (replace sig buf :start1 (+ 4 n (* n i)) :start2 23 :end2 (+ 23 n)))))
    sig))

(defun lms-ots-verify-compute (ii q msg sig expected-ots-type)
  (let* ((w (lms-ots-w))
         (n (lms-ots-n))
         (p (lms-ots-p))
         (ls (lms-ots-ls)))
    (unless (= (lms-get-u32 sig 0) expected-ots-type)
      (return-from lms-ots-verify-compute nil))
    (let ((cc (subseq sig 4 (+ 4 n))))
      (let ((yy (subseq sig (+ 4 n))))
        (let ((pre (lms-bytes (+ 22 n))))
          (replace pre ii)
          (lms-put-u32 pre 16 q)
          (setf (aref pre 20) #x81)
          (setf (aref pre 21) #x81)
          (replace pre cc :start1 22)
          (let ((qqh (lms-sha256 (list pre msg))))
            (let ((qq (lms-bytes (+ n 2))))
              (replace qq qqh)
              (lms-put-u16 qq n (lms-ots-checksum qq n w ls))
              (let ((d (make-digest :sha256)))
                (let ((pp (lms-bytes 22)))
                  (replace pp ii)
                  (lms-put-u32 pp 16 q)
                  (setf (aref pp 20) #x80)
                  (setf (aref pp 21) #x80)
                  (update-digest d pp)
                  (let ((tmp (lms-bytes (+ 23 n))))
                    (replace tmp ii)
                    (lms-put-u32 tmp 16 q)
                    (dotimes (i p)
                      (lms-put-u16 tmp 20 i)
                      (replace tmp yy :start1 23 :start2 (* n i) :end2 (* n (1+ i)))
                      (let ((a (lms-ots-coef qq i w)))
                        (dotimes (j (- (1- (ash 1 w)) a))
                          (setf (aref tmp 22) (+ a j))
                          (let ((h (lms-sha256 (list tmp))))
                            (replace tmp h :start1 23))))
                      (update-digest d (subseq tmp 23 (+ 23 n))))
                    (produce-digest d)))))))))))
;;; LMS tree build, sign, verify. Chunk C.

(defun lms-leaf-hash (ii r ots-pubkey)
  (let ((pre (lms-bytes (+ 22 32))))
    (replace pre ii)
    (lms-put-u32 pre 16 r)
    (setf (aref pre 20) #x82)
    (setf (aref pre 21) #x82)
    (replace pre ots-pubkey :start1 22)
    (lms-sha256 (list pre))))

(defun lms-intr-hash (ii r left right)
  (let ((pre (lms-bytes (+ 22 64))))
    (replace pre ii)
    (lms-put-u32 pre 16 r)
    (setf (aref pre 20) #x83)
    (setf (aref pre 21) #x83)
    (replace pre left :start1 22)
    (replace pre right :start1 (+ 22 32))
    (lms-sha256 (list pre))))

(defun lms-build-tree (ii derive)
  (let* ((h (lms-height))
         (nleaf (ash 1 h))
         (tree (make-array (* 2 nleaf))))
    (dotimes (q nleaf)
      (setf (lms-seed-derive-q derive) q)
      (setf (aref tree (+ nleaf q)) (lms-leaf-hash ii (+ nleaf q) (lms-ots-gen-pubkey ii q derive))))
    (loop for lvl from (1- h) downto 0
          do (loop for i from 0 below (ash 1 lvl)
                   do (setf (aref tree (+ (ash 1 lvl) i))
                            (lms-intr-hash ii
                                           (+ (ash 1 lvl) i)
                                           (aref tree (* 2 (+ (ash 1 lvl) i)))
                                           (aref tree (1+ (* 2 (+ (ash 1 lvl) i))))))))
    tree))

(defun lms-auth-path (tree q)
  (let* ((h (lms-height))
         (nleaf (ash 1 h))
         (path (lms-bytes (* h 32)))
         (node (+ nleaf q)))
    (dotimes (i h)
      (let ((sib (if (oddp node) (1- node) (1+ node))))
        (replace path (aref tree sib) :start1 (* 32 i)))
      (setf node (ash node -1)))
    path))

(defun lms-pubkey-bytes (ii root)
  (let ((pk (lms-bytes (+ 8 16 32))))
    (lms-put-u32 pk 0 (lms-lm-type))
    (lms-put-u32 pk 4 (lms-ots-type))
    (replace pk ii :start1 8)
    (replace pk root :start1 (+ 8 16))
    pk))

(defun lms-keypair-from-seed (master-seed ii)
  (let ((derive (make-lms-seed-derive)))
    (setf (lms-seed-derive-ii derive) (copy-seq ii))
    (setf (lms-seed-derive-master derive) (copy-seq master-seed))
    (let ((tree (lms-build-tree ii derive)))
      (values (lms-pubkey-bytes ii (aref tree 1)) tree derive))))

(defun lms-sign-at (ii q derive tree msg)
  (setf (lms-seed-derive-q derive) q)
  (let* ((ots-sig (lms-ots-sign ii q derive msg))
         (path (lms-auth-path tree q))
         (sig (lms-bytes (+ 4 (length ots-sig) 4 (length path)))))
    (lms-put-u32 sig 0 q)
    (replace sig ots-sig :start1 4)
    (lms-put-u32 sig (+ 4 (length ots-sig)) (lms-lm-type))
    (replace sig path :start1 (+ 8 (length ots-sig)))
    sig))

(defun lms-verify-sig (pk msg sig)
  (let* ((lm-type (lms-get-u32 pk 0))
         (ots-type (lms-get-u32 pk 4))
         (ii (subseq pk 8 (+ 8 16)))
         (root (subseq pk (+ 8 16) (+ 8 16 32)))
         (q (lms-get-u32 sig 0))
         (ots-len (+ 4 32 (* (lms-ots-p) 32)))
         (ots-sig (subseq sig 4 (+ 4 ots-len)))
         (lm-in-sig (lms-get-u32 sig (+ 4 ots-len)))
         (path (subseq sig (+ 8 ots-len))))
    (unless (and (= lm-type (lms-lm-type)) (= ots-type (lms-ots-type)) (= lm-in-sig (lms-lm-type)))
      (return-from lms-verify-sig nil))
    (when (>= q (ash 1 (lms-height)))
      (return-from lms-verify-sig nil))
    (let ((kc (lms-ots-verify-compute ii q msg ots-sig ots-type)))
      (unless kc
        (return-from lms-verify-sig nil))
      (let ((node (+ (ash 1 (lms-height)) q)))
        (let ((cur (lms-leaf-hash ii (+ (ash 1 (lms-height)) q) kc)))
          (dotimes (i (lms-height))
            (let ((sib (subseq path (* 32 i) (* 32 (1+ i)))))
              (setf cur (if (oddp node)
                            (lms-intr-hash ii (ash node -1) sib cur)
                            (lms-intr-hash ii (ash node -1) cur sib)))
              (setf node (ash node -1))))
          (equalp cur root))))))
;;; HSS multilevel support, chunk D.

(defstruct hss-params
  kind levels heights ots-types)

(defparameter +hss-2x-h5-w8-params+
  (make-hss-params :kind :hss-sha256-2xh5-w8 :levels 2
                   :heights #(5 5) :ots-types #(4 4)))

(defparameter +hss-3x-h5-w8-params+
  (make-hss-params :kind :hss-sha256-3xh5-w8 :levels 3
                   :heights #(5 5 5) :ots-types #(4 4 4)))

(defparameter *hss-params* +hss-2x-h5-w8-params+)

(defun hss-params-for-kind (kind)
  (case kind
    (:hss-sha256-2xh5-w8 +hss-2x-h5-w8-params+)
    (:hss-sha256-3xh5-w8 +hss-3x-h5-w8-params+)
    (otherwise (error "unknown HSS kind ~A" kind))))

(defun lms-params-for-height-ots (height ots-type)
  (let ((lm-type (cond ((= height 5) 5)
                       ((= height 10) 6)
                       ((= height 15) 7)
                       ((= height 20) 8)
                       ((= height 25) 9)
                       (t (error "bad LMS height ~A" height)))))
    (let ((w (cond ((= ots-type 1) 1)
                   ((= ots-type 2) 2)
                   ((= ots-type 3) 4)
                   ((= ots-type 4) 8)
                   (t (error "bad OTS type ~A" ots-type)))))
      (let ((p (cond ((= ots-type 1) 265)
                     ((= ots-type 2) 133)
                     ((= ots-type 3) 67)
                     ((= ots-type 4) 34))))
        (let ((ls (cond ((= ots-type 1) 7)
                        ((= ots-type 2) 6)
                        ((= ots-type 3) 4)
                        ((= ots-type 4) 0))))
          (make-lms-params :kind :hss-level :lm-type lm-type :ots-type ots-type
                           :height height :w w :n 32 :ots-p p :ls ls))))))

(defmacro with-hss-level-params (lvl &body body)
  `(let ((*lms-params* (lms-params-for-height-ots
                        (aref (hss-params-heights *hss-params*) ,lvl)
                        (aref (hss-params-ots-types *hss-params*) ,lvl))))
     ,@body))

(defun hss-child-seed-i (parent-ii parent-seed index)
  (let ((derive (make-lms-seed-derive)))
    (setf (lms-seed-derive-ii derive) (copy-seq parent-ii))
    (setf (lms-seed-derive-master derive) (copy-seq parent-seed))
    (setf (lms-seed-derive-q derive) index)
    (setf (lms-seed-derive-j derive) #xFFFFFFFE)
    (let ((child-seed (lms-derive derive t)))
      (let ((post (lms-derive derive nil)))
        (values child-seed (subseq post 0 16))))))

(defstruct hss-key
  kind seed48 counters trees derives pubs pseeds piis parent-qs)

(defun hss-new-key (kind seed48)
  (let* ((*hss-params* (hss-params-for-kind kind))
         (levels (hss-params-levels *hss-params*)))
    (make-hss-key :kind kind
                  :seed48 (copy-seq seed48)
                  :counters (make-array levels :element-type '(unsigned-byte 32)
                                                 :initial-element 0)
                  :trees (make-array levels :initial-element nil)
                  :derives (make-array levels :initial-element nil)
                  :pubs (make-array levels :initial-element nil)
                  :pseeds (make-array levels :initial-element nil)
                  :piis (make-array levels :initial-element nil)
                  :parent-qs (make-array levels :element-type '(unsigned-byte 32)
                                                   :initial-element 0))))

(defun hss-build-level (key lvl seed ii)
  (with-hss-level-params lvl
    (let ((derive (make-lms-seed-derive)))
      (setf (lms-seed-derive-ii derive) (copy-seq ii))
      (setf (lms-seed-derive-master derive) (copy-seq seed))
      (multiple-value-bind (pk tree dd)
          (lms-keypair-from-seed seed ii)
        (declare (ignore dd))
        (setf (aref (hss-key-pseeds key) lvl) (copy-seq seed))
        (setf (aref (hss-key-piis key) lvl) (copy-seq ii))
        (setf (aref (hss-key-trees key) lvl) tree)
        (setf (aref (hss-key-derives key) lvl) derive)
        (setf (aref (hss-key-pubs key) lvl) pk)
        (values pk tree derive)))))

(defun hss-ensure-level (key lvl)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key))))
    (when (= lvl 0)
      (unless (aref (hss-key-trees key) 0)
        (hss-build-level key 0
                         (subseq (hss-key-seed48 key) 0 32)
                         (subseq (hss-key-seed48 key) 32 48))))
    (when (> lvl 0)
      (let ((pq (aref (hss-key-counters key) (1- lvl))))
        (unless (and (aref (hss-key-trees key) lvl)
                     (= (aref (hss-key-parent-qs key) lvl) pq))
          (hss-ensure-level key (1- lvl))
          (multiple-value-bind (cs ci)
              (hss-child-seed-i (aref (hss-key-piis key) (1- lvl))
                                (aref (hss-key-pseeds key) (1- lvl))
                                pq)
            (hss-build-level key lvl cs ci)
            (setf (aref (hss-key-parent-qs key) lvl) pq)))))
    (values)))
;;; HSS sign/verify + stateful key classes, chunk E.

(defun hss-top-pub (key)
  (hss-ensure-level key 0)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key)))
         (lpk (aref (hss-key-pubs key) 0))
         (out (lms-bytes (+ 4 (length lpk)))))
    (lms-put-u32 out 0 (hss-params-levels *hss-params*))
    (replace out lpk :start1 4)
    out))

(defun hss-advance (key)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key)))
         (levels (hss-params-levels *hss-params*))
         (heights (hss-params-heights *hss-params*))
         (last (1- levels)))
    (setf (aref (hss-key-counters key) last)
          (1+ (aref (hss-key-counters key) last)))
    (loop for lvl from last downto 1
          do (let ((lim (ash 1 (aref heights lvl))))
               (when (>= (aref (hss-key-counters key) lvl) lim)
                 (setf (aref (hss-key-counters key) lvl) 0)
                 (setf (aref (hss-key-counters key) (1- lvl))
                       (1+ (aref (hss-key-counters key) (1- lvl)))))))
    (values)))

(defun hss-exhausted (key)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key)))
         (heights (hss-params-heights *hss-params*)))
    (>= (aref (hss-key-counters key) 0) (ash 1 (aref heights 0)))))

(defun hss-sign-message (key msg)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key)))
         (levels (hss-params-levels *hss-params*)))
    (when (hss-exhausted key)
      (error 'stateful-key-exhausted
             :kind (hss-key-kind key)
             :index (aref (hss-key-counters key) 0)
             :limit (ash 1 (aref (hss-params-heights
                                  (hss-params-for-kind (hss-key-kind key)))
                                 0))))
    (dotimes (lvl levels)
      (hss-ensure-level key lvl))
    (let ((parts (make-array levels)))
      (dotimes (i (1- levels))
        (with-hss-level-params i
          (let ((s (lms-sign-at (aref (hss-key-piis key) i)
                                (aref (hss-key-counters key) i)
                                (aref (hss-key-derives key) i)
                                (aref (hss-key-trees key) i)
                                (aref (hss-key-pubs key) (1+ i)))))
            (let ((spk (lms-bytes (+ (length s) (length (aref (hss-key-pubs key) (1+ i)))))))
              (replace spk s)
              (replace spk (aref (hss-key-pubs key) (1+ i)) :start1 (length s))
              (setf (aref parts i) spk)))))
      (with-hss-level-params (1- levels)
        (let ((bs (lms-sign-at (aref (hss-key-piis key) (1- levels))
                               (aref (hss-key-counters key) (1- levels))
                               (aref (hss-key-derives key) (1- levels))
                               (aref (hss-key-trees key) (1- levels))
                               msg)))
          (setf (aref parts (1- levels)) bs)))
      (let ((total 4))
        (dotimes (i levels)
          (setf total (+ total (length (aref parts i)))))
        (let ((sig (lms-bytes total)))
          (lms-put-u32 sig 0 (1- levels))
          (let ((off 4))
            (dotimes (i levels)
              (replace sig (aref parts i) :start1 off)
              (setf off (+ off (length (aref parts i))))))
          (hss-advance key)
          sig)))))

(defun hss-lms-siglen (hh ots-p)
  (+ 4 4 32 (* ots-p 32) 4 (* hh 32)))

(defun hss-height-of-lm-type (lm-t)
  (cond ((= lm-t 5) 5)
        ((= lm-t 6) 10)
        ((= lm-t 7) 15)
        ((= lm-t 8) 20)
        ((= lm-t 9) 25)
        (t nil)))

(defun hss-verify-sig (top-pub msg sig)
  (let* ((levels (lms-get-u32 top-pub 0))
         (cur-pub (subseq top-pub 4))
         (nspk (lms-get-u32 sig 0))
         (rest (subseq sig 4)))
    (unless (= nspk (1- levels))
      (return-from hss-verify-sig nil))
    (dotimes (i (1- levels))
      (let* ((lm-t (lms-get-u32 cur-pub 0))
             (ots-t (lms-get-u32 cur-pub 4))
             (hh (hss-height-of-lm-type lm-t))
             (*lms-params* (and hh (lms-params-for-height-ots hh ots-t)))
             (ots-p (and hh (lms-params-p *lms-params*)))
             (lsl (and hh (hss-lms-siglen hh ots-p)))
             (lsig (and hh (subseq rest 0 lsl)))
             (lpub (and hh (subseq rest lsl (+ lsl 56)))))
        (unless (and hh (lms-verify-sig cur-pub lpub lsig))
          (return-from hss-verify-sig nil))
        (setf cur-pub lpub)
        (setf rest (subseq rest (+ lsl 56)))))
    (let* ((lm-t (lms-get-u32 cur-pub 0))
           (ots-t (lms-get-u32 cur-pub 4))
           (hh (hss-height-of-lm-type lm-t))
           (*lms-params* (and hh (lms-params-for-height-ots hh ots-t))))
      (unless hh
        (return-from hss-verify-sig nil))
      (lms-verify-sig cur-pub msg rest))))
;;; Stateful key classes + Ironclad API, chunk F.

(defstruct lms-key
  kind seed32 ii counter tree derive pub)

(defun lms-new-key (kind seed32 ii)
  (let* ((*lms-params* (lms-params-for-kind kind)))
    (make-lms-key :kind kind
                  :seed32 (copy-seq seed32)
                  :ii (copy-seq ii)
                  :counter 0
                  :tree nil
                  :derive nil
                  :pub nil)))

(defun lms-ensure-key (key)
  (let* ((*lms-params* (lms-params-for-kind (lms-key-kind key))))
    (unless (lms-key-tree key)
      (let ((derive (make-lms-seed-derive)))
        (setf (lms-seed-derive-ii derive) (copy-seq (lms-key-ii key)))
        (setf (lms-seed-derive-master derive) (copy-seq (lms-key-seed32 key)))
        (multiple-value-bind (pk tree dd)
            (lms-keypair-from-seed (lms-key-seed32 key) (lms-key-ii key))
          (declare (ignore dd))
          (setf (lms-key-tree key) tree)
          (setf (lms-key-derive key) derive)
          (setf (lms-key-pub key) pk))))
    (values)))

(defun lms-key-exhausted (key)
  (let* ((*lms-params* (lms-params-for-kind (lms-key-kind key))))
    (>= (lms-key-counter key) (ash 1 (lms-height)))))

(defun lms-sign-key-message (key msg)
  (let* ((*lms-params* (lms-params-for-kind (lms-key-kind key))))
    (lms-ensure-key key)
    (when (lms-key-exhausted key)
      (error 'stateful-key-exhausted
             :kind (lms-key-kind key)
             :index (lms-key-counter key)
             :limit (ash 1 (lms-height))))
    (let ((q (lms-key-counter key)))
      (let ((sig (lms-sign-at (lms-key-ii key) q
                              (lms-key-derive key) (lms-key-tree key) msg)))
        (setf (lms-key-counter key) (1+ q))
        sig))))

(defun lms-sk-bytes (key)
  (let ((out (lms-bytes 52)))
    (replace out (lms-key-seed32 key))
    (replace out (lms-key-ii key) :start1 32)
    (let ((q (lms-key-counter key)))
      (setf (aref out 48) (ldb (byte 8 24) q))
      (setf (aref out 49) (ldb (byte 8 16) q))
      (setf (aref out 50) (ldb (byte 8 8) q))
      (setf (aref out 51) (ldb (byte 8 0) q)))
    out))

(defun lms-key-from-bytes (kind bytes)
  (let ((key (lms-new-key kind (subseq bytes 0 32) (subseq bytes 32 48))))
    (setf (lms-key-counter key) (lms-get-u32 bytes 48))
    key))

(defclass lms-public-key ()
  ((kind :initarg :kind :reader lms-key-kind-pub)
   (bytes :initarg :bytes :reader lms-key-bytes-pub)))

(defclass lms-private-key ()
  ((kind :initarg :kind :reader lms-key-kind-priv)
   (bytes :initarg :bytes :reader lms-key-bytes-priv)
   (state :initarg :state :accessor lms-key-state)))

(defclass lms-sha256-h5-w8-public-key (lms-public-key) ())
(defclass lms-sha256-h5-w8-private-key (lms-private-key) ())
(defclass lms-sha256-h10-w4-public-key (lms-public-key) ())
(defclass lms-sha256-h10-w4-private-key (lms-private-key) ())
(defclass lms-sha256-h10-w8-public-key (lms-public-key) ())
(defclass lms-sha256-h10-w8-private-key (lms-private-key) ())
(defclass lms-sha256-h15-w8-public-key (lms-public-key) ())
(defclass lms-sha256-h15-w8-private-key (lms-private-key) ())

(defun lms-pk-len () 56)
(defun lms-sk-len () 52)

(defun lms-check-bytes (bytes length kind)
  (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
               (= (length bytes) length))
    (error 'missing-key-parameter
           :kind kind
           :parameter 'bytes
           :description "LMS key bytes"))
  (copy-seq bytes))

(defmacro lms-define-key-constructors (kind public-class private-class)
  `(progn
     (defmethod make-public-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (make-instance ',public-class :kind ,kind
                      :bytes (lms-check-bytes bytes (lms-pk-len) ,kind)))
     (defmethod make-private-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (let ((state (lms-key-from-bytes ,kind (lms-check-bytes bytes (lms-sk-len) ,kind))))
         (make-instance ',private-class :kind ,kind
                        :bytes (lms-check-bytes bytes (lms-sk-len) ,kind)
                        :state state)))
     (defmethod generate-key-pair ((kind (eql ,kind)) &key &allow-other-keys)
       (let ((key (lms-new-key ,kind (random-data 32) (random-data 16))))
         (lms-ensure-key key)
         (values (make-instance ',private-class :kind ,kind
                                :bytes (lms-sk-bytes key)
                                :state key)
                 (make-instance ',public-class :kind ,kind
                                :bytes (copy-seq (lms-key-pub key))))))))

(lms-define-key-constructors :lms-sha256-h5-w8
    lms-sha256-h5-w8-public-key lms-sha256-h5-w8-private-key)
(lms-define-key-constructors :lms-sha256-h10-w4
    lms-sha256-h10-w4-public-key lms-sha256-h10-w4-private-key)
(lms-define-key-constructors :lms-sha256-h10-w8
    lms-sha256-h10-w8-public-key lms-sha256-h10-w8-private-key)
(lms-define-key-constructors :lms-sha256-h15-w8
    lms-sha256-h15-w8-public-key lms-sha256-h15-w8-private-key)

(defmethod destructure-public-key ((public-key lms-public-key))
  (list :bytes (copy-seq (lms-key-bytes-pub public-key))))

(defmethod destructure-private-key ((private-key lms-private-key))
  (list :bytes (copy-seq (lms-sk-bytes (lms-key-state private-key)))))

(defmethod sign-message ((private-key lms-private-key) message &key &allow-other-keys)
  (let ((sig (lms-sign-key-message (lms-key-state private-key) message)))
    (setf (slot-value private-key 'bytes)
          (copy-seq (lms-sk-bytes (lms-key-state private-key))))
    sig))

(defmethod verify-signature ((public-key lms-public-key) message signature &key &allow-other-keys)
  (let* ((*lms-params* (lms-params-for-kind (lms-key-kind-pub public-key))))
    (lms-verify-sig (lms-key-bytes-pub public-key) message signature)))
;;; HSS key classes, chunk G.

(defclass hss-public-key ()
  ((kind :initarg :kind :reader hss-key-kind-pub)
   (bytes :initarg :bytes :reader hss-key-bytes-pub)))

(defclass hss-private-key ()
  ((kind :initarg :kind :reader hss-key-kind-priv)
   (bytes :initarg :bytes :reader hss-key-bytes-priv)
   (state :initarg :state :accessor hss-key-state)))

(defclass hss-sha256-2xh5-w8-public-key (hss-public-key) ())
(defclass hss-sha256-2xh5-w8-private-key (hss-private-key) ())
(defclass hss-sha256-3xh5-w8-public-key (hss-public-key) ())
(defclass hss-sha256-3xh5-w8-private-key (hss-private-key) ())

(defun hss-sk-len (kind)
  (let* ((*hss-params* (hss-params-for-kind kind)))
    (+ 48 (* 4 (hss-params-levels *hss-params*)))))

(defun hss-key-to-bytes (key)
  (let* ((*hss-params* (hss-params-for-kind (hss-key-kind key)))
         (levels (hss-params-levels *hss-params*))
         (out (lms-bytes (+ 48 (* 4 levels)))))
    (replace out (hss-key-seed48 key))
    (dotimes (i levels)
      (let ((q (aref (hss-key-counters key) i)))
        (setf (aref out (+ 48 (* 4 i))) (ldb (byte 8 24) q))
        (setf (aref out (+ 48 (* 4 i) 1)) (ldb (byte 8 16) q))
        (setf (aref out (+ 48 (* 4 i) 2)) (ldb (byte 8 8) q))
        (setf (aref out (+ 48 (* 4 i) 3)) (ldb (byte 8 0) q))))
    out))

(defun hss-key-from-bytes (kind bytes)
  (let* ((*hss-params* (hss-params-for-kind kind))
         (levels (hss-params-levels *hss-params*))
         (key (hss-new-key kind (subseq bytes 0 48))))
    (dotimes (i levels)
      (setf (aref (hss-key-counters key) i)
            (lms-get-u32 bytes (+ 48 (* 4 i)))))
    key))

(defun hss-check-bytes (bytes length kind)
  (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
               (= (length bytes) length))
    (error 'missing-key-parameter
           :kind kind
           :parameter 'bytes
           :description "HSS key bytes"))
  (copy-seq bytes))

(defun hss-pk-len (kind)
  (declare (ignore kind))
  60)

(defmacro hss-define-key-constructors (kind public-class private-class)
  `(progn
     (defmethod make-public-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (make-instance ',public-class :kind ,kind
                      :bytes (hss-check-bytes bytes (hss-pk-len ,kind) ,kind)))
     (defmethod make-private-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (let ((state (hss-key-from-bytes ,kind (hss-check-bytes bytes (hss-sk-len ,kind) ,kind))))
         (make-instance ',private-class :kind ,kind
                        :bytes (hss-check-bytes bytes (hss-sk-len ,kind) ,kind)
                        :state state)))
     (defmethod generate-key-pair ((kind (eql ,kind)) &key &allow-other-keys)
       (let ((key (hss-new-key ,kind (random-data 48))))
         (let ((pub (hss-top-pub key)))
           (values (make-instance ',private-class :kind ,kind
                                  :bytes (hss-key-to-bytes key)
                                  :state key)
                   (make-instance ',public-class :kind ,kind
                                  :bytes (copy-seq pub))))))))

(hss-define-key-constructors :hss-sha256-2xh5-w8
    hss-sha256-2xh5-w8-public-key hss-sha256-2xh5-w8-private-key)
(hss-define-key-constructors :hss-sha256-3xh5-w8
    hss-sha256-3xh5-w8-public-key hss-sha256-3xh5-w8-private-key)

(defmethod destructure-public-key ((public-key hss-public-key))
  (list :bytes (copy-seq (hss-key-bytes-pub public-key))))

(defmethod destructure-private-key ((private-key hss-private-key))
  (list :bytes (copy-seq (hss-key-to-bytes (hss-key-state private-key)))))

(defmethod sign-message ((private-key hss-private-key) message &key &allow-other-keys)
  (let ((sig (hss-sign-message (hss-key-state private-key) message)))
    (setf (slot-value private-key 'bytes)
          (copy-seq (hss-key-to-bytes (hss-key-state private-key))))
    sig))

(defmethod verify-signature ((public-key hss-public-key) message signature &key &allow-other-keys)
  (hss-verify-sig (hss-key-bytes-pub public-key) message signature))
