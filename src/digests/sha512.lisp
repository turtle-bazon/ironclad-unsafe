;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;; sha512.lisp -- implementation of SHA-384/512 from NIST

(in-package :crypto-unsafe)
(in-ironclad-unsafe-readtable)

(define-digest-registers (sha384 :endian :big :size 8 :digest-registers 6)
  (a #xCBBB9D5DC1059ED8)
  (b #x629A292A367CD507)
  (c #x9159015A3070DD17)
  (d #x152FECD8F70E5939)
  (e #x67332667FFC00B31)
  (f #x8EB44A8768581511)
  (g #xDB0C2E0D64F98FA7)
  (h #x47B5481DBEFA4FA4))

(defconst +pristine-sha384-registers+ (initial-sha384-regs))

(define-digest-registers (sha512/224 :endian :big :size 8)
  (a #x8C3D37C819544DA2)
  (b #x73E1996689DCD4D6)
  (c #x1DFAB7AE32FF9C82)
  (d #x679DD514582F9FCF)
  (e #x0F6D2B697BD44DA8)
  (f #x77E36F7304C48942)
  (g #x3F9D85A86A1D36C8)
  (h #x1112E6AD91D692A1))

(defconst +pristine-sha512/224-registers+ (initial-sha512/224-regs))

;; SHA-512/256 outputs only the first four registers.  Without
;; :DIGEST-REGISTERS 4, the generated register-digest helper unpacks all
;; eight registers and writes 64 octets through the 32-octet digest
;; buffer; ECL and ABCL expose this as neighboring-object corruption.
(define-digest-registers (sha512/256 :endian :big :size 8 :digest-registers 4)
  (a #x22312194FC2BF72C)
  (b #x9F555FA3C84C64C2)
  (c #x2393B86B6F53B151)
  (d #x963877195940EABD)
  (e #x96283EE2A88EFFE3)
  (f #xBE5E1E2553863992)
  (g #x2B0199FC2C85B8AA)
  (h #x0EB72DDC81C52CA2))

(defconst +pristine-sha512/256-registers+ (initial-sha512/256-regs))

(define-digest-registers (sha512 :endian :big :size 8)
  (a #x6A09E667F3BCC908)
  (b #xBB67AE8584CAA73B)
  (c #x3C6EF372FE94F82B)
  (d #xA54FF53A5F1D36F1)
  (e #x510E527FADE682D1)
  (f #x9B05688C2B3E6C1F)
  (g #x1F83D9ABFB41BD6B)
  (h #x5BE0CD19137E2179))

(defconst +pristine-sha512-registers+ (initial-sha512-regs))

(defconst +sha512-round-constants+
#64@(#x428A2F98D728AE22 #x7137449123EF65CD #xB5C0FBCFEC4D3B2F #xE9B5DBA58189DBBC
#x3956C25BF348B538 #x59F111F1B605D019 #x923F82A4AF194F9B #xAB1C5ED5DA6D8118
#xD807AA98A3030242 #x12835B0145706FBE #x243185BE4EE4B28C #x550C7DC3D5FFB4E2
#x72BE5D74F27B896F #x80DEB1FE3B1696B1 #x9BDC06A725C71235 #xC19BF174CF692694
#xE49B69C19EF14AD2 #xEFBE4786384F25E3 #x0FC19DC68B8CD5B5 #x240CA1CC77AC9C65
#x2DE92C6F592B0275 #x4A7484AA6EA6E483 #x5CB0A9DCBD41FBD4 #x76F988DA831153B5
#x983E5152EE66DFAB #xA831C66D2DB43210 #xB00327C898FB213F #xBF597FC7BEEF0EE4
#xC6E00BF33DA88FC2 #xD5A79147930AA725 #x06CA6351E003826F #x142929670A0E6E70
#x27B70A8546D22FFC #x2E1B21385C26C926 #x4D2C6DFC5AC42AED #x53380D139D95B3DF
#x650A73548BAF63DE #x766A0ABB3C77B2A8 #x81C2C92E47EDAEE6 #x92722C851482353B
#xA2BFE8A14CF10364 #xA81A664BBC423001 #xC24B8B70D0F89791 #xC76C51A30654BE30
#xD192E819D6EF5218 #xD69906245565A910 #xF40E35855771202A #x106AA07032BBD1B8
#x19A4C116B8D2D0C8 #x1E376C085141AB53 #x2748774CDF8EEB99 #x34B0BCB5E19B48A8
#x391C0CB3C5C95A63 #x4ED8AA4AE3418ACB #x5B9CCA4F7763E373 #x682E6FF3D6B2B8A3
#x748F82EE5DEFB2FC #x78A5636F43172F60 #x84C87814A1F0AB72 #x8CC702081A6439EC
#x90BEFFFA23631E28 #xA4506CEBDE82BDE9 #xBEF9A3F7B2C67915 #xC67178F2E372532B
#xCA273ECEEA26619C #xD186B8C721C0C207 #xEADA7DD6CDE0EB1E #xF57D4F7FEE6ED178
#x06F067AA72176FBA #x0A637DC5A2C898A6 #x113F9804BEF90DAE #x1B710B35131C471B
#x28DB77F523047D84 #x32CAAB7B40C72493 #x3C9EBE0A15C9BEBC #x431D67C49C100D4C
#x4CC5D4BECB3E42B6 #x597F299CFC657E2A #x5FCB6FAB3AD6FAEC #x6C44198C4A475817))

#+allegro
(progn
  (defconst +sha512-round-constants-lo+
    (let ((a (make-array 80 :element-type '(unsigned-byte 32))))
      (dotimes (i 80 a)
        (setf (aref a i) (logand #xffffffff (aref +sha512-round-constants+ i))))))
  (defconst +sha512-round-constants-hi+
    (let ((a (make-array 80 :element-type '(unsigned-byte 32))))
      (dotimes (i 80 a)
        (setf (aref a i) (ash (aref +sha512-round-constants+ i) -32))))))

#+allegro
(progn
  (defun make-sha512-pair-lo (regs)
    (declare (type sha512-regs regs))
    (let ((result (make-array 8 :element-type '(unsigned-byte 32))))
      (dotimes (i 8 result)
        (setf (aref result i)
              (logand #xffffffff (aref regs i))))))

  (defun make-sha512-pair-hi (regs)
    (declare (type sha512-regs regs))
    (let ((result (make-array 8 :element-type '(unsigned-byte 32))))
      (dotimes (i 8 result)
        (setf (aref result i)
              (ash (aref regs i) -32)))))

  (defun sha512-copy-pairs-from-regs (regs pair-lo pair-hi)
    (declare (type sha512-regs regs)
             (type (simple-array (unsigned-byte 32) (8)) pair-lo pair-hi))
    (dotimes (i 8 pair-lo)
      (let ((x (aref regs i)))
        (declare (type (unsigned-byte 64) x))
        (setf (aref pair-lo i) (logand #xffffffff x)
              (aref pair-hi i) (ash x -32)))))

  (defun sha512-copy-regs-from-pairs (regs pair-lo pair-hi)
    (declare (type sha512-regs regs)
             (type (simple-array (unsigned-byte 32) (8)) pair-lo pair-hi))
    (dotimes (i 8 regs)
      (let ((lo (aref pair-lo i))
            (hi (aref pair-hi i)))
        (declare (type (unsigned-byte 32) lo hi))
        (setf (aref regs i)
              (logior (ash hi 32) lo)))))

  (defun sha512-write-digest-pairs (pair-lo pair-hi buffer start count)
    (declare (type (simple-array (unsigned-byte 32) (8)) pair-lo pair-hi)
             (type simple-octet-vector buffer)
             (type fixnum start count))
    (dotimes (i count buffer)
      (setf (ub32ref/be buffer (+ start (* i 8))) (aref pair-hi i)
            (ub32ref/be buffer (+ start (* i 8) 4)) (aref pair-lo i))))

  (defun fill-block-ub8-be/64-pairs (w-lo w-hi vector offset)
    (declare (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
             (type simple-octet-vector vector)
             (type fixnum offset)
             #.(burn-baby-burn))
    (loop for i of-type fixnum from 0 below 16
          for j of-type fixnum = offset then (+ j 8)
          do (setf (aref w-hi i) (ub32ref/be vector j)
                   (aref w-lo i) (ub32ref/be vector (+ j 4))))
    (values))

  (defun update-sha512-block-pairs (regs-lo regs-hi w-lo w-hi)
    (declare (type (simple-array (unsigned-byte 32) (8)) regs-lo regs-hi)
             (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
             #.(burn-baby-burn))
    (macrolet
        ((s0 (lo hi)
           `(multiple-value-bind (r1l r1h) (pair64-ror ,lo ,hi 1)
              (declare (type (unsigned-byte 32) r1l r1h))
              (multiple-value-bind (r2l r2h) (pair64-ror ,lo ,hi 8)
                (declare (type (unsigned-byte 32) r2l r2h))
                (multiple-value-bind (srl srh) (pair64-shr ,lo ,hi 7)
                  (declare (type (unsigned-byte 32) srl srh))
                  (pair64-xor3 r1l r1h r2l r2h srl srh)))))
         (s1 (lo hi)
           `(multiple-value-bind (r1l r1h) (pair64-ror ,lo ,hi 19)
              (declare (type (unsigned-byte 32) r1l r1h))
              (multiple-value-bind (r2l r2h) (pair64-ror ,lo ,hi 61)
                (declare (type (unsigned-byte 32) r2l r2h))
                (multiple-value-bind (srl srh) (pair64-shr ,lo ,hi 6)
                  (declare (type (unsigned-byte 32) srl srh))
                  (pair64-xor3 r1l r1h r2l r2h srl srh)))))
         (sigma0 (lo hi)
           `(multiple-value-bind (r1l r1h) (pair64-ror ,lo ,hi 28)
              (declare (type (unsigned-byte 32) r1l r1h))
              (multiple-value-bind (r2l r2h) (pair64-ror ,lo ,hi 34)
                (declare (type (unsigned-byte 32) r2l r2h))
                (multiple-value-bind (r3l r3h) (pair64-ror ,lo ,hi 39)
                  (declare (type (unsigned-byte 32) r3l r3h))
                  (pair64-xor3 r1l r1h r2l r2h r3l r3h)))))
         (sigma1 (lo hi)
           `(multiple-value-bind (r1l r1h) (pair64-ror ,lo ,hi 14)
              (declare (type (unsigned-byte 32) r1l r1h))
              (multiple-value-bind (r2l r2h) (pair64-ror ,lo ,hi 18)
                (declare (type (unsigned-byte 32) r2l r2h))
                (multiple-value-bind (r3l r3h) (pair64-ror ,lo ,hi 41)
                  (declare (type (unsigned-byte 32) r3l r3h))
                  (pair64-xor3 r1l r1h r2l r2h r3l r3h)))))
         (save (index lo hi)
           `(multiple-value-bind (nlo nhi)
                (pair64-add (aref regs-lo ,index) (aref regs-hi ,index)
                            ,lo ,hi)
              (declare (type (unsigned-byte 32) nlo nhi))
              (setf (aref regs-lo ,index) nlo
                    (aref regs-hi ,index) nhi))))
      (loop for j of-type fixnum from 16 below 80 do
        (let ((x2l (aref w-lo (- j 2))) (x2h (aref w-hi (- j 2)))
              (x15l (aref w-lo (- j 15))) (x15h (aref w-hi (- j 15))))
          (declare (type (unsigned-byte 32) x2l x2h x15l x15h))
          (multiple-value-bind (s1l s1h) (s1 x2l x2h)
            (declare (type (unsigned-byte 32) s1l s1h))
            (multiple-value-bind (s0l s0h) (s0 x15l x15h)
              (declare (type (unsigned-byte 32) s0l s0h))
              (multiple-value-bind (a1l a1h)
                  (pair64-add s1l s1h
                              (aref w-lo (- j 7)) (aref w-hi (- j 7)))
                (declare (type (unsigned-byte 32) a1l a1h))
                (multiple-value-bind (a2l a2h)
                    (pair64-add s0l s0h
                                (aref w-lo (- j 16)) (aref w-hi (- j 16)))
                  (declare (type (unsigned-byte 32) a2l a2h))
                  (multiple-value-bind (wl wh) (pair64-add a1l a1h a2l a2h)
                    (declare (type (unsigned-byte 32) wl wh))
                    (setf (aref w-lo j) wl
                          (aref w-hi j) wh))))))))
      (let ((a-lo (aref regs-lo 0)) (a-hi (aref regs-hi 0))
            (b-lo (aref regs-lo 1)) (b-hi (aref regs-hi 1))
            (c-lo (aref regs-lo 2)) (c-hi (aref regs-hi 2))
            (d-lo (aref regs-lo 3)) (d-hi (aref regs-hi 3))
            (e-lo (aref regs-lo 4)) (e-hi (aref regs-hi 4))
            (f-lo (aref regs-lo 5)) (f-hi (aref regs-hi 5))
            (g-lo (aref regs-lo 6)) (g-hi (aref regs-hi 6))
            (h-lo (aref regs-lo 7)) (h-hi (aref regs-hi 7)))
        (declare (type (unsigned-byte 32)
                       a-lo a-hi b-lo b-hi c-lo c-hi d-lo d-hi
                       e-lo e-hi f-lo f-hi g-lo g-hi h-lo h-hi))
        (dotimes (i 80)
          (multiple-value-bind (wklo wkhi)
              (pair64-add (aref w-lo i) (aref w-hi i)
                          (aref +sha512-round-constants-lo+ i)
                          (aref +sha512-round-constants-hi+ i))
            (declare (type (unsigned-byte 32) wklo wkhi))
            (multiple-value-bind (s1l s1h) (sigma1 e-lo e-hi)
              (declare (type (unsigned-byte 32) s1l s1h))
              (multiple-value-bind (chl chh)
                  (pair64-ch e-lo e-hi f-lo f-hi g-lo g-hi)
                (declare (type (unsigned-byte 32) chl chh))
                (multiple-value-bind (xhlo xhhi)
                    (pair64-add s1l s1h chl chh)
                  (declare (type (unsigned-byte 32) xhlo xhhi))
                  (multiple-value-bind (xwlo xwhi)
                      (pair64-add xhlo xhhi wklo wkhi)
                    (declare (type (unsigned-byte 32) xwlo xwhi))
                    (multiple-value-bind (t1lo t1hi)
                        (pair64-add h-lo h-hi xwlo xwhi)
                      (declare (type (unsigned-byte 32) t1lo t1hi))
                      (multiple-value-bind (s0l s0h) (sigma0 a-lo a-hi)
                        (declare (type (unsigned-byte 32) s0l s0h))
                        (multiple-value-bind (majlo majhi)
                            (pair64-maj a-lo a-hi b-lo b-hi c-lo c-hi)
                          (declare (type (unsigned-byte 32) majlo majhi))
                          (multiple-value-bind (t2lo t2hi)
                              (pair64-add s0l s0h majlo majhi)
                            (declare (type (unsigned-byte 32) t2lo t2hi))
                            (multiple-value-bind (nelo nehi)
                                (pair64-add d-lo d-hi t1lo t1hi)
                              (declare (type (unsigned-byte 32) nelo nehi))
                              (multiple-value-bind (nalo nahi)
                                  (pair64-add t1lo t1hi t2lo t2hi)
                                (declare (type (unsigned-byte 32) nalo nahi))
                                (psetf h-lo g-lo h-hi g-hi
                                       g-lo f-lo g-hi f-hi
                                       f-lo e-lo f-hi e-hi
                                       e-lo nelo e-hi nehi
                                       d-lo c-lo d-hi c-hi
                                       c-lo b-lo c-hi b-hi
                                       b-lo a-lo b-hi a-hi
                                       a-lo nalo a-hi nahi)))))))))))))
        (save 0 a-lo a-hi)
        (save 1 b-lo b-hi)
        (save 2 c-lo c-hi)
        (save 3 d-lo d-hi)
        (save 4 e-lo e-hi)
        (save 5 f-lo f-hi)
        (save 6 g-lo g-hi)
        (save 7 h-lo h-hi)))
    regs-lo))

#+allegro
(defun update-sha512-block (regs block &optional schedule-lo schedule-hi)
  (declare (type sha512-regs regs)
           (type (simple-array (unsigned-byte 64) (80)) block)
           #.(burn-baby-burn))
  (let ((w-lo (or schedule-lo
                  (make-array 80 :element-type '(unsigned-byte 32))))
        (w-hi (or schedule-hi
                  (make-array 80 :element-type '(unsigned-byte 32))))
        (r-lo (make-array 8 :element-type '(unsigned-byte 32)))
        (r-hi (make-array 8 :element-type '(unsigned-byte 32))))
    (declare (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
             (type (simple-array (unsigned-byte 32) (8)) r-lo r-hi))
    (dotimes (i 16)
      (let ((x (aref block i)))
        (declare (type (unsigned-byte 64) x))
        (setf (aref w-lo i) (logand #xffffffff x)
              (aref w-hi i) (ash x -32))))
    (sha512-copy-pairs-from-regs regs r-lo r-hi)
    (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
    (sha512-copy-regs-from-pairs regs r-lo r-hi)))

#-allegro
(defun update-sha512-block (regs block)
  (declare (type sha512-regs regs))
  (declare (type (simple-array (unsigned-byte 64) (80)) block)
           #.(burn-baby-burn))
  (let ((a (sha512-regs-a regs)) (b (sha512-regs-b regs))
        (c (sha512-regs-c regs)) (d (sha512-regs-d regs))
        (e (sha512-regs-e regs)) (f (sha512-regs-f regs))
        (g (sha512-regs-g regs)) (h (sha512-regs-h regs)))
    (flet ((rho (x r1 r2 r3)
             (logxor (ror64 x r1) (ror64 x r2) (ror64 x r3))))
      #+ironclad-unsafe-fast-mod64-arithmetic
      (declare (inline rho))
      (macrolet ((sha512-round (i a b c d e f g h)
                   `(let* ((w (mod64+ (aref block ,i)
                                      (aref +sha512-round-constants+ ,i)))
                           (x (mod64+ (rho ,e 14 18 41)
                                      (mod64+ ,h w)))
                           ;; Ch(e,f,g) = g ^ (e & (f ^ g))
                           (ch (logxor ,g (logand ,e (logxor ,f ,g))))
                           (t1 (mod64+ x ch))
                           (s0 (rho ,a 28 34 39))
                           ;; Maj(a,b,c) = (a&b) ^ (a&c) ^ (b&c)
                           (maj (logxor (logand ,a ,b)
                                        (logand ,a ,c)
                                        (logand ,b ,c))))
                      (setf ,d (mod64+ ,d t1)
                            ,h (mod64+ t1 (mod64+ s0 maj)))))
                 ;; Extend the schedule in place during the first 64 rounds.
                 ;; W[j] only depends on words at most fifteen places back,
                 ;; so the extension can overlap the round it feeds and the
                 ;; separate expansion pass (a third of the block time) goes
                 ;; away.
                 (sha512-expand (j)
                   `(setf (aref block ,j)
                          (mod64+ (logxor (ror64 (aref block (- ,j 2)) 19)
                                          (ror64 (aref block (- ,j 2)) 61)
                                          (ash (aref block (- ,j 2)) -6))
                                  (mod64+ (aref block (- ,j 7))
                                          (mod64+ (logxor (ror64 (aref block (- ,j 15)) 1)
                                                          (ror64 (aref block (- ,j 15)) 8)
                                                          (ash (aref block (- ,j 15)) -7))
                                                  (aref block (- ,j 16))))))))
        #.(let ((xvars (make-circular-list 'a 'b 'c 'd 'e 'f 'g 'h)))
            (loop for i from 0 below 80
                  for vars on xvars by #'(lambda (x) (nthcdr 7 x))
                  nconc (when (< i 64)
                          (list `(sha512-expand ,(+ i 16)))) into forms
                 collect `(sha512-round ,i ,@(circular-list-subseq vars 0 8)) into forms
                 finally (return `(progn ,@forms))))
        #.(loop for slot in '(a b c d e f g h)
                collect (let ((regs-accessor (symbolicate '#:sha512-regs- slot)))
                          `(setf (,regs-accessor regs)
                            (mod64+ (,regs-accessor regs) ,slot))) into forms
                finally (return `(progn ,@forms)))))))


;;; mid-level

(defstruct (sha512
             (:constructor %make-sha512-digest
              (&aux (buffer (make-array 128 :element-type '(unsigned-byte 8)))))
             (:copier nil)
             (:include mdx))
  (regs (initial-sha512-regs) :type sha512-regs :read-only t)
  (block (make-array 80 :element-type '(unsigned-byte 64)) :read-only t
         :type (simple-array (unsigned-byte 64) (80)))
  #+allegro
  (schedule-lo (make-array 80 :element-type '(unsigned-byte 32)) :read-only t
               :type (simple-array (unsigned-byte 32) (80)))
  #+allegro
  (schedule-hi (make-array 80 :element-type '(unsigned-byte 32)) :read-only t
               :type (simple-array (unsigned-byte 32) (80)))
  #+allegro
  (pair-lo (make-sha512-pair-lo (initial-sha512-regs)) :read-only t
           :type (simple-array (unsigned-byte 32) (8)))
  #+allegro
  (pair-hi (make-sha512-pair-hi (initial-sha512-regs)) :read-only t
           :type (simple-array (unsigned-byte 32) (8))))

(defstruct (sha384
             (:include sha512)
             (:constructor %make-sha384-digest
              (&aux (regs (initial-sha384-regs))
                    #+allegro (pair-lo (make-sha512-pair-lo (initial-sha384-regs)))
                    #+allegro (pair-hi (make-sha512-pair-hi (initial-sha384-regs)))
                    (buffer (make-array 128 :element-type '(unsigned-byte 8)))))
             (:copier nil))
  ;; No slots.
  )

(defstruct (sha512/224
             (:include sha512)
             (:constructor %make-sha512/224-digest
              (&aux (regs (initial-sha512/224-regs))
                    #+allegro (pair-lo (make-sha512-pair-lo (initial-sha512/224-regs)))
                    #+allegro (pair-hi (make-sha512-pair-hi (initial-sha512/224-regs)))
                    (buffer (make-array 128 :element-type '(unsigned-byte 8)))))
             (:copier nil))
  ;; No slots.
  )

(defstruct (sha512/256
             (:include sha512)
             (:constructor %make-sha512/256-digest
              (&aux (regs (initial-sha512/256-regs))
                    #+allegro (pair-lo (make-sha512-pair-lo (initial-sha512/256-regs)))
                    #+allegro (pair-hi (make-sha512-pair-hi (initial-sha512/256-regs)))
                    (buffer (make-array 128 :element-type '(unsigned-byte 8)))))
             (:copier nil))
  ;; No slots.
  )

(defmethod reinitialize-instance ((state sha512) &rest initargs)
  (declare (ignore initargs))
  ;; Some versions of Clozure CCL have a bug where the elements of
  ;; +PRISTINE-SHA512-REGISTERS+ are considered to be negative.  Force
  ;; the compiler to see them as positive.
  #+ccl
  (let ((regs (sha512-regs state)))
    (dotimes (i (length +pristine-sha512-registers+))
      (setf (aref regs i) (ldb (byte 64 0) (aref +pristine-sha512-registers+ i)))))
  #-ccl
  (replace (sha512-regs state) +pristine-sha512-registers+)
  #+allegro
  (sha512-copy-pairs-from-regs (sha512-regs state)
                               (sha512-pair-lo state)
                               (sha512-pair-hi state))
  (setf (sha512-amount state) 0
        (sha512-buffer-index state) 0)
  state)

(defmethod reinitialize-instance ((state sha384) &rest initargs)
  (declare (ignore initargs))
  ;; Some versions of Clozure CCL have a bug where the elements of
  ;; +PRISTINE-SHA384-REGISTERS+ are considered to be negative.  Force
  ;; the compiler to see them as positive.
  #+ccl
  (let ((regs (sha384-regs state)))
    (dotimes (i (length +pristine-sha384-registers+))
      (setf (aref regs i) (ldb (byte 64 0) (aref +pristine-sha384-registers+ i)))))
  #-ccl
  (replace (sha384-regs state) +pristine-sha384-registers+)
  #+allegro
  (sha512-copy-pairs-from-regs (sha384-regs state)
                               (sha512-pair-lo state)
                               (sha512-pair-hi state))
  (setf (sha384-amount state) 0
        (sha384-buffer-index state) 0)
  state)

(defmethod reinitialize-instance ((state sha512/224) &rest initargs)
  (declare (ignore initargs))
  #+ccl
  (let ((regs (sha512/224-regs state)))
    (dotimes (i (length +pristine-sha512/224-registers+))
      (setf (aref regs i) (ldb (byte 64 0) (aref +pristine-sha512/224-registers+ i)))))
  #-ccl
  (replace (sha512/224-regs state) +pristine-sha512/224-registers+)
  #+allegro
  (sha512-copy-pairs-from-regs (sha512/224-regs state)
                               (sha512-pair-lo state)
                               (sha512-pair-hi state))
  (setf (sha512/224-amount state) 0
        (sha512/224-buffer-index state) 0)
  state)

(defmethod reinitialize-instance ((state sha512/256) &rest initargs)
  (declare (ignore initargs))
  #+ccl
  (let ((regs (sha512/256-regs state)))
    (dotimes (i (length +pristine-sha512/256-registers+))
      (setf (aref regs i) (ldb (byte 64 0) (aref +pristine-sha512/256-registers+ i)))))
  #-ccl
  (replace (sha512/256-regs state) +pristine-sha512/256-registers+)
  #+allegro
  (sha512-copy-pairs-from-regs (sha512/256-regs state)
                               (sha512-pair-lo state)
                               (sha512-pair-hi state))
  (setf (sha512/256-amount state) 0
        (sha512/256-buffer-index state) 0)
  state)

(defmethod copy-digest ((state sha512) &optional copy)
  (check-type copy (or null sha512))
  (let ((copy (if copy
                  copy
                  (etypecase state
                    (sha512/224 (%make-sha512/224-digest))
                    (sha512/256 (%make-sha512/256-digest))
                    (sha384 (%make-sha384-digest))
                    (sha512 (%make-sha512-digest))))))
    (declare (type sha512 copy))
    (replace (sha512-regs copy) (sha512-regs state))
    #+allegro
    (progn
      (replace (sha512-pair-lo copy) (sha512-pair-lo state))
      (replace (sha512-pair-hi copy) (sha512-pair-hi state)))
    (replace (sha512-buffer copy) (sha512-buffer state))
    (setf (sha512-amount copy) (sha512-amount state)
          (sha512-buffer-index copy) (sha512-buffer-index state))
    copy))

(define-digest-updater sha512
  (flet ((compress (state sequence offset)
           #+allegro
           (when *allegro-native-sha2-p*
             (allegro-native-sha512-transform (sha512-regs state) sequence offset)
             (return-from compress (values)))
           #+allegro
           (let ((w-lo (sha512-schedule-lo state))
                 (w-hi (sha512-schedule-hi state)))
             (declare (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi))
             (fill-block-ub8-be/64-pairs w-lo w-hi sequence offset)
             (update-sha512-block-pairs (sha512-pair-lo state)
                                        (sha512-pair-hi state)
                                        w-lo w-hi))
           #-allegro
           (let ((block (sha512-block state)))
             (fill-block-ub8-be/64 block sequence offset)
             (update-sha512-block (sha512-regs state) block))))
    (declare (dynamic-extent #'compress))
    (declare (notinline mdx-updater))
    (mdx-updater state #'compress sequence start end)))

(define-digest-finalizer ((sha512 64) (sha384 48) (sha512/256 32))
  (let ((regs (sha512-regs state))
        (buffer (sha512-buffer state))
        (buffer-index (sha512-buffer-index state))
        (total-length (* 8 (sha512-amount state))))
    (declare (type sha512-regs regs)
             (type (integer 0 127) buffer-index)
             (type (simple-array (unsigned-byte 8) (128)) buffer))
    (setf (aref buffer buffer-index) #x80)
    #+allegro
    (if *allegro-native-sha2-p*
        (progn
          (when (> buffer-index 111)
            (loop for index of-type (integer 0 128)
               from (1+ buffer-index) below 128
               do (setf (aref buffer index) #x00))
            (allegro-native-sha512-transform regs buffer 0)
            (fill buffer 0 :start 0 :end 128))
          (when (<= buffer-index 111)
            (loop for index of-type (integer 0 128)
               from (1+ buffer-index) below 128
               do (setf (aref buffer index) #x00)))
          (fill buffer 0 :start 112 :end 120)
          (setf (ub64ref/be buffer 120) total-length)
          (allegro-native-sha512-transform regs buffer 0))
        (let ((w-lo (sha512-schedule-lo state))
              (w-hi (sha512-schedule-hi state))
              (r-lo (sha512-pair-lo state))
              (r-hi (sha512-pair-hi state)))
          (declare (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
                   (type (simple-array (unsigned-byte 32) (8)) r-lo r-hi))
          (when (> buffer-index 111)
            (loop for index of-type (integer 0 128)
               from (1+ buffer-index) below 128
               do (setf (aref buffer index) #x00))
            (fill-block-ub8-be/64-pairs w-lo w-hi buffer 0)
            (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
            (dotimes (i 16)
              (setf (aref w-lo i) 0
                    (aref w-hi i) 0)))
          (when (<= buffer-index 111)
            (loop for index of-type (integer 0 128)
               from (1+ buffer-index) below 128
               do (setf (aref buffer index) #x00))
            (fill-block-ub8-be/64-pairs w-lo w-hi buffer 0))
          (setf (aref w-hi 15) (ldb (byte 32 32) total-length)
                (aref w-lo 15) (logand #xffffffff total-length))
          (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
          (sha512-copy-regs-from-pairs regs r-lo r-hi)))
    #-allegro
    (let ((block (sha512-block state)))
      (declare (type (simple-array (unsigned-byte 64) (80)) block))
      (when (> buffer-index 111)
        (loop for index of-type (integer 0 128)
           from (1+ buffer-index) below 128
           do (setf (aref buffer index) #x00))
        (fill-block-ub8-be/64 block buffer 0)
        (update-sha512-block regs block)
        (loop for index of-type (integer 0 16)
           from 0 below 16
           do (setf (aref block index) #x00000000)))
      (when (<= buffer-index 111)
        (loop for index of-type (integer 0 128)
           from (1+ buffer-index) below 128
           do (setf (aref buffer index) #x00))
        (fill-block-ub8-be/64 block buffer 0))
      (setf (aref block 15) total-length)
      (update-sha512-block regs block))
    (finalize-registers state regs)))

(defmethod produce-digest ((state sha512/224) &key digest (digest-start 0))
  ;; 28 octets is not a multiple of the 8-octet register size, so the
  ;; stock finalizer (which unpacks whole registers) cannot be used.
  ;; Finalize exactly like SHA-512 into a scratch buffer, then take 28.
  (let ((state-copy (copy-digest state)))
    (let ((regs (sha512-regs state-copy))
          (buffer (sha512-buffer state-copy))
          (buffer-index (sha512-buffer-index state-copy))
          (total-length (* 8 (sha512-amount state-copy))))
      (declare (type sha512-regs regs)
               (type (integer 0 127) buffer-index)
               (type (simple-array (unsigned-byte 8) (128)) buffer))
      (setf (aref buffer buffer-index) #x80)
      #+allegro
      (if *allegro-native-sha2-p*
          (progn
            (when (> buffer-index 111)
              (loop for index of-type (integer 0 128)
                 from (1+ buffer-index) below 128
                 do (setf (aref buffer index) #x00))
              (allegro-native-sha512-transform regs buffer 0)
              (fill buffer 0 :start 0 :end 128))
            (when (<= buffer-index 111)
              (loop for index of-type (integer 0 128)
                 from (1+ buffer-index) below 128
                 do (setf (aref buffer index) #x00)))
            (fill buffer 0 :start 112 :end 120)
            (setf (ub64ref/be buffer 120) total-length)
            (allegro-native-sha512-transform regs buffer 0))
          (let ((w-lo (sha512-schedule-lo state-copy))
                (w-hi (sha512-schedule-hi state-copy))
                (r-lo (sha512-pair-lo state-copy))
                (r-hi (sha512-pair-hi state-copy)))
            (declare (type (simple-array (unsigned-byte 32) (80)) w-lo w-hi)
                     (type (simple-array (unsigned-byte 32) (8)) r-lo r-hi))
            (when (> buffer-index 111)
              (loop for index of-type (integer 0 128)
                 from (1+ buffer-index) below 128
                 do (setf (aref buffer index) #x00))
              (fill-block-ub8-be/64-pairs w-lo w-hi buffer 0)
              (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
              (dotimes (i 16)
                (setf (aref w-lo i) 0
                      (aref w-hi i) 0)))
            (when (<= buffer-index 111)
              (loop for index of-type (integer 0 128)
                 from (1+ buffer-index) below 128
                 do (setf (aref buffer index) #x00))
              (fill-block-ub8-be/64-pairs w-lo w-hi buffer 0))
            (setf (aref w-hi 15) (ldb (byte 32 32) total-length)
                  (aref w-lo 15) (logand #xffffffff total-length))
            (update-sha512-block-pairs r-lo r-hi w-lo w-hi)
            (sha512-copy-regs-from-pairs regs r-lo r-hi)))
      #-allegro
      (let ((block (sha512-block state-copy)))
        (declare (type (simple-array (unsigned-byte 64) (80)) block))
        (when (> buffer-index 111)
          (loop for index of-type (integer 0 128)
             from (1+ buffer-index) below 128
             do (setf (aref buffer index) #x00))
          (fill-block-ub8-be/64 block buffer 0)
          (update-sha512-block regs block)
          (loop for index of-type (integer 0 16)
             from 0 below 16
             do (setf (aref block index) #x00000000)))
        (when (<= buffer-index 111)
          (loop for index of-type (integer 0 128)
             from (1+ buffer-index) below 128
             do (setf (aref buffer index) #x00))
          (fill-block-ub8-be/64 block buffer 0))
        (setf (aref block 15) total-length)
        (update-sha512-block regs block))
      (let ((target (or digest (make-array 28 :element-type '(unsigned-byte 8))))
            (ds (if digest digest-start 0)))
        (when digest
          (unless (<= 28 (- (length digest) digest-start))
            (error 'insufficient-buffer-space
                   :buffer digest
                   :start digest-start
                   :length 28)))
        (setf (ub64ref/be target (+ ds 0)) (sha512-regs-a regs))
        (setf (ub64ref/be target (+ ds 8)) (sha512-regs-b regs))
        (setf (ub64ref/be target (+ ds 16)) (sha512-regs-c regs))
        (let ((w (sha512-regs-d regs)))
          (setf (aref target (+ ds 24)) (ldb (byte 8 56) w)
                (aref target (+ ds 25)) (ldb (byte 8 48) w)
                (aref target (+ ds 26)) (ldb (byte 8 40) w)
                (aref target (+ ds 27)) (ldb (byte 8 32) w)))
        target))))

(defdigest sha512 :digest-length 64 :block-length 128)
(defdigest sha384 :digest-length 48 :block-length 128)
(defdigest sha512/256 :digest-length 32 :block-length 128)
(defdigest sha512/224 :digest-length 28 :block-length 128)
