;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; sha3.lisp -- implementation of SHA-3 from NIST

(in-package :crypto-unsafe)

;;; ECL boxes every 64-bit lane operation.  Run the Keccak-f[1600] permutation
;;; and the lane-oriented absorb/extract helpers in C-inline code on ECL.
#+(and ecl (not ecl-bytecmp))
(ffi:clines "
#ifndef IRONCLAD_KECCAK_NATIVE
#define IRONCLAD_KECCAK_NATIVE
static uint64_t
ironclad_keccak_rotl64(uint64_t x, int n)
{
  if (n == 0)
    return x;
  return (x << n) | (x >> (64 - n));
}
static uint64_t
ironclad_keccak_load_le64(const uint8_t *p)
{
  return ((uint64_t) p[0])
       | ((uint64_t) p[1] << 8)
       | ((uint64_t) p[2] << 16)
       | ((uint64_t) p[3] << 24)
       | ((uint64_t) p[4] << 32)
       | ((uint64_t) p[5] << 40)
       | ((uint64_t) p[6] << 48)
       | ((uint64_t) p[7] << 56);
}
static void
ironclad_keccak_f1600(uint64_t *st)
{
  static const uint64_t rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
  };
  static const uint8_t rot[25] = {
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
  };
  uint64_t c[5], d[5], b[25];
  int r, x, y;
  for (r = 0; r < 24; r++)
    {
      for (x = 0; x < 5; x++)
        c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
      for (x = 0; x < 5; x++)
        d[x] = c[(x + 4) % 5] ^ ironclad_keccak_rotl64(c[(x + 1) % 5], 1);
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          st[x + 5 * y] ^= d[x];
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          {
            int nx = y;
            int ny = (2 * x + 3 * y) % 5;
            b[nx + 5 * ny] = ironclad_keccak_rotl64(st[x + 5 * y],
                                                  rot[x + 5 * y]);
          }
      for (y = 0; y < 5; y++)
        for (x = 0; x < 5; x++)
          st[x + 5 * y] = b[x + 5 * y]
            ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
      st[0] ^= rc[r];
    }
}
static void
ironclad_keccak_merge(uint64_t *state, size_t rate_bytes,
                      const uint8_t *input, size_t start)
{
  size_t lanes = rate_bytes / 8;
  size_t i;
  for (i = 0; i < lanes; i++)
    state[i] ^= ironclad_keccak_load_le64(input + start + 8 * i);
}
static void
ironclad_keccak_extract(const uint64_t *state, uint8_t *digest,
                        size_t start, size_t output_bytes)
{
  size_t i;
  for (i = 0; i < 25 && i * 8 < output_bytes; i++)
    {
      uint64_t lane = state[i];
      size_t off = i * 8;
      size_t n = output_bytes - off;
      size_t j;
      if (n > 8)
        n = 8;
      for (j = 0; j < n; j++)
        digest[start + off + j] = (uint8_t) (lane >> (8 * j));
    }
}
#endif
")


;;;
;;; Keccak state and parameters
;;;

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defconstant +keccak-state-columns+ 5)
  (defconstant +keccak-state-rows+ 5)
  (defconstant +keccak-state-lanes+ 25)
  (defconstant +keccak-lane-width+ 64)
  (defconstant +keccak-lane-byte-width+ 8)
  (defconstant +keccak-rounds+ 24))

(deftype keccak-lane ()
  `(unsigned-byte ,+keccak-lane-width+))

(deftype keccak-state ()
  `(simple-array keccak-lane (,+keccak-state-lanes+)))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defconst +keccak-rotate-offsets+
    (make-array (list +keccak-state-columns+ +keccak-state-rows+)
                :element-type '(unsigned-byte 8)
                :initial-contents '(( 0 36  3 41 18)
                                    ( 1 44 10 45  2)
                                    (62  6 43 15 61)
                                    (28 55 25 21 56)
                                    (27 20 39  8 14))))

  (defconst +keccak-round-constants+
    (make-array 24
                :element-type 'keccak-lane
                :initial-contents '(#x0000000000000001
                                    #x0000000000008082
                                    #x800000000000808a
                                    #x8000000080008000
                                    #x000000000000808b
                                    #x0000000080000001
                                    #x8000000080008081
                                    #x8000000000008009
                                    #x000000000000008a
                                    #x0000000000000088
                                    #x0000000080008009
                                    #x000000008000000a
                                    #x000000008000808b
                                    #x800000000000008b
                                    #x8000000000008089
                                    #x8000000000008003
                                    #x8000000000008002
                                    #x8000000000000080
                                    #x000000000000800a
                                    #x800000008000000a
                                    #x8000000080008081
                                    #x8000000000008080
                                    #x0000000080000001
                                    #x8000000080008008))))

(defmacro get-keccak-rotate-offset (x y &environment env)
  (aref +keccak-rotate-offsets+
        (eval (trivial-macroexpand-all x env))
        (eval (trivial-macroexpand-all y env))))

(declaim (inline get-keccak-round-constant)
         (ftype (function ((integer 0 23)) keccak-lane) get-keccak-round-constant))
(defun get-keccak-round-constant (i)
  (declare (type (integer 0 23) i)
           (optimize (speed 3) (space 0) (safety 0) (debug 0)))
  (let ((constants (load-time-value +keccak-round-constants+ t)))
    (declare (type (simple-array keccak-lane (24)) constants))
    (aref constants i)))

(declaim (inline make-keccak-state)
         (ftype (function () keccak-state) make-keccak-state))
(defun make-keccak-state ()
  (declare (optimize (speed 3) (space 0) (safety 0) (debug 0)))
  (make-array #.+keccak-state-lanes+ :element-type 'keccak-lane :initial-element 0))


;;;
;;; Transforming linear input/output to state array
;;;

(defun keccak-state-merge-input (state bit-rate input start)
  (declare (type keccak-state state)
           (type (integer 0 1600) bit-rate)
           (type (simple-array (unsigned-byte 8) (*)) input)
           (type fixnum start)
           (optimize (speed 3) (space 0) (safety 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (ffi:c-inline (state bit-rate input start)
                  (t :unsigned-int t :unsigned-int)
                  :void
                  "ironclad_keccak_merge((#0)->array.self.b64, (size_t) #1 / 8, (#2)->array.self.b8, (size_t) #3);"
                  :side-effects t)
    (return-from keccak-state-merge-input (values)))
  (let ((rate-bytes (truncate bit-rate 8)))
    (declare (type (integer 0 200) rate-bytes))
    (dotimes (y +keccak-state-rows+)
      (dotimes (x +keccak-state-columns+)
        (let* ((element (+ (the fixnum (* y +keccak-state-columns+)) x))
               (offset (* element +keccak-lane-byte-width+))
               (index (the fixnum (+ start offset))))
          (when (>= offset rate-bytes)
            (return-from keccak-state-merge-input))
          ;; Build the lane as two fixnum halves; the old code shifted
          ;; each byte into place separately, boxing intermediately.
          (let ((lo (+ (aref input index)
                       (ash (aref input (+ index 1)) 8)
                       (ash (aref input (+ index 2)) 16)
                       (ash (aref input (+ index 3)) 24)))
                (hi (+ (aref input (+ index 4))
                       (ash (aref input (+ index 5)) 8)
                       (ash (aref input (+ index 6)) 16)
                       (ash (aref input (+ index 7)) 24))))
            (declare (type (unsigned-byte 32) lo hi))
            (setf (aref state element)
                  (logxor (aref state element)
                          (+ lo (ash hi 32))))))))))

(defun keccak-state-extract-output (state output-bytes &optional (digest nil) (start 0))
  (let* ((digest (or digest
                     (make-array (list output-bytes) :element-type '(unsigned-byte 8))))
         (lanes (min (* +keccak-state-columns+ +keccak-state-rows+)
                     (ceiling output-bytes +keccak-lane-byte-width+))))
    (declare (type keccak-state state)
             (type fixnum output-bytes start)
             (type (simple-array (unsigned-byte 8) (*)) digest))
    #+(and ecl (not ecl-bytecmp))
    (progn
      (ffi:c-inline (state digest start output-bytes)
                    (t t :unsigned-int :unsigned-int)
                    :void
                    "ironclad_keccak_extract((#0)->array.self.b64, (#1)->array.self.b8, (size_t) #2, (size_t) #3);"
                    :side-effects t)
      (return-from keccak-state-extract-output digest))
    ;; Only the first LANES elements can contribute output: the digest is
    ;; the little-endian state array, so element N lives at byte 8N.  When
    ;; the whole lane fits, store it with one unaligned 64-bit write; the
    ;; tail lane, if any, still goes out byte by byte.
    (dotimes (element lanes)
      (let* ((offset (* element +keccak-lane-byte-width+))
             (base (+ start offset))
             (lane (aref state element)))
        (declare (type fixnum offset base))
        (if (<= (+ offset +keccak-lane-byte-width+) output-bytes)
            (setf (ub64ref/le digest base) lane)
            ;; Split the lane once and store the remaining bytes with
            ;; constant shift counts.  A variable (byte 8 (* 8 i)) put
            ;; SBCL on the generic path, which cost a quarter of ML-DSA
            ;; verification.
            (let* ((lo (ldb (byte 32 0) lane))
                   (hi (ldb (byte 32 32) lane))
                   (limit (+ start output-bytes)))
              (declare (type (unsigned-byte 32) lo hi)
                       (type fixnum limit))
              (macrolet ((put (at shift value)
                           `(when (< (+ base ,at) limit)
                              (setf (aref digest (+ base ,at))
                                    (ldb (byte 8 ,shift) ,value)))))
                (put 0 0 lo) (put 1 8 lo) (put 2 16 lo) (put 3 24 lo)
                (put 4 0 hi) (put 5 8 hi) (put 6 16 hi) (put 7 24 hi))))))
    digest))


;;;
;;; Keccak rounds
;;;

(defmacro with-keccak-state-accessors ((&rest states) &body body)
  "Bind the contents of the state(s) array(s) to local variables, and save
the content on normal form exit."
  (let ((bindings nil) (mappings nil) (save-forms nil))
    (loop for state in states
          for map = (make-array '(#.+keccak-state-columns+ #.+keccak-state-rows+))
          do
       (dotimes (y +keccak-state-rows+)
         (dotimes (x +keccak-state-columns+)
           (let ((sym (make-symbol (format nil "~A-~D-~D" state x y))))
             (setf (aref map x y) sym)
             (push `(,sym (aref ,state ,(+ x (* y +keccak-state-columns+))))
                   bindings)
             (push `(setf (aref ,state ,(+ x (* y +keccak-state-columns+))) ,sym)
                   save-forms))))
       (push (cons state map) mappings))
    `(let (,@bindings)
       (declare (ignorable ,@(mapcar #'car bindings))
                (type keccak-lane ,@(mapcar #'car bindings)))
       (macrolet ((state-aref (state x y &environment env)
                    (let ((entry (assoc state ',mappings)))
                      (unless entry (error 'ironclad-unsafe-error
                                           :format-control "Strange: ~S!"
                                           :format-arguments (list state)))
                      (aref (cdr entry)
                            (eval (trivial-macroexpand-all x env))
                            (eval (trivial-macroexpand-all y env))))))
         (multiple-value-prog1 (progn ,@body)
           ,@save-forms)))))

(defmacro with-temp-keccak-state ((&rest temps) &body body)
  "Bind local variables for each temporary state."
  (let ((bindings nil) (mappings nil))
    (loop for temp in temps
          for map = (make-array '(#.+keccak-state-columns+ #.+keccak-state-rows+))
          do
       (dotimes (y +keccak-state-rows+)
         (dotimes (x +keccak-state-columns+)
           (let ((sym (make-symbol (format nil "~A-~D-~D" temp x y))))
             (setf (aref map x y) sym)
             (push `(,sym 0) bindings))))
       (push (cons temp map) mappings))
    `(let (,@bindings)
       (declare (ignorable ,@(mapcar #'car bindings))
                (type keccak-lane ,@(mapcar #'car bindings)))
       (macrolet ((temp-state-aref (temp x y &environment env)
                    (let ((entry (assoc temp ',mappings)))
                      (unless entry (error 'ironclad-unsafe-error
                                           :format-control "Strange: ~S!"
                                           :format-arguments (list temp)))
                      (aref (cdr entry)
                            (eval (trivial-macroexpand-all x env))
                            (eval (trivial-macroexpand-all y env))))))
         ,@body))))

(defmacro with-temp-keccak-rows ((&rest rows) &body body)
  "Bind local variables for each temporary row."
  (let ((bindings nil) (mappings nil))
    (loop for row in rows
          for map = (make-array '(#.+keccak-state-columns+))
          do
       (dotimes (x +keccak-state-columns+)
         (let ((sym (make-symbol (format nil "~A-~D" row x))))
           (setf (aref map x) sym)
           (push `(,sym 0) bindings)))
       (push (cons row map) mappings))
    `(let (,@bindings)
       (declare (ignorable ,@(mapcar #'car bindings))
                (type keccak-lane ,@(mapcar #'car bindings)))
       (macrolet ((temp-row-aref (row x &environment env)
                    (let ((entry (assoc row ',mappings)))
                      (unless entry (error 'ironclad-unsafe-error
                                           :format-control "Strange: ~S!"
                                           :format-arguments (list row)))
                      (aref (cdr entry)
                            (eval (trivial-macroexpand-all x env))))))
         ,@body))))

#+(and sbcl x86-64 ironclad-unsafe-assembly)
(defvar *keccak-asm-enabled* t
  "Use KECCAK-F1600-ANDN-ASM for the permutation when the CPU has BMI1.")

#+allegro
(progn
  (defconst +keccak-round-constants-lo+
    (let ((a (make-array 24 :element-type '(unsigned-byte 32))))
      (dotimes (i 24 a)
        (setf (aref a i)
              (logand #xffffffff (aref +keccak-round-constants+ i))))))
  (defconst +keccak-round-constants-hi+
    (let ((a (make-array 24 :element-type '(unsigned-byte 32))))
      (dotimes (i 24 a)
        (setf (aref a i)
              (ash (aref +keccak-round-constants+ i) -32)))))

  (defmacro keccak-allegro-round-body ()
    (flet ((prev (x) (mod (+ x 4) 5))
           (next (x) (mod (+ x 1) 5))
           (next2 (x) (mod (+ x 2) 5))
           (row2 (x y) (mod (+ (* 2 x) (* 3 y)) 5)))
      `(progn
         ,@(loop for x from 0 below 5
                 collect `(multiple-value-bind (l h)
                              (pair64-xor5
                               (s-lo ,x 0) (s-hi ,x 0)
                               (s-lo ,x 1) (s-hi ,x 1)
                               (s-lo ,x 2) (s-hi ,x 2)
                               (s-lo ,x 3) (s-hi ,x 3)
                               (s-lo ,x 4) (s-hi ,x 4))
                            (setf (c-lo ,x) l (c-hi ,x) h)))
         ,@(loop for x from 0 below 5
                 collect `(multiple-value-bind (rl rh)
                              (pair64-rol (c-lo ,(next x)) (c-hi ,(next x)) 1)
                            (multiple-value-bind (l h)
                                (pair64-xor2
                                 (c-lo ,(prev x)) (c-hi ,(prev x)) rl rh)
                              (setf (d-lo ,x) l (d-hi ,x) h))))
         ,@(loop for x from 0 below 5
                 append (loop for y from 0 below 5
                              collect `(multiple-value-bind (l h)
                                           (pair64-xor2
                                            (s-lo ,x ,y) (s-hi ,x ,y)
                                            (d-lo ,x) (d-hi ,x))
                                         (setf (s-lo ,x ,y) l (s-hi ,x ,y) h))))
         ,@(loop for x from 0 below 5
                 append (loop for y from 0 below 5
                              collect `(multiple-value-bind (l h)
                                           (pair64-rol
                                            (s-lo ,x ,y) (s-hi ,x ,y)
                                            ,(aref +keccak-rotate-offsets+ x y))
                                         (setf (b-lo ,y ,(row2 x y)) l
                                               (b-hi ,y ,(row2 x y)) h))))
         ,@(loop for x from 0 below 5
                 append (loop for y from 0 below 5
                              collect `(multiple-value-bind (nl nh)
                                           (pair64-andc1
                                            (b-lo ,(next x) ,y) (b-hi ,(next x) ,y)
                                            (b-lo ,(next2 x) ,y) (b-hi ,(next2 x) ,y))
                                         (multiple-value-bind (l h)
                                             (pair64-xor2
                                              (b-lo ,x ,y) (b-hi ,x ,y) nl nh)
                                           (setf (s-lo ,x ,y) l (s-hi ,x ,y) h))))))))

  (defmacro with-keccak-allegro-locals ((state) &body body)
    (let ((bindings nil)
          (saves nil)
          (s-lo-map (make-array '(5 5)))
          (s-hi-map (make-array '(5 5)))
          (b-lo-map (make-array '(5 5)))
          (b-hi-map (make-array '(5 5)))
          (c-lo-map (make-array 5))
          (c-hi-map (make-array 5))
          (d-lo-map (make-array 5))
          (d-hi-map (make-array 5)))
      (dotimes (y 5)
        (dotimes (x 5)
          (let ((idx (+ x (* 5 y)))
                (lo (gensym "SLO"))
                (hi (gensym "SHI"))
                (blo (gensym "BLO"))
                (bhi (gensym "BHI")))
            (setf (aref s-lo-map x y) lo
                  (aref s-hi-map x y) hi
                  (aref b-lo-map x y) blo
                  (aref b-hi-map x y) bhi)
            (push `(,lo (logand #xffffffff (aref ,state ,idx))) bindings)
            (push `(,hi (ash (aref ,state ,idx) -32)) bindings)
            (push `(,blo 0) bindings)
            (push `(,bhi 0) bindings)
            (push `(setf (aref ,state ,idx)
                         (logior (ash ,hi 32) ,lo))
                  saves))))
      (dotimes (x 5)
        (let ((clo (gensym "CLO"))
              (chi (gensym "CHI"))
              (dlo (gensym "DLO"))
              (dhi (gensym "DHI")))
          (setf (aref c-lo-map x) clo
                (aref c-hi-map x) chi
                (aref d-lo-map x) dlo
                (aref d-hi-map x) dhi)
          (push `(,clo 0) bindings)
          (push `(,chi 0) bindings)
          (push `(,dlo 0) bindings)
          (push `(,dhi 0) bindings)))
      (setf bindings (nreverse bindings)
            saves (nreverse saves))
      `(let (,@bindings)
         (declare (type (unsigned-byte 32) ,@(mapcar #'car bindings)))
         (macrolet
             ((s-lo (x y) (aref ',s-lo-map x y))
              (s-hi (x y) (aref ',s-hi-map x y))
              (b-lo (x y) (aref ',b-lo-map x y))
              (b-hi (x y) (aref ',b-hi-map x y))
              (c-lo (x) (aref ',c-lo-map x))
              (c-hi (x) (aref ',c-hi-map x))
              (d-lo (x) (aref ',d-lo-map x))
              (d-hi (x) (aref ',d-hi-map x)))
           (multiple-value-prog1
               (progn ,@body)
             ,@saves)))))

  (defmacro with-keccak-allegro-pair-locals ((state-lo state-hi) &body body)
    (let ((bindings nil)
          (saves nil)
          (s-lo-map (make-array '(5 5)))
          (s-hi-map (make-array '(5 5)))
          (b-lo-map (make-array '(5 5)))
          (b-hi-map (make-array '(5 5)))
          (c-lo-map (make-array 5))
          (c-hi-map (make-array 5))
          (d-lo-map (make-array 5))
          (d-hi-map (make-array 5)))
      (dotimes (y 5)
        (dotimes (x 5)
          (let ((idx (+ x (* 5 y)))
                (lo (gensym "SLO"))
                (hi (gensym "SHI"))
                (blo (gensym "BLO"))
                (bhi (gensym "BHI")))
            (setf (aref s-lo-map x y) lo
                  (aref s-hi-map x y) hi
                  (aref b-lo-map x y) blo
                  (aref b-hi-map x y) bhi)
            (push `(,lo (aref ,state-lo ,idx)) bindings)
            (push `(,hi (aref ,state-hi ,idx)) bindings)
            (push `(,blo 0) bindings)
            (push `(,bhi 0) bindings)
            (push `(setf (aref ,state-lo ,idx) ,lo
                         (aref ,state-hi ,idx) ,hi)
                  saves))))
      (dotimes (x 5)
        (let ((clo (gensym "CLO"))
              (chi (gensym "CHI"))
              (dlo (gensym "DLO"))
              (dhi (gensym "DHI")))
          (setf (aref c-lo-map x) clo
                (aref c-hi-map x) chi
                (aref d-lo-map x) dlo
                (aref d-hi-map x) dhi)
          (push `(,clo 0) bindings)
          (push `(,chi 0) bindings)
          (push `(,dlo 0) bindings)
          (push `(,dhi 0) bindings)))
      (setf bindings (nreverse bindings)
            saves (nreverse saves))
      `(let (,@bindings)
         (declare (type (unsigned-byte 32) ,@(mapcar #'car bindings)))
         (macrolet
             ((s-lo (x y) (aref ',s-lo-map x y))
              (s-hi (x y) (aref ',s-hi-map x y))
              (b-lo (x y) (aref ',b-lo-map x y))
              (b-hi (x y) (aref ',b-hi-map x y))
              (c-lo (x) (aref ',c-lo-map x))
              (c-hi (x) (aref ',c-hi-map x))
              (d-lo (x) (aref ',d-lo-map x))
              (d-hi (x) (aref ',d-hi-map x)))
           (multiple-value-prog1
               (progn ,@body)
             ,@saves)))))

  (defun keccak-rounds-pairs (state-lo state-hi)
    (declare (type (simple-array (unsigned-byte 32) (25)) state-lo state-hi)
             (optimize (speed 3) (space 0) (safety 0) (debug 0)))
    (with-keccak-allegro-pair-locals (state-lo state-hi)
      (let ((rc-lo +keccak-round-constants-lo+)
            (rc-hi +keccak-round-constants-hi+))
        (declare (type (simple-array (unsigned-byte 32) (24)) rc-lo rc-hi))
        (dotimes (i 24)
          (keccak-allegro-round-body)
          (multiple-value-bind (l h)
              (pair64-xor2 (s-lo 0 0) (s-hi 0 0)
                           (aref rc-lo i) (aref rc-hi i))
            (setf (s-lo 0 0) l (s-hi 0 0) h)))))
    (values))

  (defun keccak-merge-input-pairs (state-lo state-hi bit-rate input start)
    (declare (type (simple-array (unsigned-byte 32) (25)) state-lo state-hi)
             (type (integer 0 1600) bit-rate)
             (type (simple-array (unsigned-byte 8) (*)) input)
             (type fixnum start)
             (optimize (speed 3) (space 0) (safety 0) (debug 0)))
    (let ((lanes (truncate bit-rate 64)))
      (declare (type fixnum lanes))
      (dotimes (i lanes)
        (let* ((off (+ start (* i 8)))
               (lo (ub32ref/le input off))
               (hi (ub32ref/le input (+ off 4))))
          (declare (type (unsigned-byte 32) lo hi))
          (setf (aref state-lo i) (logxor (aref state-lo i) lo)
                (aref state-hi i) (logxor (aref state-hi i) hi)))))
    (values))

  (defun keccak-extract-output-pairs (state-lo state-hi output-bytes digest start)
    (declare (type (simple-array (unsigned-byte 32) (25)) state-lo state-hi)
             (type fixnum output-bytes start)
             (type (simple-array (unsigned-byte 8) (*)) digest)
             (optimize (speed 3) (space 0) (safety 0) (debug 0)))
    (loop for i of-type fixnum from 0 below 25
          for off of-type fixnum = 0 then (+ off 8)
          while (< off output-bytes)
          do (let ((base (+ start off))
                   (lo (aref state-lo i))
                   (hi (aref state-hi i))
                   (remaining (- output-bytes off)))
               (declare (type fixnum base remaining)
                        (type (unsigned-byte 32) lo hi))
               (cond
                 ((>= remaining 8)
                  (setf (ub32ref/le digest base) lo
                        (ub32ref/le digest (+ base 4)) hi))
                 ((>= remaining 4)
                  (setf (ub32ref/le digest base) lo)
                  (loop for k of-type fixnum from 0 below (- remaining 4)
                        do (setf (aref digest (+ base 4 k))
                                 (ldb (byte 8 (* 8 k)) hi))))
                 (t
                  (loop for k of-type fixnum from 0 below remaining
                        do (setf (aref digest (+ base k))
                                 (ldb (byte 8 (* 8 k)) lo)))))))
    digest)

  (defun sha3-update-allegro (state vector start end)
    (declare (type sha3 state)
             (type (simple-array (unsigned-byte 8) (*)) vector)
             (type fixnum start end)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((state-lo (sha3-state-lo state))
           (state-hi (sha3-state-hi state))
           (buffer (sha3-buffer state))
           (buffer-index (sha3-buffer-index state))
           (rate-bytes (truncate (sha3-bit-rate state) 8)))
      (declare (type (simple-array (unsigned-byte 32) (25)) state-lo state-hi)
               (type (simple-array (unsigned-byte 8) (200)) buffer)
               (type (integer 0 199) buffer-index)
               (type fixnum rate-bytes))
      (unless (zerop buffer-index)
        (let ((remainder (- rate-bytes buffer-index))
              (length (- end start)))
          (declare (type fixnum remainder length))
          (when (< length remainder)
            (replace buffer vector :start1 buffer-index
                                    :end1 (+ buffer-index length)
                                    :start2 start :end2 end)
            (setf (sha3-buffer-index state) (+ buffer-index length))
            (return-from sha3-update-allegro (values)))
          (replace buffer vector :start1 buffer-index :end1 rate-bytes
                                  :start2 start :end2 (+ start remainder))
          (keccak-merge-input-pairs state-lo state-hi (* 8 rate-bytes) buffer 0)
          (keccak-rounds-pairs state-lo state-hi)
          (setf (sha3-buffer-index state) 0)
          (incf start remainder)))
      (loop while (<= (+ start rate-bytes) end)
            do (keccak-merge-input-pairs state-lo state-hi
                                         (* 8 rate-bytes) vector start)
               (keccak-rounds-pairs state-lo state-hi)
               (incf start rate-bytes))
      (let ((left (- end start)))
        (declare (type fixnum left))
        (when (> left 0)
          (replace buffer vector :start1 0 :end1 left
                                  :start2 start :end2 end)
          (setf (sha3-buffer-index state) left))))
    (values))

  (defun sha3-finalize-padding-type (state)
    (cond ((typep state '(or shake128 shake256)) :xof)
          ((let ((cshake-class (find-class 'cshake nil)))
             (and cshake-class (typep state cshake-class)))
           (if (and (zerop (length (slot-value state 'function-name)))
                    (zerop (length (slot-value state 'customization))))
               :xof
               :cshake))
          ((typep state '(or keccak/224 keccak/256 keccak/384 keccak))
           :keccak)
          (t :sha3)))

  (defun sha3-finalize-allegro (state digest digest-start)
    (declare (type sha3 state)
             (type (simple-array (unsigned-byte 8) (*)) digest)
             (type integer digest-start)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let ((padding-type (sha3-finalize-padding-type state))
          (state-lo (sha3-state-lo state))
          (state-hi (sha3-state-hi state))
          (buffer (sha3-buffer state))
          (buffer-index (sha3-buffer-index state))
          (bit-rate (sha3-bit-rate state))
          (output-byte-length (digest-length state)))
      (declare (type (simple-array (unsigned-byte 32) (25)) state-lo state-hi)
               (type (simple-array (unsigned-byte 8) (200)) buffer)
               (type (integer 0 199) buffer-index)
               (type (integer 0 1600) bit-rate)
               (type fixnum output-byte-length))
      (let* ((rate-bytes (truncate bit-rate 8))
             (last-byte (1- rate-bytes))
             (last-lane (1- (truncate rate-bytes 8)))
             (pad-lane (truncate buffer-index 8))
             (pad-lane-end (1- (* 8 (1+ pad-lane))))
             (pad-byte (ecase padding-type
                         (:xof #x1f) (:cshake #x04)
                         (:keccak #x01) (:sha3 #x06))))
        (declare (type fixnum rate-bytes last-byte last-lane
                       pad-lane pad-lane-end)
                 (type (unsigned-byte 8) pad-byte))
        (setf (aref buffer buffer-index) pad-byte)
        (loop for index of-type fixnum from (1+ buffer-index) to pad-lane-end
              do (setf (aref buffer index) #x00))
        (when (= pad-lane last-lane)
          (setf (aref buffer last-byte)
                (logior #x80 (aref buffer last-byte))))
        (keccak-merge-input-pairs state-lo state-hi
                                  (* 64 (1+ pad-lane)) buffer 0)
        (unless (= pad-lane last-lane)
          (setf (aref state-hi last-lane)
                (logxor (aref state-hi last-lane) #x80000000)))
        (keccak-rounds-pairs state-lo state-hi)
        (setf (sha3-buffer-index state) 0)
        (let ((output-size 0)
              (chunk-size rate-bytes))
          (declare (type fixnum output-size chunk-size))
          (loop until (= output-size output-byte-length) do
            (let ((n (min (- output-byte-length output-size) chunk-size)))
              (declare (type fixnum n))
              (keccak-extract-output-pairs state-lo state-hi n digest
                                           (+ digest-start output-size))
              (incf output-size n)
              (when (< output-size output-byte-length)
                (keccak-rounds-pairs state-lo state-hi)))))))
    digest)

  (defun sha3-update-allegro-native (state vector start end)
    (declare (type sha3 state)
             (type (simple-array (unsigned-byte 8) (*)) vector)
             (type fixnum start end)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((kstate (sha3-state state))
           (buffer (sha3-buffer state))
           (buffer-index (sha3-buffer-index state))
           (rate-bytes (truncate (sha3-bit-rate state) 8)))
      (declare (type keccak-state kstate)
               (type (simple-array (unsigned-byte 8) (200)) buffer)
               (type (integer 0 199) buffer-index)
               (type fixnum rate-bytes))
      (unless (zerop buffer-index)
        (let ((remainder (- rate-bytes buffer-index))
              (length (- end start)))
          (declare (type fixnum remainder length))
          (when (< length remainder)
            (replace buffer vector :start1 buffer-index
                                    :end1 (+ buffer-index length)
                                    :start2 start :end2 end)
            (setf (sha3-buffer-index state) (+ buffer-index length))
            (return-from sha3-update-allegro-native (values)))
          (replace buffer vector :start1 buffer-index :end1 rate-bytes
                                  :start2 start :end2 (+ start remainder))
          (allegro-native-keccak-memxor kstate 0 buffer 0 rate-bytes)
          (allegro-native-keccak-permute kstate)
          (setf (sha3-buffer-index state) 0)
          (incf start remainder)))
      (loop while (<= (+ start rate-bytes) end)
            do (allegro-native-keccak-memxor kstate 0 vector start rate-bytes)
               (allegro-native-keccak-permute kstate)
               (incf start rate-bytes))
      (let ((left (- end start)))
        (declare (type fixnum left))
        (when (> left 0)
          (replace buffer vector :start1 0 :end1 left
                                  :start2 start :end2 end)
          (setf (sha3-buffer-index state) left))))
    (values))

  (defun sha3-finalize-allegro-native (state digest digest-start)
    (declare (type sha3 state)
             (type (simple-array (unsigned-byte 8) (*)) digest)
             (type integer digest-start)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((padding-type (sha3-finalize-padding-type state))
           (kstate (sha3-state state))
           (buffer (sha3-buffer state))
           (buffer-index (sha3-buffer-index state))
           (bit-rate (sha3-bit-rate state))
           (output-byte-length (digest-length state)))
      (declare (type keccak-state kstate)
               (type (simple-array (unsigned-byte 8) (200)) buffer)
               (type (integer 0 199) buffer-index)
               (type (integer 0 1600) bit-rate)
               (type fixnum output-byte-length))
      (let* ((rate-bytes (truncate bit-rate 8))
             (last-byte (1- rate-bytes))
             (last-lane (1- (truncate rate-bytes 8)))
             (pad-lane (truncate buffer-index 8))
             (pad-lane-end (1- (* 8 (1+ pad-lane))))
             (pad-byte (ecase padding-type
                         (:xof #x1f) (:cshake #x04)
                         (:keccak #x01) (:sha3 #x06))))
        (declare (type fixnum rate-bytes last-byte last-lane
                       pad-lane pad-lane-end)
                 (type (unsigned-byte 8) pad-byte))
        (setf (aref buffer buffer-index) pad-byte)
        (loop for index of-type fixnum from (1+ buffer-index) to pad-lane-end
              do (setf (aref buffer index) #x00))
        (when (= pad-lane last-lane)
          (setf (aref buffer last-byte)
                (logior #x80 (aref buffer last-byte))))
        (allegro-native-keccak-memxor kstate 0 buffer 0 (* 8 (1+ pad-lane)))
        (unless (= pad-lane last-lane)
          (let ((lane-start (* 8 last-lane)))
            (declare (type fixnum lane-start))
            (fill buffer 0 :start lane-start :end (+ lane-start 8))
            (setf (aref buffer last-byte) #x80)
            (allegro-native-keccak-memxor kstate lane-start buffer lane-start 8)))
        (allegro-native-keccak-permute kstate)
        (setf (sha3-buffer-index state) 0)
        (let ((output-size 0)
              (chunk-size rate-bytes))
          (declare (type fixnum output-size chunk-size))
          (loop until (= output-size output-byte-length) do
            (let ((n (min (- output-byte-length output-size) chunk-size)))
              (declare (type fixnum n))
              (allegro-native-keccak-extract kstate buffer n)
              (replace digest buffer
                       :start1 (+ digest-start output-size)
                       :end1 (+ digest-start output-size n)
                       :start2 0 :end2 n)
              (incf output-size n)
              (when (< output-size output-byte-length)
                (allegro-native-keccak-permute kstate)))))))
    digest)

  (defun keccak-rounds-allegro (state)
    (declare (type keccak-state state)
             (optimize (speed 3) (space 0) (safety 0) (debug 0)))
    (with-keccak-allegro-locals (state)
      (let ((rc-lo +keccak-round-constants-lo+)
            (rc-hi +keccak-round-constants-hi+))
        (declare (type (simple-array (unsigned-byte 32) (24)) rc-lo rc-hi))
        (dotimes (i 24)
          (keccak-allegro-round-body)
          (multiple-value-bind (l h)
              (pair64-xor2 (s-lo 0 0) (s-hi 0 0)
                           (aref rc-lo i) (aref rc-hi i))
            (setf (s-lo 0 0) l (s-hi 0 0) h)))))
    (values)))

(declaim (ftype (function (keccak-state)) keccak-rounds))
(defun keccak-rounds (state)
  (declare (type keccak-state state)
           (optimize (speed 3) (space 0) (safety 0) (debug 0)))
  #+allegro
  (progn
    (if *allegro-native-keccak-p*
        (allegro-native-keccak-permute state)
        (keccak-rounds-allegro state))
    (return-from keccak-rounds (values)))
  #+(and sbcl x86-64 ironclad-unsafe-assembly)
  (when (and *keccak-asm-enabled* (bmi1-supported-p))
    (keccak-f1600-andn-asm state +keccak-round-constants+)
    (return-from keccak-rounds (values)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (ffi:c-inline (state) (t) :void
                  "ironclad_keccak_f1600((#0)->array.self.b64);"
                  :side-effects t)
    (return-from keccak-rounds (values)))
  (with-keccak-state-accessors (state)
    (with-temp-keccak-state (b)
      (with-temp-keccak-rows (c d)
        (dotimes (i #.+keccak-rounds+)
          (dotimes-unrolled (x +keccak-state-columns+)
            (setf (temp-row-aref c x)
                  (logxor (state-aref state x 0)
                          (state-aref state x 1)
                          (state-aref state x 2)
                          (state-aref state x 3)
                          (state-aref state x 4))))
          (dotimes-unrolled (x +keccak-state-columns+)
            (setf (temp-row-aref d x)
                  (logxor (temp-row-aref c (mod (+ +keccak-state-columns+ (1- x)) +keccak-state-columns+))
                          (rol64 (temp-row-aref c (mod (1+ x) +keccak-state-columns+)) 1))))
          (dotimes-unrolled (x +keccak-state-columns+)
            (dotimes-unrolled (y +keccak-state-rows+)
              (setf (state-aref state x y)
                    (logxor (state-aref state x y) (temp-row-aref d x)))))
          (dotimes-unrolled (x +keccak-state-columns+)
            (dotimes-unrolled (y +keccak-state-rows+)
              (setf (temp-state-aref b y (mod (+ (* 2 x) (* 3 y)) +keccak-state-rows+))
                    (rol64 (state-aref state x y) (get-keccak-rotate-offset x y)))))
          (dotimes-unrolled (x +keccak-state-columns+)
            (dotimes-unrolled (y +keccak-state-rows+)
              (setf (state-aref state x y)
                    (logxor (temp-state-aref b x y)
                            (logandc1 (temp-state-aref b (mod (1+ x) +keccak-state-columns+) y)
                                      (temp-state-aref b (mod (+ x 2) +keccak-state-columns+) y))))))
          (setf (state-aref state 0 0) (logxor (state-aref state 0 0)
                                               (get-keccak-round-constant i)))))))
  (values))




;;;
;;; SHA-3
;;;

(defstruct (sha3
             (:constructor %make-sha3-digest nil)
             (:copier nil))
  (state (make-keccak-state) :type keccak-state)
  #+allegro
  (state-lo (make-array +keccak-state-lanes+ :element-type '(unsigned-byte 32)
                        :initial-element 0)
            :type (simple-array (unsigned-byte 32) (#.+keccak-state-lanes+)))
  #+allegro
  (state-hi (make-array +keccak-state-lanes+ :element-type '(unsigned-byte 32)
                        :initial-element 0)
            :type (simple-array (unsigned-byte 32) (#.+keccak-state-lanes+)))
  (bit-rate 576 :type (integer 0 1600))
  (buffer (make-array 200 :element-type '(unsigned-byte 8))
          :type (simple-array (unsigned-byte 8) (200)))
  (buffer-index 0 :type (integer 0 199))
  (output-length 64))

(defstruct (sha3/384
             (:include sha3)
             (:constructor %make-sha3/384-digest
                           (&aux (bit-rate 832)
                                 (output-length 48)))
             (:copier nil)))

(defstruct (sha3/256
             (:include sha3)
             (:constructor %make-sha3/256-digest
                           (&aux (bit-rate 1088)
                                 (output-length 32)))
             (:copier nil)))

(defstruct (sha3/224
             (:include sha3)
             (:constructor %make-sha3/224-digest
                           (&aux (bit-rate 1152)
                                 (output-length 28)))
             (:copier nil)))

(defstruct (keccak
             (:include sha3)
             (:constructor %make-keccak-digest
                           (&aux (bit-rate 576)
                                 (output-length 64)))
             (:copier nil)))

(defstruct (keccak/384
             (:include sha3)
             (:constructor %make-keccak/384-digest
                           (&aux (bit-rate 832)
                                 (output-length 48)))
             (:copier nil)))

(defstruct (keccak/256
             (:include sha3)
             (:constructor %make-keccak/256-digest
                           (&aux (bit-rate 1088)
                                 (output-length 32)))
             (:copier nil)))

(defstruct (keccak/224
             (:include sha3)
             (:constructor %make-keccak/224-digest
                           (&aux (bit-rate 1152)
                                 (output-length 28)))
             (:copier nil)))

(defstruct (shake256
             (:include sha3)
             (:constructor %make-shake256 (bit-rate output-length))
             (:copier nil)))

(defstruct (shake128
             (:include sha3)
             (:constructor %make-shake128 (bit-rate output-length))
             (:copier nil)))

(defun %make-shake256-digest (&key (output-length 32))
  (%make-shake256 1088 output-length))

(defun %make-shake128-digest (&key (output-length 16))
  (%make-shake128 1344 output-length))

(defun sha3-reset-state (state)
  "Clear the Keccak state of STATE in place."
  (declare (type sha3 state))
  #+allegro
  (if *allegro-native-keccak-p*
      (fill (sha3-state state) 0)
      (progn
        (fill (sha3-state-lo state) 0)
        (fill (sha3-state-hi state) 0)))
  #-allegro
  (setf (sha3-state state) (make-keccak-state))
  state)

(defun sha3-copy-state (to from)
  "Copy the Keccak state of FROM into TO."
  (declare (type sha3 to from))
  #+allegro
  (if *allegro-native-keccak-p*
      (replace (sha3-state to) (sha3-state from))
      (progn
        (replace (sha3-state-lo to) (sha3-state-lo from))
        (replace (sha3-state-hi to) (sha3-state-hi from))))
  #-allegro
  (replace (sha3-state to) (sha3-state from))
  to)

(defmethod block-length ((state shake256))
  136)

(defmethod block-length ((state shake128))
  168)

(defmethod digest-length ((state shake256))
  (sha3-output-length state))

(defmethod digest-length ((state shake128))
  (sha3-output-length state))

(defmethod reinitialize-instance ((state sha3) &rest initargs)
  (declare (ignore initargs))
  (sha3-reset-state state)
  (setf (sha3-buffer-index state) 0)
  state)

(defmethod copy-digest ((state sha3) &optional copy)
  (check-type copy (or null sha3))
  (let ((copy (if copy
                  copy
                  (etypecase state
                    (shake128 (%make-shake128-digest))
                    (shake256 (%make-shake256-digest))
                    (keccak/224 (%make-keccak/224-digest))
                    (keccak/256 (%make-keccak/256-digest))
                    (keccak/384 (%make-keccak/384-digest))
                    (keccak (%make-keccak-digest))
                    (sha3/224 (%make-sha3/224-digest))
                    (sha3/256 (%make-sha3/256-digest))
                    (sha3/384 (%make-sha3/384-digest))
                    (sha3 (%make-sha3-digest))))))
    (declare (type sha3 copy))
    (sha3-copy-state copy state)
    (setf (sha3-bit-rate copy) (sha3-bit-rate state))
    (replace (sha3-buffer copy) (sha3-buffer state))
    (setf (sha3-buffer-index copy) (sha3-buffer-index state))
    (setf (sha3-output-length copy) (sha3-output-length state))
    copy))

(defun sha3-update (state vector start end)
  (declare (type sha3 state)
           (type (simple-array (unsigned-byte 8) (*)) vector)
           (type fixnum start end)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (return-from sha3-update
    (if *allegro-native-keccak-p*
        (sha3-update-allegro-native state vector start end)
        (sha3-update-allegro state vector start end)))
  (let* ((keccak-state (sha3-state state))
         (buffer (sha3-buffer state))
         (buffer-index (sha3-buffer-index state))
         (bit-rate (sha3-bit-rate state))
         (rate-bytes (truncate bit-rate 8)))
    (declare (type keccak-state keccak-state)
             (type (simple-array (unsigned-byte 8) (200)) buffer)
             (type (integer 0 199) buffer-index)
             (type (integer 0 1600) bit-rate)
             (type (integer 0 200) rate-bytes))

    ;; Handle potential remaining bytes
    (unless (zerop buffer-index)
      (let ((remainder (- rate-bytes buffer-index))
            (length (- end start)))
        (declare (type fixnum remainder length))
        (replace buffer vector :start1 buffer-index :end1 rate-bytes :start2 start :end2 end)

        ;; Return if still unfilled buffer
        (when (< length remainder)
          (incf (sha3-buffer-index state) length)
          (return-from sha3-update))

        ;; Else handle now complete buffer
        (keccak-state-merge-input keccak-state bit-rate buffer 0)
        (keccak-rounds keccak-state)
        (setf (sha3-buffer-index state) 0)
        (setf start (+ start remainder))))

    ;; Now handle full blocks, stuff any remainder into buffer
    (loop for block-offset of-type fixnum from start below end by rate-bytes
          do (cond
               ((<= (+ block-offset rate-bytes) end)
                (keccak-state-merge-input keccak-state bit-rate vector block-offset)
                (keccak-rounds keccak-state))
               (t
                (replace buffer vector :start1 0 :end1 rate-bytes :start2 block-offset :end2 end)
                (setf (sha3-buffer-index state) (- end block-offset))))))
  (values))

(defun sha3-finalize (state digest digest-start)
  (declare (type sha3 state)
           (type (simple-array (unsigned-byte 8) (*)) digest)
           (type integer digest-start)
           (optimize (speed 3) (safety 1) (space 0) (debug 0)))
  #+allegro
  (return-from sha3-finalize
    (if *allegro-native-keccak-p*
        (sha3-finalize-allegro-native state digest digest-start)
        (sha3-finalize-allegro state digest digest-start)))
  (let ((padding-type (cond ((typep state '(or shake128 shake256))
                                 :xof)
                                ;; cshake lives in a later-loaded subsystem;
                                ;; resolve it dynamically so standalone SHA-3
                                ;; keeps working.  Empty cSHAKE degrades to
                                ;; SHAKE entirely, padding included.
                                ((let ((cshake-class (find-class 'cshake nil)))
                                   (and cshake-class (typep state cshake-class)))
                                 (if (and (zerop (length (slot-value state 'function-name)))
                                          (zerop (length (slot-value state 'customization))))
                                     :xof
                                     :cshake))
                                ((typep state '(or keccak/224 keccak/256 keccak/384 keccak))
                                 :keccak)
                                (t :sha3)))
        (keccak-state (sha3-state state))
        (buffer (sha3-buffer state))
        (buffer-index (sha3-buffer-index state))
        (bit-rate (sha3-bit-rate state))
        (output-byte-length (digest-length state)))
    (declare (type keccak-state keccak-state)
             (type (simple-array (unsigned-byte 8) (200)) buffer)
             (type (integer 0 199) buffer-index)
             (type (integer 0 1600) bit-rate)
             (type integer output-byte-length))

    ;; Pad in place and absorb only the lanes that can be nonzero.
    ;; PAD-MESSAGE-TO-WIDTH used to allocate a fresh padded block, copy
    ;; the message into it and absorb the whole rate; an SLH-DSA hash
    ;; pads a 16-octet message in a 136-octet rate, so 14 of the 17
    ;; lanes were zeros absorbed thousands of times per operation.
    (let* ((rate-bytes (truncate bit-rate 8))
           (last-byte (1- rate-bytes))
           (last-lane (1- (truncate rate-bytes +keccak-lane-byte-width+)))
           (pad-lane (truncate buffer-index +keccak-lane-byte-width+))
           (pad-lane-end (1- (* +keccak-lane-byte-width+ (1+ pad-lane))))
           (pad-byte (ecase padding-type
                       (:xof #x1f) (:cshake #x04) (:keccak #x01) (:sha3 #x06))))
      (declare (type fixnum rate-bytes last-byte last-lane
                     pad-lane pad-lane-end)
               (type (unsigned-byte 8) pad-byte))
      (setf (aref buffer buffer-index) pad-byte)
      (loop for index of-type fixnum from (1+ buffer-index) to pad-lane-end
            do (setf (aref buffer index) #x00))
      (when (= pad-lane last-lane)
        (setf (aref buffer last-byte)
              (logior #x80 (aref buffer last-byte))))
      (keccak-state-merge-input keccak-state
                                (* 8 +keccak-lane-byte-width+ (1+ pad-lane))
                                buffer 0)
      ;; The 0x80 terminator sits in the last lane; add it directly
      ;; instead of absorbing the run of zeros between the two lanes.
      (unless (= pad-lane last-lane)
        (setf (aref keccak-state last-lane)
              (logxor (aref keccak-state last-lane) (ash #x80 56)))))
    (keccak-rounds keccak-state)
    (setf (sha3-buffer-index state) 0)

    ;; Get output.  The state is permuted only *between* output blocks:
    ;; no caller squeezes again after finalizing, so a permutation after
    ;; the last block is dead work.  It used to run unconditionally, which
    ;; doubled the permutations of every short hash (an SLH-DSA-SHAKE
    ;; signature made ~211k permutations where ~106k suffice).
    (let ((output-size 0)
          (chunk-size (truncate bit-rate 8)))
      (loop until (= output-size output-byte-length) do
        (let ((n (min (- output-byte-length output-size) chunk-size)))
          (keccak-state-extract-output keccak-state n digest (+ digest-start output-size))
          (incf output-size n)
          (when (< output-size output-byte-length)
            (keccak-rounds keccak-state)))))
    digest))

(define-digest-updater sha3
  (sha3-update state sequence start end))

(define-digest-finalizer ((sha3 64)
                          (sha3/384 48)
                          (sha3/256 32)
                          (sha3/224 28)
                          (keccak 64)
                          (keccak/384 48)
                          (keccak/256 32)
                          (keccak/224 28))
  (sha3-finalize state digest digest-start))

(defdigest sha3 :digest-length 64 :block-length 72)
(defdigest sha3/384 :digest-length 48 :block-length 104)
(defdigest sha3/256 :digest-length 32 :block-length 136)
(defdigest sha3/224 :digest-length 28 :block-length 144)

(defdigest keccak :digest-length 64 :block-length 72)
(defdigest keccak/384 :digest-length 48 :block-length 104)
(defdigest keccak/256 :digest-length 32 :block-length 136)
(defdigest keccak/224 :digest-length 28 :block-length 144)

(defmethod produce-digest ((state shake256) &key digest (digest-start 0))
  (let ((digest-size (digest-length state))
        (state-copy (copy-digest state)))
    (if digest
        (if (> digest-size (- (length digest) digest-start))
            (error 'insufficient-buffer-space
                   :buffer digest :start digest-start
                   :length digest-size)
            (sha3-finalize state-copy digest digest-start))
        (sha3-finalize state-copy
                       (make-array digest-size :element-type '(unsigned-byte 8))
                       0))))

(defmethod produce-digest ((state shake128) &key digest (digest-start 0))
  (let ((digest-size (digest-length state))
        (state-copy (copy-digest state)))
    (if digest
        (if (> digest-size (- (length digest) digest-start))
            (error 'insufficient-buffer-space
                   :buffer digest :start digest-start
                   :length digest-size)
            (sha3-finalize state-copy digest digest-start))
        (sha3-finalize state-copy
                       (make-array digest-size :element-type '(unsigned-byte 8))
                       0))))

(setf (get 'shake256 '%digest-length) 32)
(setf (get 'shake256 '%make-digest) (symbol-function '%make-shake256-digest))
(setf (get 'shake128 '%digest-length) 16)
(setf (get 'shake128 '%make-digest) (symbol-function '%make-shake128-digest))
