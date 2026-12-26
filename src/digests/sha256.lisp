;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; sha256.lisp -- implementation of SHA-2/256 from NIST

(in-package :crypto-unsafe)
(in-ironclad-unsafe-readtable)

(define-digest-registers (sha224 :endian :big :digest-registers 7)
  (a #xc1059ed8)
  (b #x367cd507)
  (c #x3070dd17)
  (d #xf70e5939)
  (e #xffc00b31)
  (f #x68581511)
  (g #x64f98fa7)
  (h #xbefa4fa4))

(defconst +pristine-sha224-registers+ (initial-sha224-regs))

(define-digest-registers (sha256 :endian :big)
  (a #x6a09e667)
  (b #xbb67ae85)
  (c #x3c6ef372)
  (d #xa54ff53a)
  (e #x510e527f)
  (f #x9b05688c)
  (g #x1f83d9ab)
  (h #x5be0cd19))

(defconst +pristine-sha256-registers+ (initial-sha256-regs))

(defconst +sha256-round-constants+
#32@(#x428A2F98 #x71374491 #xB5C0FBCF #xE9B5DBA5 #x3956C25B #x59F111F1
 #x923F82A4 #xAB1C5ED5 #xD807AA98 #x12835B01 #x243185BE #x550C7DC3
 #x72BE5D74 #x80DEB1FE #x9BDC06A7 #xC19BF174 #xE49B69C1 #xEFBE4786
 #x0FC19DC6 #x240CA1CC #x2DE92C6F #x4A7484AA #x5CB0A9DC #x76F988DA
 #x983E5152 #xA831C66D #xB00327C8 #xBF597FC7 #xC6E00BF3 #xD5A79147
 #x06CA6351 #x14292967 #x27B70A85 #x2E1B2138 #x4D2C6DFC #x53380D13
 #x650A7354 #x766A0ABB #x81C2C92E #x92722C85 #xA2BFE8A1 #xA81A664B
 #xC24B8B70 #xC76C51A3 #xD192E819 #xD6990624 #xF40E3585 #x106AA070
 #x19A4C116 #x1E376C08 #x2748774C #x34B0BCB5 #x391C0CB3 #x4ED8AA4A
 #x5B9CCA4F #x682E6FF3 #x748F82EE #x78A5636F #x84C87814 #x8CC70208
 #x90BEFFFA #xA4506CEB #xBEF9A3F7 #xC67178F2))

(defmacro sha256-u32 (x)
  `(the (unsigned-byte 32) ,x))

(defmacro sha256-add32 (x y)
  `(logand #xffffffff
           (+ (sha256-u32 ,x) (sha256-u32 ,y))))

(defmacro sha256-rol32 (x s)
  (let ((s (eval s)))
    `(logand #xffffffff
             (logior
              (sha256-u32
               (ash (logand (sha256-u32 ,x)
                            ,(1- (ash 1 (- 32 s))))
                    ,s))
              (sha256-u32
               (ash (sha256-u32 ,x) ,(- s 32)))))))

(defmacro sha256-ch (x y z)
  `(sha256-u32
    (logxor (sha256-u32 ,z)
            (logand (sha256-u32 ,x)
                    (logxor (sha256-u32 ,y)
                            (sha256-u32 ,z))))))

(defmacro sha256-maj (x y z)
  `(sha256-u32
    (logxor
     (sha256-u32 (logand (sha256-u32 ,x) (sha256-u32 ,y)))
     (sha256-u32 (logand (sha256-u32 ,x) (sha256-u32 ,z)))
     (sha256-u32 (logand (sha256-u32 ,y) (sha256-u32 ,z))))))

(defmacro sha256-sigma0 (x)
  `(sha256-u32
    (logxor (sha256-rol32 ,x 30)
            (sha256-rol32 ,x 19)
            (sha256-rol32 ,x 10))))

(defmacro sha256-sigma1 (x)
  `(sha256-u32
    (logxor (sha256-rol32 ,x 26)
            (sha256-rol32 ,x 21)
            (sha256-rol32 ,x 7))))

(defmacro sha256-expand-sigma0 (x)
  `(sha256-u32
    (logxor (sha256-rol32 ,x 25)
            (sha256-rol32 ,x 14)
            (sha256-u32 (ash (sha256-u32 ,x) -3)))))

(defmacro sha256-expand-sigma1 (x)
  `(sha256-u32
    (logxor (sha256-rol32 ,x 15)
            (sha256-rol32 ,x 13)
            (sha256-u32 (ash (sha256-u32 ,x) -10)))))

(defun update-sha256-block (regs block)
  (declare (type sha256-regs regs))
  (declare (type (simple-array (unsigned-byte 32) (64)) block)
           #.(burn-baby-burn))
  (let ((a (sha256-regs-a regs)) (b (sha256-regs-b regs))
        (c (sha256-regs-c regs)) (d (sha256-regs-d regs))
        (e (sha256-regs-e regs)) (f (sha256-regs-f regs))
        (g (sha256-regs-g regs)) (h (sha256-regs-h regs)))
    (declare (type (unsigned-byte 32) a b c d e f g h))
    (macrolet ((sha256-round (i a b c d e f g h)
                 `(let ((x (sha256-add32
                            (sha256-sigma1 ,e)
                            (sha256-add32
                             (sha256-ch ,e ,f ,g)
                             (sha256-add32
                              ,h
                              (sha256-add32 (aref block ,i)
                                            (aref +sha256-round-constants+ ,i)))))))
                    (declare (type (unsigned-byte 32) x))
                    (setf ,d (sha256-add32 ,d x)
                          ,h (sha256-add32
                              (sha256-sigma0 ,a)
                              (sha256-add32 (sha256-maj ,a ,b ,c) x))))))
      ;; Yay for "implementation-dependent" behavior (6.1.1.4).
      #.(let ((xvars (make-circular-list 'a 'b 'c 'd 'e 'f 'g 'h)))
          (loop for i from 0 below 64
                for vars on xvars by #'(lambda (x) (nthcdr 7 x))
                collect `(sha256-round ,i ,@(circular-list-subseq vars 0 8)) into forms
                finally (return `(progn ,@forms))))
      #.(loop for slot in '(a b c d e f g h)
              collect (let ((regs-accessor (symbolicate '#:sha256-regs- slot)))
                        `(setf (,regs-accessor regs)
                          (sha256-add32 (,regs-accessor regs) ,slot))) into forms
              finally (return `(progn ,@forms)))
      regs)))

(defun update-sha256-block-fast (regs block)
  (declare (type sha256-regs regs)
           (type (simple-array (unsigned-byte 32) (64)) block)
           #.(burn-baby-burn))
  (let ((a (sha256-regs-a regs)) (b (sha256-regs-b regs))
        (c (sha256-regs-c regs)) (d (sha256-regs-d regs))
        (e (sha256-regs-e regs)) (f (sha256-regs-f regs))
        (g (sha256-regs-g regs)) (h (sha256-regs-h regs)))
    (declare (type (unsigned-byte 32) a b c d e f g h))
    (dotimes (i 64)
      (let* ((w (aref block i))
             (k (aref +sha256-round-constants+ i))
             (t1 (sha256-add32
                  h
                  (sha256-add32
                   (sha256-sigma1 e)
                   (sha256-add32 (sha256-ch e f g)
                                 (sha256-add32 w k)))))
             (t2 (sha256-add32 (sha256-sigma0 a)
                               (sha256-maj a b c))))
        (declare (type (unsigned-byte 32) w k t1 t2))
        (psetf h g
               g f
               f e
               e (sha256-add32 d t1)
               d c
               c b
               b a
               a (sha256-add32 t1 t2))))
    (setf (sha256-regs-a regs) (sha256-add32 (sha256-regs-a regs) a)
          (sha256-regs-b regs) (sha256-add32 (sha256-regs-b regs) b)
          (sha256-regs-c regs) (sha256-add32 (sha256-regs-c regs) c)
          (sha256-regs-d regs) (sha256-add32 (sha256-regs-d regs) d)
          (sha256-regs-e regs) (sha256-add32 (sha256-regs-e regs) e)
          (sha256-regs-f regs) (sha256-add32 (sha256-regs-f regs) f)
          (sha256-regs-g regs) (sha256-add32 (sha256-regs-g regs) g)
          (sha256-regs-h regs) (sha256-add32 (sha256-regs-h regs) h))
    regs))

;;;; SHA-NI (SHA-256 SIMD) support
;;;;
;;; SHA-NI instructions (SSE4):
;;;   SHA256MSG1 xmm1, xmm2/m128: 0F 38 C9 /r
;;;   SHA256MSG2 xmm1, xmm2/m128: 0F 38 CA /r
;;;   SHA256RNDS2 xmm1, xmm2/m128: 0F 38 CB /r
;;;;
;;; These operate on XMM registers (128-bit SSE registers) and provide
;;; hardware acceleration for SHA-256 compression.

(defun sha256-expand-block (block)
  (declare (type (simple-array (unsigned-byte 32) (64)) block)
           #.(burn-baby-burn))
  (loop for i of-type fixnum from 16 below 64 do
        (setf (aref block i)
              (sha256-add32
               (sha256-expand-sigma1 (aref block (- i 2)))
               (sha256-add32
                (aref block (- i 7))
                (sha256-add32
                 (sha256-expand-sigma0 (aref block (- i 15)))
                 (aref block (- i 16)))))))
  (values))

;;;; SHA-NI (SHA-256 SIMD) support
;;;;
;;; SHA256MSG1 / SHA256MSG2 / SHA256RNDS2, plus the surrounding PSHUFB,
;;; PSHUFD, PALIGNR and PADDD.  The whole compression function is a single
;;; VOP defined in src/opt/sbcl/x86oid-vm.lisp; the comments there describe
;;; the algorithm and the register layout.

#+(and sbcl x86-64)
(defun sha256ni-compress (regs block)
  "Compress BLOCK into REGS using the SHA-NI instruction set.
   Both arguments are updated in place.

   REGS is the SHA-256 chaining value.  DEFINE-DIGEST-REGISTERS gives it
   the type (SIMPLE-ARRAY (UNSIGNED-BYTE 32) (8)) and lays the slots out as
   a,b,c,d,e,f,g,h, which is exactly the layout the VOP reads and writes,
   so it can be handed over without any shuffling or copying.  BLOCK holds
   the 64 message words as (unsigned-byte 32) values in big-endian order.

   SHA256RNDS2 uses the NP 0F 38 CB /r encoding (no 66 prefix, no
   immediate) on both Intel and AMD CPUs."
  (declare (type sha256-regs regs)
           (type (simple-array (unsigned-byte 32) (64)) block))
  (sha256ni-compress-block regs block +sha256-round-constants+)
  regs)

;;; ECL's portable Lisp arithmetic is slow enough for SHA-256 to dominate
;;; XMSS tree hashing (one XMSS tree needs about six million compression
;;; blocks), so ECL builds use C-inline SHA-256 compression.  Keeping the
;;; whole compression in C avoids the C integer promotion and truncation
;;; problems of composing it from the per-operation FFI:C-INLINE helpers
;;; used by IRONCLAD-UNSAFE-ASSEMBLY.
#+(and ecl (not ecl-bytecmp))
(ffi:clines "
#ifndef IRONCLAD_SHA256_NATIVE
#define IRONCLAD_SHA256_NATIVE
#define IRONCLAD_SHA256_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void
ironclad_sha256_compress_words(uint32_t *r, const uint32_t *b, const uint32_t *k)
{
  uint32_t a = r[0], bb = r[1], cc = r[2], d = r[3];
  uint32_t e = r[4], f = r[5], g = r[6], h = r[7];
  uint32_t w[64];
  uint32_t s0, s1, S0, S1, ch, maj, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = b[i];
  for (i = 16; i < 64; i++)
    {
      s0 = IRONCLAD_SHA256_ROTR(w[i - 15], 7)
         ^ IRONCLAD_SHA256_ROTR(w[i - 15], 18)
         ^ (w[i - 15] >> 3);
      s1 = IRONCLAD_SHA256_ROTR(w[i - 2], 17)
         ^ IRONCLAD_SHA256_ROTR(w[i - 2], 19)
         ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
  for (i = 0; i < 64; i++)
    {
      S1 = IRONCLAD_SHA256_ROTR(e, 6)
         ^ IRONCLAD_SHA256_ROTR(e, 11)
         ^ IRONCLAD_SHA256_ROTR(e, 25);
      ch = (e & f) ^ ((~e) & g);
      t1 = h + S1 + ch + k[i] + w[i];
      S0 = IRONCLAD_SHA256_ROTR(a, 2)
         ^ IRONCLAD_SHA256_ROTR(a, 13)
         ^ IRONCLAD_SHA256_ROTR(a, 22);
      maj = (a & bb) ^ (a & cc) ^ (bb & cc);
      t2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = cc;
      cc = bb;
      bb = a;
      a = t1 + t2;
    }
  r[0] += a;
  r[1] += bb;
  r[2] += cc;
  r[3] += d;
  r[4] += e;
  r[5] += f;
  r[6] += g;
  r[7] += h;
}
static void
ironclad_sha256_compress_bytes(uint32_t *r, const uint8_t *b, const uint32_t *k)
{
  uint32_t w[16];
  int i;
  for (i = 0; i < 16; i++)
    w[i] = ((uint32_t) b[4 * i] << 24)
         | ((uint32_t) b[4 * i + 1] << 16)
         | ((uint32_t) b[4 * i + 2] << 8)
         | (uint32_t) b[4 * i + 3];
  ironclad_sha256_compress_words(r, w, k);
}
static void
ironclad_sha256_digest_bytes(uint8_t *out, const uint8_t *msg, size_t len,
                            const uint32_t *k)
{
  uint32_t r[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                   0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  uint8_t block[64];
  size_t rem;
  uint64_t bits = (uint64_t) len * 8;
  int i;
  while (len >= 64)
    {
      ironclad_sha256_compress_bytes(r, msg, k);
      msg += 64;
      len -= 64;
    }
  rem = len;
  for (i = 0; i < 64; i++)
    block[i] = 0;
  for (i = 0; i < (int) rem; i++)
    block[i] = msg[i];
  block[rem] = 0x80;
  if (rem >= 56)
    {
      ironclad_sha256_compress_bytes(r, block, k);
      for (i = 0; i < 64; i++)
        block[i] = 0;
    }
  for (i = 0; i < 8; i++)
    block[56 + i] = (uint8_t) (bits >> (56 - 8 * i));
  ironclad_sha256_compress_bytes(r, block, k);
  for (i = 0; i < 8; i++)
    {
      out[4 * i] = (uint8_t) (r[i] >> 24);
      out[4 * i + 1] = (uint8_t) (r[i] >> 16);
      out[4 * i + 2] = (uint8_t) (r[i] >> 8);
      out[4 * i + 3] = (uint8_t) r[i];
    }
}
#endif
")

#+(and ecl (not ecl-bytecmp))
(defun sha256-compress-native (regs block)
  (declare (type sha256-regs regs)
           (type (simple-array (unsigned-byte 32) (64)) block))
  (ffi:c-inline (regs block +sha256-round-constants+)
                (t t t)
                :void
                "ironclad_sha256_compress_words((#0)->array.self.b32, (#1)->array.self.b32, (#2)->array.self.b32);"
                :side-effects t)
  regs)

#+(and ecl (not ecl-bytecmp))
(defun sha256-native-octets (input)
  "Return the SHA-256 of INPUT as a fresh simple 32-octet vector."
  (declare (type (simple-array (unsigned-byte 8) (*)) input))
  (let ((out (make-array 32 :element-type '(unsigned-byte 8))))
    (ffi:c-inline (input out +sha256-round-constants+)
                  (t t t)
                  :void
                  "ironclad_sha256_digest_bytes((#1)->array.self.b8, (#0)->array.self.b8, (#0)->array.dim, (#2)->array.self.b32);"
                  :side-effects t)
    out))

(defun sha256-compress-word-block (regs block)
  "Compress one 16-word big-endian BLOCK into REGS.
   BLOCK must hold the sixteen message words in big-endian order; the
   message schedule is either computed by the SHA-NI VOP, by ECL's
   C-inline compressor, or expanded in place by the portable path.  Every
   compression goes through this function so that the final block of a
   message is as fast as the streaming ones: the finalizer used to take
   the portable path even on machines with SHA-NI, which made hashing a
   short message (the common case for HMAC and HKDF) several times
   slower than it needed to be."
  (declare (type sha256-regs regs)
           (type (simple-array (unsigned-byte 32) (64)) block))
  #+(and sbcl x86-64)
  (if (sha-ni-supported-p)
      (sha256ni-compress regs block)
      (progn
        (sha256-expand-block block)
        (update-sha256-block regs block)))
  #+(and ecl (not ecl-bytecmp))
  (sha256-compress-native regs block)
  #-(or (and sbcl x86-64)
        (and ecl (not ecl-bytecmp)))
  (progn
    (sha256-expand-block block)
    (update-sha256-block regs block))
  regs)

;;; mid-level

(defstruct (sha256
             (:constructor %make-sha256-digest nil)
             (:copier nil)
             (:include mdx))
  (regs (initial-sha256-regs) :type sha256-regs :read-only t)
  (block (make-array 64 :element-type '(unsigned-byte 32))
    :type (simple-array (unsigned-byte 32) (64)) :read-only t))

(defstruct (sha224
             (:include sha256)
             (:constructor %make-sha224-digest (&aux (regs (initial-sha224-regs))))
             (:copier nil))
  ;; No slots.
  )

(defmethod reinitialize-instance ((state sha256) &rest initargs)
  (declare (ignore initargs))
  (replace (sha256-regs state) +pristine-sha256-registers+)
  (setf (sha256-amount state) 0
        (sha256-buffer-index state) 0)
  state)

(defmethod reinitialize-instance ((state sha224) &rest initargs)
  (declare (ignore initargs))
  (replace (sha224-regs state) +pristine-sha224-registers+)
  (setf (sha224-amount state) 0
        (sha224-buffer-index state) 0)
  state)

(defmethod copy-digest ((state sha256) &optional copy)
  (check-type copy (or null sha256))
  (let ((copy (if copy
                  copy
                  (etypecase state
                    (sha224 (%make-sha224-digest))
                    (sha256 (%make-sha256-digest))))))
    (declare (type sha256 copy))
    (replace (sha256-regs copy) (sha256-regs state))
    (replace (sha256-buffer copy) (sha256-buffer state))
    (setf (sha256-amount copy) (sha256-amount state)
          (sha256-buffer-index copy) (sha256-buffer-index state))
    copy))

(define-digest-updater sha256
  (flet ((compress (state sequence offset)
           #+allegro
           (when *allegro-native-sha2-p*
             (allegro-native-sha256-transform (sha256-regs state) sequence offset)
             (return-from compress (values)))
           (let ((block (sha256-block state)))
             (fill-block-ub8-be block sequence offset)
             #+(and sbcl x86-64)
             (if (sha-ni-supported-p)
                 (sha256ni-compress (sha256-regs state) block)
                 (progn
                   (sha256-expand-block block)
                   (update-sha256-block-fast (sha256-regs state) block)))
             #+(and ecl (not ecl-bytecmp))
             (sha256-compress-native (sha256-regs state) block)
             #-(or (and sbcl x86-64)
                   (and ecl (not ecl-bytecmp)))
             (progn
               (sha256-expand-block block)
               (update-sha256-block-fast (sha256-regs state) block)))))
    (declare (dynamic-extent #'compress))
    (declare (notinline mdx-updater))
    (mdx-updater state #'compress sequence start end)))

(define-digest-finalizer ((sha256 32) (sha224 28))
  (let ((regs (sha256-regs state))
        (block (sha256-block state))
        (buffer (sha256-buffer state))
        (buffer-index (sha256-buffer-index state))
        (total-length (* 8 (sha256-amount state))))
    (declare (type sha256-regs regs)
             (type (integer 0 63) buffer-index)
             (type (simple-array (unsigned-byte 32) (64)) block)
             (type (simple-array (unsigned-byte 8) (64)) buffer))
    (setf (aref buffer buffer-index) #x80)
    #+allegro
    (if *allegro-native-sha2-p*
        (progn
          (when (> buffer-index 55)
            (loop for index of-type (integer 0 64)
               from (1+ buffer-index) below 64
               do (setf (aref buffer index) #x00))
            (allegro-native-sha256-transform regs buffer 0)
            (fill buffer 0 :start 0 :end 64))
          (when (<= buffer-index 55)
            (loop for index of-type (integer 0 64)
               from (1+ buffer-index) below 64
               do (setf (aref buffer index) #x00)))
          (setf (ub64ref/be buffer 56) total-length)
          (allegro-native-sha256-transform regs buffer 0))
        (progn
          (when (> buffer-index 55)
            (loop for index of-type (integer 0 64)
               from (1+ buffer-index) below 64
               do (setf (aref buffer index) #x00))
            (fill-block-ub8-be block buffer 0)
            (sha256-compress-word-block regs block)
            (loop for index of-type (integer 0 16)
               from 0 below 16
               do (setf (aref block index) #x00000000)))
          (when (<= buffer-index 55)
            (loop for index of-type (integer 0 64)
               from (1+ buffer-index) below 64
               do (setf (aref buffer index) #x00))
            ;; copy the data to BLOCK prematurely
            (fill-block-ub8-be block buffer 0))
          ;; fill in the remaining block data
          (store-data-length block total-length 14 t)
          (sha256-compress-word-block regs block)))
    #-allegro
    (progn
      (when (> buffer-index 55)
        (loop for index of-type (integer 0 64)
           from (1+ buffer-index) below 64
           do (setf (aref buffer index) #x00))
        (fill-block-ub8-be block buffer 0)
        (sha256-compress-word-block regs block)
        (loop for index of-type (integer 0 16)
           from 0 below 16
           do (setf (aref block index) #x00000000)))
      (when (<= buffer-index 55)
        (loop for index of-type (integer 0 64)
           from (1+ buffer-index) below 64
           do (setf (aref buffer index) #x00))
        ;; copy the data to BLOCK prematurely
        (fill-block-ub8-be block buffer 0))
      ;; fill in the remaining block data
      (store-data-length block total-length 14 t)
      (sha256-compress-word-block regs block))
    (finalize-registers state regs)))

(defdigest sha256 :digest-length 32 :block-length 64)
(defdigest sha224 :digest-length 28 :block-length 64)

;;; NOTE: SHA256NI-MSG1, -MSG2, -RNDS2, -RNDS2-3, -PADDD, -PSHUFD-0E,
;;; -PSHUFB and -PALIGNR-4 are SBCL VOPs defined in
;;; src/opt/sbcl/x86oid-vm.lisp.  They deliberately have no Lisp
;;; definition here: defining one would shadow the VOP translation and
;;; silently fall back to the portable path.  Their signatures are
;;; declared with DEFKNOWN in src/opt/sbcl/fndb.lisp, e.g.
;;;
;;;   (sha256ni-msg1 x y)            ; X := SHA256MSG1(X, Y)
;;;   (sha256ni-rnds2-3 kw dst src)  ; DST := SHA256RNDS2(KW, DST, SRC)
;;;   (sha256ni-paddd dst src)       ; DST := DST + SRC (mod 2^32)
