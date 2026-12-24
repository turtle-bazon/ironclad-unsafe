;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
(in-package :crypto-unsafe)


;;; scrypt from Colin Percival's
;;; "Stronger Key Derivation via Sequential Memory-Hard Functions"
;;; presented at BSDCan'09, May 2009.
;;; http://www.tarsnap.com/scrypt.html

;;; ECL's portable Lisp loops over the Salsa20/8 mixer dominate scrypt.
;;; Run the complete SMix mixer in C-inline code on ECL; the algorithm is
;;; a direct translation of BLOCK-MIX and SMIX below.
#+(and ecl (not ecl-bytecmp))
(ffi:clines "
#ifndef IRONCLAD_SCRYPT_NATIVE
#define IRONCLAD_SCRYPT_NATIVE
#define IRONCLAD_SCRYPT_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define IRONCLAD_SCRYPT_QR(a, b, c, d) \\
  x[a] ^= IRONCLAD_SCRYPT_ROTL(x[d] + x[c], 7); \\
  x[b] ^= IRONCLAD_SCRYPT_ROTL(x[a] + x[d], 9); \\
  x[c] ^= IRONCLAD_SCRYPT_ROTL(x[b] + x[a], 13); \\
  x[d] ^= IRONCLAD_SCRYPT_ROTL(x[c] + x[b], 18)
static void
ironclad_scrypt_salsa20_8(uint8_t *buffer)
{
  uint32_t state[16], x[16], v;
  int i;
  for (i = 0; i < 16; i++)
    state[i] = (uint32_t) buffer[4 * i]
             | ((uint32_t) buffer[4 * i + 1] << 8)
             | ((uint32_t) buffer[4 * i + 2] << 16)
             | ((uint32_t) buffer[4 * i + 3] << 24);
  for (i = 0; i < 16; i++)
    x[i] = state[i];
  for (i = 0; i < 4; i++)
    {
      IRONCLAD_SCRYPT_QR(4, 8, 12, 0);
      IRONCLAD_SCRYPT_QR(9, 13, 1, 5);
      IRONCLAD_SCRYPT_QR(14, 2, 6, 10);
      IRONCLAD_SCRYPT_QR(3, 7, 11, 15);
      IRONCLAD_SCRYPT_QR(1, 2, 3, 0);
      IRONCLAD_SCRYPT_QR(6, 7, 4, 5);
      IRONCLAD_SCRYPT_QR(11, 8, 9, 10);
      IRONCLAD_SCRYPT_QR(12, 13, 14, 15);
    }
  for (i = 0; i < 16; i++)
    {
      v = x[i] + state[i];
      buffer[4 * i] = (uint8_t) v;
      buffer[4 * i + 1] = (uint8_t) (v >> 8);
      buffer[4 * i + 2] = (uint8_t) (v >> 16);
      buffer[4 * i + 3] = (uint8_t) (v >> 24);
    }
}
static void
ironclad_scrypt_block_mix(uint8_t *b, uint8_t *xy, size_t xy_start, size_t r)
{
  uint8_t xs[64];
  size_t i, k;
  for (k = 0; k < 64; k++)
    xs[k] = b[(2 * r - 1) * 64 + k];
  for (i = 0; i < 2 * r; i++)
    {
      for (k = 0; k < 64; k++)
        xs[k] ^= b[i * 64 + k];
      ironclad_scrypt_salsa20_8(xs);
      for (k = 0; k < 64; k++)
        xy[xy_start + i * 64 + k] = xs[k];
    }
  for (i = 0; i < r; i++)
    for (k = 0; k < 64; k++)
      b[i * 64 + k] = xy[xy_start + i * 128 + k];
  for (i = 0; i < r; i++)
    for (k = 0; k < 64; k++)
      b[(i + r) * 64 + k] = xy[xy_start + i * 128 + 64 + k];
}
static void
ironclad_scrypt_smix(uint8_t *b, size_t b_start, size_t r, size_t n,
                     uint8_t *v, uint8_t *xy)
{
  size_t xy_start = 128 * r;
  size_t smix_length = 128 * r;
  size_t i, j, k;
  uint32_t jv;
  for (k = 0; k < smix_length; k++)
    xy[k] = b[b_start + k];
  for (i = 0; i < n; i++)
    {
      for (k = 0; k < smix_length; k++)
        v[i * smix_length + k] = xy[k];
      ironclad_scrypt_block_mix(xy, xy, xy_start, r);
    }
  for (i = 0; i < n; i++)
    {
      jv = (uint32_t) xy[(2 * r - 1) * 64]
         | ((uint32_t) xy[(2 * r - 1) * 64 + 1] << 8)
         | ((uint32_t) xy[(2 * r - 1) * 64 + 2] << 16)
         | ((uint32_t) xy[(2 * r - 1) * 64 + 3] << 24);
      j = jv & (n - 1);
      for (k = 0; k < smix_length; k++)
        xy[k] ^= v[j * smix_length + k];
      ironclad_scrypt_block_mix(xy, xy, xy_start, r);
    }
  for (k = 0; k < smix_length; k++)
    b[b_start + k] = xy[k];
}
#endif
")

#+(and ecl (not ecl-bytecmp))
(defun scrypt-smix-native (b b-start r n v xy)
  (declare (type (simple-array (unsigned-byte 8) (*)) b v xy)
           (type fixnum b-start r n))
  (ffi:c-inline (b b-start r n v xy)
                (t :unsigned-int :unsigned-int :unsigned-int t t)
                :void
                "ironclad_scrypt_smix((#0)->array.self.b8, (size_t) #1, (size_t) #2, (size_t) #3, (#4)->array.self.b8, (#5)->array.self.b8);"
                :side-effects t)
  (values))

(defclass scrypt-kdf ()
 ((n :initarg :n :reader scrypt-kdf-N)
  (r :initarg :r :reader scrypt-kdf-r)
  (p :initarg :p :reader scrypt-kdf-p)))

(defun scrypt-vector-salsa (b)
  (declare (type (simple-octet-vector 64) b))
  (let ((x (make-array 16 :element-type '(unsigned-byte 32))))
    (declare (type (simple-array (unsigned-byte 32) (16)) x))
    (declare (dynamic-extent x))
    (fill-block-ub8-le x b 0)
    (salsa20/8-core b x)))

(defun block-mix (b xy xy-start r)
  (declare (type (simple-array (unsigned-byte 8) (*)) b xy))
  ;; The derivation of the bound here is that (* I 64) in the first loop below
  ;; must be a legitimate array index.  That loop runs to (* 2 R), hence the
  ;; truncation by 128.  The subtraction of 64 comes from loops further down.
  (declare (type (integer 0 (#.(truncate (- array-dimension-limit 64) 128))) r))
  (let ((xs (make-array 64 :element-type '(unsigned-byte 8))))
    (declare (type (simple-array (unsigned-byte 8) (64)) xs))
    (declare (dynamic-extent xs))
    (replace xs b :start2 (* 64 (1- (* 2 r))) :end1 64)
    (dotimes (i (* 2 r))
      (xor-block 64 xs 0 b (* i 64) xs 0)
      (scrypt-vector-salsa xs)
      (replace xy xs :start1 (+ xy-start (* i 64)) :end2 64))
    (dotimes (i r)
      (replace b xy :start1 (* i 64) :end1 (+ 64 (* i 64)) :start2 (+ xy-start (* 64 2 i))))
    (dotimes (i r)
      (replace b xy :start1 (* 64 (+ i r)) :end1 (+ (* 64 (+ i r)) 64) :start2 (+ xy-start (* 64 (1+ (* i 2))))))))

(defun smix (b b-start r N v xy)
  (declare (type (simple-array (unsigned-byte 8) (*)) b v xy))
  (declare (type (integer 0 (#.(truncate array-dimension-limit 128))) r))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (scrypt-smix-native b b-start r N v xy)
    (values))
  #-(and ecl (not ecl-bytecmp))
  (let ((x xy)
        (xy-start (* 128 r))
        (smix-length (* 128 r)))
    (replace x b :end1 smix-length :start2 b-start)
    (dotimes (i N)
      (replace v x :start1 (* i smix-length) :end2 smix-length)
      (block-mix x xy xy-start r))
    (dotimes (i N)
      (let ((j (ldb (byte 32 0) (logand (ub64ref/le x (* (1- (* 2 r)) 64)) (1- N)))))
        (xor-block smix-length x 0 v (* j smix-length) x 0)
        (block-mix x xy xy-start r)))
    (replace b x :start1 b-start :end1 (+ b-start smix-length))))

(defmethod derive-key ((kdf scrypt-kdf) passphrase salt iteration-count key-length)
  (declare (ignore iteration-count))
  (let* ((pb-kdf (make-kdf 'pbkdf2 :digest 'sha256))
         (xy (make-array (* 256 (scrypt-kdf-r kdf)) :element-type '(unsigned-byte 8)))
         (v (make-array (* 128 (scrypt-kdf-r kdf) (scrypt-kdf-N kdf)) :element-type '(unsigned-byte 8)))
         (b (derive-key pb-kdf passphrase salt 1 (* (scrypt-kdf-p kdf) 128 (scrypt-kdf-r kdf)))))
    (dotimes (i (scrypt-kdf-p kdf))
      (smix b (* i 128 (scrypt-kdf-r kdf)) (scrypt-kdf-r kdf) (scrypt-kdf-N kdf) v xy))
    (reinitialize-instance pb-kdf :digest 'sha256)
    (derive-key pb-kdf passphrase b 1 key-length)))
