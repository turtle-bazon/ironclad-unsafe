;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; bike.lisp -- BIKE KEM family (bike-l1/l3/l5).
;;;;
;;;; Direct translation of the portable (non-AVX) paths of the AWS
;;;; bike-kem reference implementation: QC-MDPC codes with BGF decoder.

(in-package :crypto-unsafe)

#+(and ecl (not ecl-bytecmp))
(ffi:clines "
#ifndef IRONCLAD_BIKE_NATIVE
#define IRONCLAD_BIKE_NATIVE
#include <string.h>
#include <stdint.h>
static void
ir_bike_clmul64(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
  uint64_t rl = 0, rh = 0;
  uint64_t cur_lo = a, cur_hi = 0;
  int i;
  for (i = 0; i < 64; i++)
    {
      uint64_t m = (uint64_t) 0 - (b & 1);
      rl ^= cur_lo & m;
      rh ^= cur_hi & m;
      cur_hi = (cur_hi << 1) | (cur_lo >> 63);
      cur_lo <<= 1;
      b >>= 1;
    }
  *lo = rl;
  *hi = rh;
}
static void
ir_bike_gf2x_reduce(uint64_t *c, const uint64_t *prod, int rq, int pad,
                    int lead, int trail)
{
  uint64_t last_mask = (lead >= 64) ? ~(uint64_t) 0
                                    : (((uint64_t) 1 << lead) - 1);
  int i;
  for (i = 0; i < rq; i++)
    c[i] = prod[i] ^ (prod[i + rq] << trail) ^ (prod[i + rq - 1] >> lead);
  c[rq - 1] &= last_mask;
  for (i = rq; i < pad; i++)
    c[i] = 0;
}
static void
ir_bike_gf2x_mul(uint64_t *c, const uint64_t *a, const uint64_t *b,
                 int rq, int pad, int lead, int trail)
{
  uint64_t prod[2048];
  int i, j;
  memset(prod, 0, (size_t) (2 * rq) * sizeof(uint64_t));
  for (i = 0; i < rq; i++)
    {
      uint64_t ai = a[i];
      for (j = 0; j < rq; j++)
        {
          uint64_t lo, hi;
          ir_bike_clmul64(ai, b[j], &lo, &hi);
          prod[i + j] ^= lo;
          prod[i + j + 1] ^= hi;
        }
    }
  ir_bike_gf2x_reduce(c, prod, rq, pad, lead, trail);
}
static void
ir_bike_gf2x_sqr_mod(uint64_t *c, const uint64_t *a,
                     int rq, int pad, int lead, int trail)
{
  uint64_t prod[2048];
  int i;
  memset(prod, 0, (size_t) (2 * rq) * sizeof(uint64_t));
  for (i = 0; i < rq; i++)
    {
      uint64_t lo, hi;
      ir_bike_clmul64(a[i], a[i], &lo, &hi);
      prod[2 * i] ^= lo;
      prod[2 * i + 1] ^= hi;
    }
  ir_bike_gf2x_reduce(c, prod, rq, pad, lead, trail);
}
static void
ir_bike_gf2x_ksqr(uint64_t *c, const uint64_t *a, int rq, int pad,
                  int rbits, int lparam)
{
  int idx;
  int pos = 0;
  memset(c, 0, (size_t) pad * sizeof(uint64_t));
  for (idx = 0; idx < rbits; idx++)
    {
      uint64_t bit = (a[pos >> 6] >> (pos & 63)) & 1;
      c[idx >> 6] |= bit << (idx & 63);
      pos += lparam;
      if (pos >= rbits)
        pos -= rbits;
    }
}
static void
ir_bike_gf2x_add(uint64_t *c, const uint64_t *a, const uint64_t *b, int n)
{
  int i;
  for (i = 0; i < n; i++)
    c[i] = a[i] ^ b[i];
}
static void
ir_bike_syndrome_dup(uint64_t *s, int rq, int lead, int trail)
{
  uint64_t last_mask = (lead >= 64) ? ~(uint64_t) 0
                                    : (((uint64_t) 1 << lead) - 1);
  int i;
  s[rq - 1] = (s[0] << lead) | (s[rq - 1] & last_mask);
  for (i = 0; i < 2 * rq - 1; i++)
    s[rq + i] = (s[i] >> trail) | (s[i + 1] << lead);
}
static void
ir_bike_bit_sliced_adder(uint64_t *slice, uint64_t *rot, int rq)
{
  int i;
  for (i = 0; i < rq; i++)
    {
      uint64_t a = slice[i];
      uint64_t b = rot[i];
      slice[i] = a ^ b;
      rot[i] = a & b;
    }
}
static void
ir_bike_slice_subtract(uint64_t *slice, uint64_t *br, int rq, int bit)
{
  uint64_t lsb = (uint64_t) 0 - (uint64_t) (bit & 1);
  uint64_t ones = ~(uint64_t) 0;
  int i;
  for (i = 0; i < rq; i++)
    {
      uint64_t a = slice[i];
      uint64_t nbr = br[i];
      uint64_t na = a ^ ones;
      uint64_t nnbr = nbr ^ ones;
      uint64_t t1 = na & lsb & nnbr;
      uint64_t t2 = (na | lsb) & nbr;
      slice[i] = a ^ lsb ^ nbr;
      br[i] = t1 | t2;
    }
}
static void
ir_bike_rotate_right(uint64_t *out, const uint64_t *inn, int rq, int bits)
{
  int qw = bits >> 6;
  int b = bits & 63;
  int i;
  for (i = 0; i < rq; i++)
    {
      uint64_t lo = inn[i + qw];
      if (b == 0)
        out[i] = lo;
      else
        out[i] = (lo >> b) | (inn[i + qw + 1] << (64 - b));
    }
}
static void
ir_bike_secure_set_bits(uint64_t *r, int nwords, int first_pos,
                        const uint32_t *wlist, int wsize)
{
  int i, j;
  for (i = 0; i < nwords; i++)
    {
      uint64_t val = 0;
      for (j = 0; j < wsize; j++)
        {
          int w = (int) wlist[j] - first_pos;
          if (w >= 0 && (w >> 6) == i)
            val |= (uint64_t) 1 << (w & 63);
        }
      r[i] = val;
    }
}
static void
ir_bike_bytes_to_words(uint64_t *words, const uint8_t *bytes,
                       int nbytes, int pad)
{
  int i;
  for (i = 0; i < pad; i++)
    words[i] = 0;
  for (i = 0; i < nbytes; i++)
    words[i >> 3] |= (uint64_t) bytes[i] << ((i & 7) * 8);
}
static void
ir_bike_words_to_bytes(uint8_t *out, const uint64_t *words, int nbytes)
{
  int i;
  for (i = 0; i < nbytes; i++)
    out[i] = (uint8_t) (words[i >> 3] >> ((i & 7) * 8));
}
#endif
")

#+(and ecl (not ecl-bytecmp))
(progn
  (defun bike-gf2x-mul-native (c a b rq pad lead trail)
    (ffi:c-inline (c a b rq pad lead trail)
                  (t t t :unsigned-int :unsigned-int :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_gf2x_mul((#0)->array.self.b64, (#1)->array.self.b64, (#2)->array.self.b64, #3, #4, #5, #6);"
                  :side-effects t)
    (values))
  (defun bike-gf2x-sqr-mod-native (c a rq pad lead trail)
    (ffi:c-inline (c a rq pad lead trail)
                  (t t :unsigned-int :unsigned-int :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_gf2x_sqr_mod((#0)->array.self.b64, (#1)->array.self.b64, #2, #3, #4, #5);"
                  :side-effects t)
    (values))
  (defun bike-gf2x-ksqr-native (c a rq pad rbits lparam)
    (ffi:c-inline (c a rq pad rbits lparam)
                  (t t :unsigned-int :unsigned-int :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_gf2x_ksqr((#0)->array.self.b64, (#1)->array.self.b64, #2, #3, #4, #5);"
                  :side-effects t)
    (values))
  (defun bike-gf2x-add-native (c a b n)
    (ffi:c-inline (c a b n)
                  (t t t :unsigned-int)
                  :void
                  "ir_bike_gf2x_add((#0)->array.self.b64, (#1)->array.self.b64, (#2)->array.self.b64, #3);"
                  :side-effects t)
    (values))
  (defun bike-syndrome-dup-native (s rq lead trail)
    (ffi:c-inline (s rq lead trail)
                  (t :unsigned-int :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_syndrome_dup((#0)->array.self.b64, #1, #2, #3);"
                  :side-effects t)
    (values))
  (defun bike-bit-sliced-adder-native (slice rot rq)
    (ffi:c-inline (slice rot rq)
                  (t t :unsigned-int)
                  :void
                  "ir_bike_bit_sliced_adder((#0)->array.self.b64, (#1)->array.self.b64, #2);"
                  :side-effects t)
    (values))
  (defun bike-slice-subtract-native (slice br rq bit)
    (ffi:c-inline (slice br rq bit)
                  (t t :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_slice_subtract((#0)->array.self.b64, (#1)->array.self.b64, #2, #3);"
                  :side-effects t)
    (values))
  (defun bike-rotate-right-native (out inn rq bits)
    (ffi:c-inline (out inn rq bits)
                  (t t :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_rotate_right((#0)->array.self.b64, (#1)->array.self.b64, #2, #3);"
                  :side-effects t)
    (values))
  (defun bike-secure-set-bits-native (r nwords first-pos wlist wsize)
    (ffi:c-inline (r nwords first-pos wlist wsize)
                  (t :unsigned-int :unsigned-int t :unsigned-int)
                  :void
                  "ir_bike_secure_set_bits((#0)->array.self.b64, #1, #2, (#3)->array.self.b32, #4);"
                  :side-effects t)
    (values))
  (defun bike-bytes-to-words-native (words bytes nbytes pad)
    (ffi:c-inline (words bytes nbytes pad)
                  (t t :unsigned-int :unsigned-int)
                  :void
                  "ir_bike_bytes_to_words((#0)->array.self.b64, (#1)->array.self.b8, #2, #3);"
                  :side-effects t)
    (values))
  (defun bike-words-to-bytes-native (out words nbytes)
    (ffi:c-inline (out words nbytes)
                  (t t :unsigned-int)
                  :void
                  "ir_bike_words_to_bytes((#0)->array.self.b8, (#1)->array.self.b64, #2);"
                  :side-effects t)
    (values)))


;;;
;;; Parameters: one struct per level, selected via *BIKE-PARAMS*.
;;;

(defstruct bike-params
  kind r-bits r-bytes r-qwords r-padded-qwords d tt
  thr-coeff0 thr-coeff1 thr-min
  last-qword-lead last-qword-trail last-qword-mask last-byte-mask
  sk-bytes pk-bytes ct-bytes ss-bytes
  max-i exp0-k exp0-l exp1-k exp1-l)

(defparameter +bike-l1-params+
  (make-bike-params :kind :bike-l1 :r-bits 12323 :r-bytes 1541 :r-qwords 193
                   :r-padded-qwords 256 :d 71 :tt 134
                   :thr-coeff0 1353000000 :thr-coeff1 697220 :thr-min 36
                   :last-qword-lead 35 :last-qword-trail 29
                   :last-qword-mask #x7FFFFFFFF
                   :last-byte-mask #x07
                   :sk-bytes 5223 :pk-bytes 1541 :ct-bytes 1573 :ss-bytes 32
                   :max-i 14
                   :exp0-k #(1 2 4 8 16 32 64 128 256 512 1024 2048 4096 8192)
                   :exp0-l #(6162 3081 3851 5632 22 484 119 1838 1742 3106
                             10650 1608 10157 8816)
                   :exp1-k #(0 0 0 0 0 1 0 0 0 0 0 0 33 4129)
                   :exp1-l #(0 0 0 0 0 6162 0 0 0 0 0 0 242 5717)))

(defparameter +bike-l3-params+
  (make-bike-params :kind :bike-l3 :r-bits 24659 :r-bytes 3083 :r-qwords 386
                   :r-padded-qwords 512 :d 103 :tt 199
                   :thr-coeff0 1525880000 :thr-coeff1 526500 :thr-min 52
                   :last-qword-lead 19 :last-qword-trail 45
                   :last-qword-mask #x7FFFF
                   :last-byte-mask #x07
                   :sk-bytes 10105 :pk-bytes 3083 :ct-bytes 3115 :ss-bytes 32
                   :max-i 15
                   :exp0-k #(1 2 4 8 16 32 64 128 256 512 1024 2048 4096 8192
                             16384)
                   :exp0-l #(12330 6165 7706 3564 2711 1139 15053 1258 4388
                             20524 9538 6393 10486 1715 6804)
                   :exp1-k #(0 0 0 0 1 0 17 0 0 0 0 0 0 81 8273)
                   :exp1-l #(0 0 0 0 12330 0 13685 0 0 0 0 0 0 23678 19056)))

(defparameter +bike-l5-params+
  (make-bike-params :kind :bike-l5 :r-bits 40973 :r-bytes 5122 :r-qwords 641
                   :r-padded-qwords 1024 :d 137 :tt 264
                   :thr-coeff0 1787850000 :thr-coeff1 402312 :thr-min 69
                   :last-qword-lead 13 :last-qword-trail 51
                   :last-qword-mask #x1FFF
                   :last-byte-mask #x1F
                   :sk-bytes 16494 :pk-bytes 5122 :ct-bytes 5154 :ss-bytes 32
                   :max-i 16
                   :exp0-k #(1 2 4 8 16 32 64 128 256 512 1024 2048 4096 8192
                             16384 32768)
                   :exp0-l #(20487 30730 28169 9443 13001 12376 8302 6618
                             38760 21582 1660 10409 14669 30338 17745 7520)
                   :exp1-k #(0 1 0 3 0 0 0 0 0 0 0 0 0 11 0 8203)
                   :exp1-l #(0 20487 0 15365 0 0 0 0 0 0 0 0 0 6302 0 10058)))

(defparameter *bike-params* +bike-l1-params+)

(defun bike-params-for-kind (kind)
  (case kind
    (:bike-l1 +bike-l1-params+)
    (:bike-l3 +bike-l3-params+)
    (:bike-l5 +bike-l5-params+)
    (otherwise (error "unknown BIKE kind ~A" kind))))

(declaim (inline bike-r-bits bike-r-bytes bike-r-qwords bike-r-padded-qwords
                 bike-dd bike-tt bike-thr-min bike-last-qword-lead
                 bike-last-qword-trail bike-last-qword-mask bike-last-byte-mask
                 bike-sk-bytes bike-pk-bytes bike-ct-bytes bike-ss-bytes))

(defun bike-r-bits () (bike-params-r-bits *bike-params*))
(defun bike-r-bytes () (bike-params-r-bytes *bike-params*))
(defun bike-r-qwords () (bike-params-r-qwords *bike-params*))
(defun bike-r-padded-qwords () (bike-params-r-padded-qwords *bike-params*))
(defun bike-dd () (bike-params-d *bike-params*))
(defun bike-tt () (bike-params-tt *bike-params*))
(defun bike-thr-min () (bike-params-thr-min *bike-params*))
(defun bike-last-qword-lead () (bike-params-last-qword-lead *bike-params*))
(defun bike-last-qword-trail () (bike-params-last-qword-trail *bike-params*))
(defun bike-last-qword-mask () (bike-params-last-qword-mask *bike-params*))
(defun bike-last-byte-mask () (bike-params-last-byte-mask *bike-params*))
(defun bike-sk-bytes () (bike-params-sk-bytes *bike-params*))
(defun bike-pk-bytes () (bike-params-pk-bytes *bike-params*))
(defun bike-ct-bytes () (bike-params-ct-bytes *bike-params*))
(defun bike-ss-bytes () (bike-params-ss-bytes *bike-params*))

(declaim (inline bike-u64vec))
(defun bike-u64vec (n)
  (make-array n :element-type '(unsigned-byte 64) :initial-element 0))

(declaim (inline bike-u64eq))
(defun bike-u64eq (a b)
  (if (= (logand a #xFFFFFFFFFFFFFFFF) (logand b #xFFFFFFFFFFFFFFFF))
      #xFFFFFFFFFFFFFFFF 0))

#+allegro
(progn
  ;; On Allegro CL Express, 64-bit words are outside the fixnum range, so
  ;; the portable bignum carryless multiply is about 25x slower than
  ;; 8-bit fixnum table lookups.  The table is built once when this file
  ;; is loaded; no external dependency is involved.
  (declaim (type (simple-array (unsigned-byte 16) (65536))
                 *bike-clmul8-table*))
  (defparameter *bike-clmul8-table*
    (let ((table (make-array 65536 :element-type '(unsigned-byte 16)
                                 :initial-element 0)))
      (declare (type (simple-array (unsigned-byte 16) (65536)) table))
      (dotimes (a 256)
        (dotimes (b 256)
          (let ((aa a) (bb b) (r 0))
            (declare (type (unsigned-byte 8) aa bb)
                     (type (unsigned-byte 16) r))
            (dotimes (i 8)
              (when (logbitp i aa)
                (setf r (logxor r (ash bb i)))))
            (setf (aref table (+ (ash a 8) b)) r))))
      table))

  (declaim (inline bike-clmul16))
  (defun bike-clmul16 (al ah bl bh table)
    (declare (type (unsigned-byte 8) al ah bl bh)
             (type (simple-array (unsigned-byte 16) (65536)) table)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (logxor (aref table (+ (ash al 8) bl))
            (ash (logxor (aref table (+ (ash al 8) bh))
                         (aref table (+ (ash ah 8) bl))) 8)
            (ash (aref table (+ (ash ah 8) bh)) 16)))

  (defun bike-mul-base-allegro (a b)
    "Fixnum-only carryless 64x64 product for Allegro CL."
    (declare (type (unsigned-byte 64) a b)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (let* ((al (logand a #xFFFFFFFF))
           (ah (ash a -32))
           (bl (logand b #xFFFFFFFF))
           (bh (ash b -32))
           (a0l (logand al #xFF))
           (a0h (logand (ash al -8) #xFF))
           (a1l (logand (ash al -16) #xFF))
           (a1h (logand (ash al -24) #xFF))
           (a2l (logand ah #xFF))
           (a2h (logand (ash ah -8) #xFF))
           (a3l (logand (ash ah -16) #xFF))
           (a3h (logand (ash ah -24) #xFF))
           (b0l (logand bl #xFF))
           (b0h (logand (ash bl -8) #xFF))
           (b1l (logand (ash bl -16) #xFF))
           (b1h (logand (ash bl -24) #xFF))
           (b2l (logand bh #xFF))
           (b2h (logand (ash bh -8) #xFF))
           (b3l (logand (ash bh -16) #xFF))
           (b3h (logand (ash bh -24) #xFF))
           (table *bike-clmul8-table*))
      (declare (type (unsigned-byte 32) al ah bl bh)
               (type (unsigned-byte 8) a0l a0h a1l a1h a2l a2h a3l a3h
                                        b0l b0h b1l b1h b2l b2h b3l b3h)
               (type (simple-array (unsigned-byte 16) (65536)) table))
      (let* ((p00 (bike-clmul16 a0l a0h b0l b0h table))
             (p01 (bike-clmul16 a0l a0h b1l b1h table))
             (p02 (bike-clmul16 a0l a0h b2l b2h table))
             (p03 (bike-clmul16 a0l a0h b3l b3h table))
             (p10 (bike-clmul16 a1l a1h b0l b0h table))
             (p11 (bike-clmul16 a1l a1h b1l b1h table))
             (p12 (bike-clmul16 a1l a1h b2l b2h table))
             (p13 (bike-clmul16 a1l a1h b3l b3h table))
             (p20 (bike-clmul16 a2l a2h b0l b0h table))
             (p21 (bike-clmul16 a2l a2h b1l b1h table))
             (p22 (bike-clmul16 a2l a2h b2l b2h table))
             (p23 (bike-clmul16 a2l a2h b3l b3h table))
             (p30 (bike-clmul16 a3l a3h b0l b0h table))
             (p31 (bike-clmul16 a3l a3h b1l b1h table))
             (p32 (bike-clmul16 a3l a3h b2l b2h table))
             (p33 (bike-clmul16 a3l a3h b3l b3h table)))
        (declare (type (unsigned-byte 32) p00 p01 p02 p03 p10 p11 p12 p13
                                         p20 p21 p22 p23 p30 p31 p32 p33))
        (let* ((s01 (logxor (logand p01 #xFFFF) (logand p10 #xFFFF)))
               (r0 (logxor p00 (ash s01 16)))
               (l3 (logxor (logand p03 #xFFFF) (logand p12 #xFFFF)
                           (logand p21 #xFFFF) (logand p30 #xFFFF)))
               (h3 (logxor (ash p03 -16) (ash p12 -16)
                           (ash p21 -16) (ash p30 -16)))
               (r1 (logxor (ash p01 -16) (ash p10 -16)
                           p02 p11 p20 (ash l3 16)))
               (l5 (logxor (logand p23 #xFFFF) (logand p32 #xFFFF)))
               (h5 (logxor (ash p23 -16) (ash p32 -16)))
               (r2 (logxor h3 p13 p22 p31 (ash l5 16)))
               (r3 (logxor h5 p33)))
          (declare (type (unsigned-byte 32) s01 r0 l3 h3 r1 l5 h5 r2 r3))
          (values (logior r0 (ash r1 32))
                  (logior r2 (ash r3 32))))))))


;;;
;;; GF(2)[x] mod (x^r - 1): 64x64 base multiply and Karatsuba product.
;;;

(defvar *bike-use-pclmul*
  #+(and sbcl x86-64 ironclad-unsafe-assembly) (pclmulqdq-supported-p)
  #-(and sbcl x86-64 ironclad-unsafe-assembly) nil)

(defun bike-mul-base (a b)
  "Constant-time carryless 64x64 product; returns low and high halves.
This is the portable path: the windowed table keeps the timing
independent of the operands."
  (let ((h 0) (l 0) (g1 0) (g2 0)
        (u (make-array 8 :initial-element 0))
        (w 64) (s 3)
        (a0 a) (b0 b))
    (let ((b0m (logand b0 #x1FFFFFFFFFFFFFFF)))
      (setf (aref u 0) 0
            (aref u 1) b0m
            (aref u 2) (ash b0m 1)
            (aref u 3) (logxor (ash b0m 1) b0m)
            (aref u 4) (ash b0m 2)
            (aref u 5) (logxor (ash b0m 2) b0m)
            (aref u 6) (ash (logxor (ash b0m 1) b0m) 1)
            (aref u 7) (logxor (ash (logxor (ash b0m 1) b0m) 1) b0m))
      (dotimes (i 8)
        (setf l (logxor l (logand (aref u i)
                                  (bike-u64eq (logand a0 7) i))))
        (setf l (logxor l (logand (ash (aref u i) 3)
                                  (bike-u64eq (logand (ash a0 -3) 7) i))))
        (setf h (logxor h (logand (ash (aref u i) -61)
                                  (bike-u64eq (logand (ash a0 -3) 7) i)))))
      (loop for i from (* 2 s) below w by (* 2 s)
            do (let ((i2 (+ i s)))
                 (setf g1 0 g2 0)
                 (dotimes (j 8)
                   (setf g1 (logxor g1 (logand (aref u j)
                                               (bike-u64eq (logand (ash a0 (- i)) 7) j))))
                   (setf g2 (logxor g2 (logand (aref u j)
                                               (bike-u64eq (logand (ash a0 (- i2)) 7) j)))))
                 (setf l (logxor l (ash g1 i) (ash g2 i2)))
                 (setf h (logxor h (ash g1 (- i w)) (ash g2 (- i2 w))))))
      (loop for i from 61 below 64
            do (let ((mask (if (zerop (logand (ash b0 (- i)) 1)) 0 #xFFFFFFFFFFFFFFFF)))
                 (setf l (logxor l (logand (ash a0 i) mask)))
                 (setf h (logxor h (logand (ash a0 (- i w)) mask)))))
      (values (logand l #xFFFFFFFFFFFFFFFF)
              (logand h #xFFFFFFFFFFFFFFFF)))))

(declaim (inline bike-clmul64))
(defun bike-clmul64 (a b)
  "Carryless 64x64 -> 128-bit product, as two values."
  #+(and sbcl x86-64 ironclad-unsafe-assembly)
  (if *bike-use-pclmul*
      (clmul64 a b)
      (bike-mul-base a b))
  #-(and sbcl x86-64 ironclad-unsafe-assembly)
  #+allegro
  (bike-mul-base-allegro a b)
  #-allegro
  (bike-mul-base a b))

;;; The Karatsuba recursion addresses its operands by offset into the
;;; original simple arrays.  Displaced arrays have the general type
;;; `(array (unsigned-byte 64) (*))', so every limb access through one
;;; takes the generic AREF path; with offsets the whole recursion works
;;; on SIMPLE-ARRAYs and each limb is a single load.

(declaim (inline bike-kara-add1 bike-kara-add2 bike-kara-add3))
(defun bike-kara-add1 (sec alah blbh a ao b bo half)
  (declare (type (simple-array (unsigned-byte 64) (*)) sec a b)
           (type fixnum alah blbh ao bo half)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (dotimes (i half)
    (setf (aref sec (+ alah i))
          (logxor (aref a (+ ao i)) (aref a (+ ao i half))))
    (setf (aref sec (+ blbh i))
          (logxor (aref b (+ bo i)) (aref b (+ bo i half)))))
  (values))

(defun bike-kara-add2 (z zo x xo y yo half)
  (declare (type (simple-array (unsigned-byte 64) (*)) z x y)
           (type fixnum zo xo yo half)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (dotimes (i half)
    (setf (aref z (+ zo i))
          (logxor (aref x (+ xo i)) (aref y (+ yo i)))))
  (values))

(defun bike-kara-add3 (c co mid mo half)
  (declare (type (simple-array (unsigned-byte 64) (*)) c mid)
           (type fixnum co mo half)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (dotimes (i half)
    (let ((vt (aref mid (+ mo i))))
      (setf (aref c (+ co half i))
            (logxor vt (aref c (+ co half i)) (aref c (+ co i))))
      (setf (aref c (+ co (* 2 half) i))
            (logxor vt (aref c (+ co (* 2 half) i))
                    (aref c (+ co (* 3 half) i))))))
  (values))

(defun bike-karatsuba (c co a ao b bo qwords-len qwords-len-pad sec so)
  (declare (type (simple-array (unsigned-byte 64) (*)) c a b sec)
           (type fixnum co ao bo qwords-len qwords-len-pad so)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (if (<= qwords-len 1)
      (multiple-value-bind (l h) (bike-clmul64 (aref a ao) (aref b bo))
        (setf (aref c co) l
              (aref c (1+ co)) h))
      (let* ((half (ash qwords-len-pad -1))
             (alah so)
             (blbh (+ so half))
             (tmp (+ so (* 2 half)))
             (sec-next (+ so (* 3 half))))
        (declare (type fixnum half alah blbh tmp sec-next))
        (bike-karatsuba c co a ao b bo half half sec sec-next)
        (when (> qwords-len half)
          (bike-karatsuba c (+ co (* 2 half)) a (+ ao half) b (+ bo half)
                          (- qwords-len half) half sec sec-next)
          (bike-kara-add1 sec alah blbh a ao b bo half)
          (bike-kara-add2 sec tmp c (+ co half) c (+ co (* 2 half)) half)
          (bike-karatsuba c (+ co half) sec alah sec blbh half half sec sec-next)
          (bike-kara-add3 c co sec tmp half))
        (values))))

(defun bike-gf2x-mul-raw (t2 a b)
  (declare (type (simple-array (unsigned-byte 64) (*)) t2 a b)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((pad (bike-r-padded-qwords))
         (sec (bike-u64vec (* 3 pad))))
    (declare (type fixnum pad))
    (bike-karatsuba t2 0 a 0 b 0 (bike-r-qwords) pad sec 0)
    (values)))

(defun bike-gf2x-red (c a)
  (declare (type (simple-array (unsigned-byte 64) (*)) c a)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((rq (bike-r-qwords))
        (trail (bike-last-qword-trail))
        (lead (bike-last-qword-lead)))
    (declare (type fixnum rq trail lead))
    (dotimes (i rq)
      (let ((vt0 (aref a i))
            (vt1 (ash (aref a (+ i rq)) trail))
            (vt2 (ash (aref a (+ i rq -1)) (- lead))))
        (setf (aref c i) (logand (logxor vt0 vt1 vt2) #xFFFFFFFFFFFFFFFF))))
    (setf (aref c (1- rq))
          (logand (aref c (1- rq)) (bike-last-qword-mask)))
    (dotimes (i (- (bike-r-padded-qwords) rq))
      (setf (aref c (+ rq i)) 0))
    (values)))

(defun bike-gf2x-mul (c a b)
  (declare (type (simple-array (unsigned-byte 64) (*)) c a b)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-gf2x-mul-native c a b (bike-r-qwords) (bike-r-padded-qwords)
                          (bike-last-qword-lead) (bike-last-qword-trail))
    (return-from bike-gf2x-mul (values)))
  (let ((tmp (bike-u64vec (* 2 (bike-r-padded-qwords)))))
    (bike-gf2x-mul-raw tmp a b)
    (bike-gf2x-red c tmp)
    (values)))

(defun bike-gf2x-sqr (c a)
  "Square a polynomial, returning the (unreduced) 2r-bit result in TMP."
  (declare (type (simple-array (unsigned-byte 64) (*)) c a)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((rq (bike-r-qwords))
         (tmp (bike-u64vec (* 2 (bike-r-padded-qwords)))))
    (declare (type fixnum rq))
    (dotimes (i rq)
      (multiple-value-bind (l h) (bike-clmul64 (aref a i) (aref a i))
        (setf (aref tmp (* 2 i)) l
              (aref tmp (1+ (* 2 i))) h)))
    (values tmp)))

(defun bike-gf2x-ksqr (c a l-param)
  (declare (type (simple-array (unsigned-byte 64) (*)) c a)
           (type fixnum l-param)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-gf2x-ksqr-native c a (bike-r-qwords) (bike-r-padded-qwords)
                           (bike-r-bits) l-param)
    (return-from bike-gf2x-ksqr (values)))
  (let ((r (bike-r-bits)))
    (declare (type fixnum r))
    (dotimes (i (bike-r-padded-qwords))
      (setf (aref c i) 0))
    ;; POS walks L*IDX modulo R incrementally: L < R, so one conditional
    ;; subtraction replaces the division that used to run per output bit.
    (let ((pos 0))
      (declare (type fixnum pos))
      (dotimes (idx r)
        (let ((bit (logand (ash (aref a (ash pos -6)) (- (logand pos 63))) 1)))
          (setf (aref c (ash idx -6))
                (logior (aref c (ash idx -6)) (ash bit (logand idx 63)))))
        (incf pos l-param)
        (when (>= pos r) (decf pos r))))
    (values)))

(defun bike-gf2x-sqr-mod (c a)
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-gf2x-sqr-mod-native c a (bike-r-qwords) (bike-r-padded-qwords)
                              (bike-last-qword-lead) (bike-last-qword-trail))
    (return-from bike-gf2x-sqr-mod (values)))
  (let ((tmp (bike-gf2x-sqr c a)))
    (bike-gf2x-red c tmp)
    (values)))

(defun bike-gf2x-repeated-sqr (c a n)
  (let ((pad (bike-r-padded-qwords)))
    (dotimes (i pad)
      (setf (aref c i) (aref a i)))
    (dotimes (i n)
      (bike-gf2x-sqr-mod c c))
    (values)))

(defun bike-gf2x-mul-mod (c a b)
  (bike-gf2x-mul c a b)
  (values))

(defun bike-gf2x-inv (c a)
  (let* ((pad (bike-r-padded-qwords))
         (max-i (bike-params-max-i *bike-params*))
         (exp0-k (bike-params-exp0-k *bike-params*))
         (exp0-l (bike-params-exp0-l *bike-params*))
         (exp1-k (bike-params-exp1-k *bike-params*))
         (exp1-l (bike-params-exp1-l *bike-params*))
         (tvec (bike-u64vec pad)))
    (dotimes (i pad)
      (setf (aref c i) (aref a i)
            (aref tvec i) (aref a i)))
    (let ((g (bike-u64vec pad)))
      (loop for i from 1 below max-i
            do (if (<= (aref exp0-k (1- i)) 64)
                   (bike-gf2x-repeated-sqr g c (aref exp0-k (1- i)))
                   (bike-gf2x-ksqr g c (aref exp0-l (1- i))))
               (bike-gf2x-mul-mod c g c)
               (unless (zerop (aref exp1-k i))
                 (if (<= (aref exp1-k i) 64)
                     (bike-gf2x-repeated-sqr g c (aref exp1-k i))
                     (bike-gf2x-ksqr g c (aref exp1-l i)))
                 (bike-gf2x-mul-mod tvec g tvec))))
    (bike-gf2x-sqr-mod tvec tvec)
    (dotimes (i pad)
      (setf (aref c i) (aref tvec i)))
    (values)))


;;;
;;; AES-256-CTR PRF.
;;;

(defstruct bike-prf
  (ctx nil)
  (ctr (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0))
  (buffer (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0))
  (pos 16 :type fixnum)
  (rem-calls #xFFFFFFFF :type (unsigned-byte 32)))

(defun bike-prf-init (seed32)
  (let ((ctx (make-cipher :aes :key (copy-seq seed32) :mode :ecb)))
    (make-bike-prf :ctx ctx)))

(defun bike-prf-perform (out out-start prf)
  (when (zerop (bike-prf-rem-calls prf))
    (error "BIKE PRF overused"))
  (aes-encrypt-block (bike-prf-ctx prf) (bike-prf-ctr prf) 0 out out-start)
  (let ((c 1))
    (dotimes (i 8)
      (let ((s (+ (aref (bike-prf-ctr prf) i) c)))
        (setf (aref (bike-prf-ctr prf) i) (logand s #xFF))
        (setf c (ash s -8)))))
  (decf (bike-prf-rem-calls prf))
  (values))

(defun bike-prf-output (out out-len prf)
  (let ((pos (bike-prf-pos prf)))
    (if (<= (+ out-len pos) 16)
        (progn
          (replace out (bike-prf-buffer prf)
                   :start1 0 :end1 out-len :start2 pos :end2 (+ pos out-len))
          (setf (bike-prf-pos prf) (+ pos out-len))
          (values))
        (let ((idx (- 16 pos)))
          (replace out (bike-prf-buffer prf)
                   :start1 0 :end1 idx :start2 pos :end2 16)
          (setf (bike-prf-pos prf) 0)
          (loop while (>= (- out-len idx) 16)
                do (bike-prf-perform out idx prf)
                   (incf idx 16))
          (bike-prf-perform (bike-prf-buffer prf) 0 prf)
          (let ((tail (- out-len idx)))
            (replace out (bike-prf-buffer prf)
                     :start1 idx :end1 out-len :start2 0 :end2 tail))
          (setf (bike-prf-pos prf) (- out-len idx))
          (values)))))


;;;
;;; Sparse sampling: Fisher-Yates indices + constant-time set-bits.
;;;

(declaim (inline bike-u32eq))
(defun bike-u32eq (a b)
  (if (= (logand a #xFFFFFFFF) (logand b #xFFFFFFFF))
      #xFFFFFFFF 0))

(defun bike-sample-fisher-yates (out num-indices max-idx prf)
  (let ((tmp (make-array 4 :element-type '(unsigned-byte 8))))
    (loop for i from (1- num-indices) downto 0
          do (bike-prf-output tmp 4 prf)
             (let* ((rand (logior (aref tmp 0)
                                  (ash (aref tmp 1) 8)
                                  (ash (aref tmp 2) 16)
                                  (ash (aref tmp 3) 24)))
                    (prod (* rand (- max-idx i)))
                    (l (+ i (ash prod -32)))
                    (is-dup 0))
               (loop for j from (1+ i) below num-indices
                     do (setf is-dup (logior is-dup
                                             (if (= l (aref out j)) 1 0))))
               (let ((mask (if (zerop is-dup) 0 #xFFFFFFFF)))
                 (setf (aref out i)
                       (logand #xFFFFFFFF
                               (logxor (logand mask i) (logand (lognot mask) l))))))))
  (values))

(defun bike-secure-set-bits (r first-pos wlist w-size)
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-secure-set-bits-native r (bike-r-padded-qwords)
                                 first-pos wlist w-size)
    (return-from bike-secure-set-bits (values)))
  (let ((nwords (bike-r-padded-qwords)))
    (let ((pos-qw (make-array w-size :element-type '(unsigned-byte 32))))
      (let ((pos-bit (make-array w-size :element-type '(unsigned-byte 64))))
        (dotimes (i w-size)
          (let ((w (- (aref wlist i) first-pos)))
            (setf (aref pos-qw i) (logand (ash w -6) #xFFFFFFFF))
            (setf (aref pos-bit i) (ash 1 (logand w 63)))))
        (dotimes (i nwords)
          (let ((val 0))
            (dotimes (j w-size)
              (let ((w (- (aref wlist j) first-pos)))
                (when (>= w 0)
                  (setf val (logior val (logand (aref pos-bit j)
                                               (bike-u64eq-mask (aref pos-qw j) i)))))))
            (setf (aref r i) (logand val #xFFFFFFFFFFFFFFFF))))
        (values)))))

(defun bike-u64eq-mask (a b)
  (if (= (logand a #xFFFFFFFF) (logand b #xFFFFFFFF))
      #xFFFFFFFFFFFFFFFF 0))

(defun bike-generate-secret-key (h0 h1 wlist0 wlist1 seed32)
  (let ((prf (bike-prf-init seed32))
        (dd (bike-dd)))
    (let ((wt (make-array dd :element-type '(unsigned-byte 32) :initial-element 0)))
      (bike-sample-fisher-yates wt dd (bike-r-bits) prf)
      (dotimes (i dd) (setf (aref wlist0 i) (aref wt i)))
      (bike-secure-set-bits h0 0 wlist0 dd))
    (let ((wt (make-array dd :element-type '(unsigned-byte 32) :initial-element 0)))
      (bike-sample-fisher-yates wt dd (bike-r-bits) prf)
      (dotimes (i dd) (setf (aref wlist1 i) (aref wt i)))
      (bike-secure-set-bits h1 0 wlist1 dd))
    (values)))

(defun bike-mask-tail (e)
  (let* ((rb (bike-r-bytes))
         (pad (bike-r-padded-qwords))
         (lw (ash (1- rb) -3))
         (lp (logand (1- rb) 7)))
    (loop for i from (1+ lw) below pad
          do (setf (aref e i) 0))
    (let ((m (logior (1- (ash 1 (* 8 lp)))
                     (ash (bike-last-byte-mask) (* 8 lp)))))
      (setf (aref e lw) (logand (aref e lw) m))))
  (values))

(defun bike-generate-error-vector (e0 e1 seed32)
  (let ((prf (bike-prf-init seed32))
        (tt (bike-tt))
        (nbits (* 2 (bike-r-bits))))
    (let ((wlist (make-array tt :element-type '(unsigned-byte 32) :initial-element 0)))
      (bike-sample-fisher-yates wlist tt nbits prf)
      (bike-secure-set-bits e0 0 wlist tt)
      (bike-secure-set-bits e1 (bike-r-bits) wlist tt))
    (bike-mask-tail e0)
    (bike-mask-tail e1)
    (values)))
;;; BIKE decode helpers, chunk A.

(defun bike-l32-mask (v1 v2)
  (if (>= (logand v1 #xFFFFFFFF) (logand v2 #xFFFFFFFF))
      #xFFFFFFFF 0))

(defun bike-r-weight (r)
  (declare (type (simple-array (unsigned-byte 64) (*)) r)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((acc 0)
        (rb (bike-r-bytes)))
    (declare (type fixnum acc rb))
    (dotimes (i (1- rb))
      (incf acc (logcount (bike-get-u8 r i))))
    (+ acc (logcount (logand (bike-get-u8 r (1- rb))
                             (bike-last-byte-mask))))))

(declaim (inline bike-get-u8))
(defun bike-get-u8 (v j)
  (declare (type (simple-array (unsigned-byte 64) (*)) v)
           (type fixnum j)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (ldb (byte 8 (ash (logand j 7) 3)) (aref v (ash j -3))))

(defun bike-syndrome-dup (s)
  (declare (type (simple-array (unsigned-byte 64) (*)) s)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-syndrome-dup-native s (bike-r-qwords)
                              (bike-last-qword-lead)
                              (bike-last-qword-trail))
    (return-from bike-syndrome-dup (values)))
  (let ((rq (bike-r-qwords))
        (lead (bike-last-qword-lead))
        (trail (bike-last-qword-trail))
        (last-mask (bike-last-qword-mask)))
    (declare (type fixnum rq lead trail)
             (type (unsigned-byte 64) last-mask))
    (setf (aref s (1- rq))
          (logior (logand (ash (aref s 0) lead) #xFFFFFFFFFFFFFFFF)
                  (logand (aref s (1- rq)) last-mask)))
    (dotimes (i (1- (* 2 rq)))
      (setf (aref s (+ rq i))
            (logior (ash (aref s i) (- trail))
                    (logand (ash (aref s (1+ i)) lead) #xFFFFFFFFFFFFFFFF))))
    (values)))

(defun bike-rotr-big (out inn qw-num)
  (declare (type (simple-array (unsigned-byte 64) (*)) out inn)
           (type fixnum qw-num)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((rq (bike-r-qwords)))
    (declare (type fixnum rq))
    (replace out inn :end1 (* 3 rq) :end2 (* 3 rq))
    (let ((half-log 1))
      (declare (type fixnum half-log))
      (loop while (< half-log (ash rq -1))
            do (setf half-log (ash half-log 1)))
      (loop for idx of-type fixnum = half-log then (ash idx -1)
            while (>= idx 1)
            do (when (>= qw-num idx)
                 ;; With the mask all ones the update leaves OUT with
                 ;; (aref out i) := (aref out (+ i idx)) for the first
                 ;; RQ+IDX words.  Copying directly avoids boxed 64-bit
                 ;; mask/XOR arithmetic through AREF on every word.
                 (decf qw-num idx)
                 (replace out out
                          :start1 0
                          :end1 (+ rq idx)
                          :start2 idx
                          :end2 (+ rq (* 2 idx))))))
    (values)))

(defun bike-rotr-small (out inn bits)
  (declare (type (simple-array (unsigned-byte 64) (*)) out inn)
           (type fixnum bits)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((rq (bike-r-qwords)))
    (declare (type fixnum rq))
    (let ((mask (if (zerop bits) 0 #xFFFFFFFFFFFFFFFF))
          (high-shift (if (zerop bits) 0 (- 64 bits))))
      (declare (type (unsigned-byte 64) mask)
               (type fixnum high-shift))
      (dotimes (i rq)
        (setf (aref out i)
              (logior (ash (aref inn i) (- bits))
                      (logand (ash (aref inn (1+ i)) high-shift) mask))))
      (values))))

(defun bike-rotate-right (out inn bitscount)
  (declare (type (simple-array (unsigned-byte 64) (*)) out inn)
           (type fixnum bitscount)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-rotate-right-native out inn (bike-r-qwords) bitscount)
    (return-from bike-rotate-right (values)))
  (bike-rotr-big out inn (ash bitscount -6))
  (bike-rotr-small out out (logand bitscount 63))
  (values))

(declaim (inline bike-bit-sliced-adder))
(defun bike-bit-sliced-adder (upc rotated num-slices)
  (declare (type simple-vector upc)
           (type (simple-array (unsigned-byte 64) (*)) rotated)
           (type fixnum num-slices)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (let ((rq (bike-r-qwords)))
      (dotimes (j num-slices)
        (bike-bit-sliced-adder-native (aref upc j) rotated rq)))
    (return-from bike-bit-sliced-adder (values)))
  (let ((rq (bike-r-qwords)))
    (declare (type fixnum rq))
    (dotimes (j num-slices)
      (let ((slice (the (simple-array (unsigned-byte 64) (*)) (aref upc j))))
        (declare (type (simple-array (unsigned-byte 64) (*)) slice))
        (dotimes (i rq)
          (let ((carry (logand (aref slice i) (aref rotated i))))
            (setf (aref slice i) (logxor (aref slice i) (aref rotated i)))
            (setf (aref rotated i) carry))))))
  (values))

(defun bike-slice-subtract (upc threshold)
  (declare (type simple-vector upc)
           (type (unsigned-byte 64) threshold)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (let ((rq (bike-r-qwords))
          (nslices (length upc))
          (br (bike-u64vec (bike-r-qwords))))
      (dotimes (j nslices)
        (bike-slice-subtract-native
         (aref upc j) br rq (logand (ash threshold (- j)) 1))))
    (return-from bike-slice-subtract (values)))
  (let ((rq (bike-r-qwords))
        (nslices (length upc))
        (br (bike-u64vec (bike-r-qwords)))
        (val threshold)
        (ones #xFFFFFFFFFFFFFFFF))
    (declare (type fixnum rq nslices)
             (type (unsigned-byte 64) val ones))
    (dotimes (j nslices)
      (let ((slice (the (simple-array (unsigned-byte 64) (*)) (aref upc j)))
            ;; all ones iff VAL is odd, without a branch
            (lsb (logand (- (logand val 1)) #xFFFFFFFFFFFFFFFF)))
        (declare (type (simple-array (unsigned-byte 64) (*)) slice)
                 (type (unsigned-byte 64) lsb))
        (setf val (ash val -1))
        (dotimes (i rq)
          (let* ((a (aref slice i))
                 (nbr (aref br i))
                 (na (logxor a ones))
                 (nnbr (logxor nbr ones))
                 (t1 (logand na lsb nnbr))
                 (t2 (logand (logior na lsb) nbr)))
            (setf (aref slice i) (logxor a lsb nbr))
            (setf (aref br i) (logior t1 t2))))))
    (values)))

(defun bike-log2-msb (v)
  (cond ((zerop v) 0)
        ((< v 2) 1)
        ((< v 4) 2)
        ((< v 8) 3)
        ((< v 16) 4)
        ((< v 32) 5)
        ((< v 64) 6)
        ((< v 128) 7)
        ((< v 256) 8)
        (t 9)))

(defun bike-slices ()
  (1+ (bike-log2-msb (bike-dd))))

(defun bike-delta () 3)

(defun bike-upc-byte (upc j)
  (declare (type simple-vector upc) (type fixnum j)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (ldb (byte 8 (ash (logand j 7) 3))
       (aref (the (simple-array (unsigned-byte 64) (*))
                  (aref upc (1- (bike-slices))))
             (ash j -3))))

(defun bike-threshold (s)
  (declare (type (simple-array (unsigned-byte 64) (*)) s)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((w (bike-r-weight s))
         (coeff0 (bike-params-thr-coeff0 *bike-params*))
         (coeff1 (bike-params-thr-coeff1 *bike-params*))
         (thr (logand (+ coeff0 (* coeff1 w)) #xFFFFFFFFFFFFFFFF))
         (a-lo (logand thr #xFFFFFFFF))
         (a-hi (ash thr -32))
         (mulc 12379400392853802749)
         (b-lo (logand mulc #xFFFFFFFF))
         (b-hi (ash mulc -32)))
    (setf thr (logand (+ (* a-hi b-hi)
                         (ash (+ (* a-hi b-lo) (* a-lo b-hi)) -32))
                      #xFFFFFFFFFFFFFFFF))
    (setf thr (ash thr -26))
    (if (>= thr (bike-thr-min)) thr (bike-thr-min))))

(defun bike-compute-syndrome (s c0 h0)
  (declare (type (simple-array (unsigned-byte 64) (*)) s c0 h0)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((pad-s (bike-u64vec (bike-r-padded-qwords)))
        (rq (bike-r-qwords)))
    (declare (type fixnum rq))
    (bike-gf2x-mul pad-s c0 h0)
    (dotimes (i rq)
      (setf (aref s i) (aref pad-s i)))
    (setf (aref s (1- rq))
          (logand (aref s (1- rq)) (bike-last-qword-mask)))
    (bike-syndrome-dup s)
    (values)))

(defun bike-recompute-syndrome (s c0 h0 pk e0 e1)
  (declare (type (simple-array (unsigned-byte 64) (*)) s c0 h0 pk e0 e1)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((pad (bike-r-padded-qwords)))
    (declare (type fixnum pad))
    (let ((tmp (bike-u64vec pad))
          (pe0 (bike-u64vec pad))
          (pe1 (bike-u64vec pad)))
      (dotimes (i pad)
        (setf (aref pe0 i) (aref e0 i)
              (aref pe1 i) (aref e1 i)))
      (bike-gf2x-mul tmp pe1 pk)
      (bike-gf2x-add tmp tmp c0 pad)
      (bike-gf2x-add tmp tmp pe0 pad)
      (bike-compute-syndrome s tmp h0)
      (values))))

(defun bike-gf2x-add (c a b n)
  (declare (type (simple-array (unsigned-byte 64) (*)) c a b)
           (type fixnum n)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-gf2x-add-native c a b n)
    (return-from bike-gf2x-add c))
  (dotimes (i n c)
    (setf (aref c i) (logxor (aref a i) (aref b i)))))

(declaim (inline bike-get-byte))
(defun bike-get-byte (v j)
  (declare (type (simple-array (unsigned-byte 64) (*)) v)
           (type fixnum j)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (ldb (byte 8 (ash (logand j 7) 3)) (aref v (ash j -3))))

(declaim (inline bike-set-byte))
(defun bike-set-byte (v j b)
  (declare (type (simple-array (unsigned-byte 64) (*)) v)
           (type fixnum j) (type (unsigned-byte 8) b)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((wi (ash j -3))
        (sh (ash (logand j 7) 3)))
    (declare (type fixnum wi sh))
    (setf (aref v wi)
          (logior (logand (aref v wi) (lognot (ash #xFF sh)))
                  (ash b sh)))
    (values)))

(defun bike-new-upc ()
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((ns (bike-slices))
         (upc (make-array ns)))
    (dotimes (j ns)
      (setf (aref upc j) (bike-u64vec (bike-r-qwords))))
    upc))

(defun bike-accumulate-upc (upc rot s wlist)
  (declare (type simple-vector upc)
           (type (simple-array (unsigned-byte 64) (*)) rot s)
           (type (simple-array (unsigned-byte 32) (*)) wlist)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((dd (bike-dd)))
    (declare (type fixnum dd))
    (dotimes (j dd)
      (bike-rotate-right rot s (aref wlist j))
      (bike-bit-sliced-adder upc rot (bike-log2-msb (1+ j)))))
  (values))

(defun bike-err1-black (e black upc)
  (declare (type (simple-array (unsigned-byte 8) (*)) e black)
           (type simple-vector upc)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((rb (bike-r-bytes))
         (slice (the (simple-array (unsigned-byte 64) (*))
                     (aref upc (1- (bike-slices))))))
    (declare (type fixnum rb)
             (type (simple-array (unsigned-byte 64) (*)) slice))
    (dotimes (j rb)
      (let ((sum (logxor (ldb (byte 8 (ash (logand j 7) 3))
                              (aref slice (ash j -3)))
                         #xFF)))
        (declare (type (unsigned-byte 8) sum))
        (setf (aref black j) sum)
        (setf (aref e j) (logxor (aref e j) sum))))
    (setf (aref e (1- rb))
          (logand (aref e (1- rb)) (bike-last-byte-mask)))
    (values)))

(defun bike-err1-gray (gray black upc)
  (declare (type (simple-array (unsigned-byte 8) (*)) gray black)
           (type simple-vector upc)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((rb (bike-r-bytes))
         (slice (the (simple-array (unsigned-byte 64) (*))
                     (aref upc (1- (bike-slices))))))
    (declare (type fixnum rb)
             (type (simple-array (unsigned-byte 64) (*)) slice))
    (dotimes (j rb)
      (let ((sum (logxor (ldb (byte 8 (ash (logand j 7) 3))
                              (aref slice (ash j -3)))
                         #xFF)))
        (setf (aref gray j) (logand (logxor (aref black j) #xFF) sum))))
    (values)))

(defun bike-delta-ones (upc rot)
  (declare (type simple-vector upc)
           (type (simple-array (unsigned-byte 64) (*)) rot)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let ((delta (bike-delta))
        (rb (bike-r-bytes))
        (ns (bike-slices)))
    (declare (type fixnum delta rb ns))
    (dotimes (l delta)
      (dotimes (i rb)
        (bike-set-byte rot i #xFF))
      (bike-bit-sliced-adder upc rot ns)))
  (values))

(defun bike-find-err1 (e black gray s wlists threshold)
  (declare (type simple-vector e black gray wlists)
           (type (simple-array (unsigned-byte 64) (*)) s)
           (type (unsigned-byte 64) threshold)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (dotimes (ii 2)
    (let ((upc (bike-new-upc))
          (rot (bike-u64vec (* 3 (bike-r-qwords)))))
      (bike-accumulate-upc upc rot s (aref wlists ii))
      (bike-slice-subtract upc threshold)
      (bike-err1-black (aref e ii) (aref black ii) upc)
      (bike-delta-ones upc rot)
      (bike-err1-gray (aref gray ii) (aref black ii) upc)))
  (values))

(defun bike-err2-update (e pos-e upc)
  (declare (type (simple-array (unsigned-byte 8) (*)) e pos-e)
           (type simple-vector upc)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (let* ((rb (bike-r-bytes))
         (slice (the (simple-array (unsigned-byte 64) (*))
                     (aref upc (1- (bike-slices))))))
    (declare (type fixnum rb)
             (type (simple-array (unsigned-byte 64) (*)) slice))
    (dotimes (j rb)
      (let ((sum (logxor (ldb (byte 8 (ash (logand j 7) 3))
                              (aref slice (ash j -3)))
                         #xFF)))
        (declare (type (unsigned-byte 8) sum))
        (setf (aref e j) (logxor (aref e j) (logand (aref pos-e j) sum)))))
    (setf (aref e (1- rb))
          (logand (aref e (1- rb)) (bike-last-byte-mask)))
    (values)))

(defun bike-find-err2 (e pos-e s wlists threshold)
  (declare (type simple-vector e pos-e wlists)
           (type (simple-array (unsigned-byte 64) (*)) s)
           (type (unsigned-byte 64) threshold)
           (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  (dotimes (ii 2)
    (let ((upc (bike-new-upc))
          (rot (bike-u64vec (* 3 (bike-r-qwords)))))
      (bike-accumulate-upc upc rot s (aref wlists ii))
      (bike-slice-subtract upc threshold)
      (bike-err2-update (aref e ii) (aref pos-e ii) upc)))
  (values))

(defun bike-bytes-to-words (words bytes nbytes)
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-bytes-to-words-native words bytes nbytes (bike-r-padded-qwords))
    (return-from bike-bytes-to-words (values)))
  (dotimes (i (bike-r-padded-qwords))
    (setf (aref words i) 0))
  (dotimes (i nbytes)
    (let ((wi (ash i -3)))
      (let ((sh (* (mod i 8) 8)))
        (setf (aref words wi)
              (logior (aref words wi) (ash (aref bytes i) sh))))))
  (values))

(defun bike-fresh-ebytes ()
  (let ((rb (bike-r-bytes)))
    (vector (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)
            (make-array rb :element-type '(unsigned-byte 8) :initial-element 0))))

(defun bike-err2-threshold ()
  (1+ (ash (1+ (bike-dd)) -1)))

(defun bike-decode-refresh (s c0 h0 pk e pe0 pe1 rb)
  (bike-bytes-to-words pe0 (aref e 0) rb)
  (bike-bytes-to-words pe1 (aref e 1) rb)
  (bike-recompute-syndrome s c0 h0 pk pe0 pe1)
  (values))

(defun bike-decode (e0 e1 c0-bytes h0-bytes pk-bytes wlist0 wlist1)
  (let ((pad (bike-r-padded-qwords)))
    (let ((rb (bike-r-bytes)))
      (let ((rq (bike-r-qwords)))
        (let ((c0 (bike-u64vec pad)))
          (let ((h0 (bike-u64vec pad)))
            (let ((pk (bike-u64vec pad)))
              (bike-bytes-to-words c0 c0-bytes rb)
              (bike-bytes-to-words h0 h0-bytes rb)
              (bike-bytes-to-words pk pk-bytes rb)
              (let ((s (bike-u64vec (* 3 rq))))
                (let ((e (bike-fresh-ebytes)))
                  (let ((black (bike-fresh-ebytes)))
                    (let ((gray (bike-fresh-ebytes)))
                      (let ((wlists (vector wlist0 wlist1)))
                        (let ((pe0 (bike-u64vec pad)))
                          (let ((pe1 (bike-u64vec pad)))
                            (bike-compute-syndrome s c0 h0)
                            (bike-syndrome-dup s)
                            (dotimes (iter 5)
                              (let ((threshold (bike-threshold s)))
                                (bike-find-err1 e black gray s wlists threshold)
                                (bike-decode-refresh s c0 h0 pk e pe0 pe1 rb)
                                (unless (>= iter 1)
                                  (bike-find-err2 e black s wlists (bike-err2-threshold))
                                  (bike-decode-refresh s c0 h0 pk e pe0 pe1 rb)
                                  (bike-find-err2 e gray s wlists (bike-err2-threshold))
                                  (bike-decode-refresh s c0 h0 pk e pe0 pe1 rb))))
                            (dotimes (i rb)
                              (setf (aref e0 i) (aref (aref e 0) i))
                              (setf (aref e1 i) (aref (aref e 1) i)))
                            (values)))))))))))))))
;;; BIKE byte-direct accessors, chunk D.

(defun bike-get-ebyte (v j)
  (aref v j))

(defun bike-set-ebyte (v j b)
  (setf (aref v j) (logand b #xFF))
  (values))
;;; BIKE KEM layer, chunk E.

(defun bike-sha384 (input outlen)
  (let ((d (ironclad-unsafe:make-digest :sha384)))
    (ironclad-unsafe:update-digest d input)
    (subseq (ironclad-unsafe:produce-digest d) 0 outlen)))

(defun bike-words-to-bytes (out words nbytes)
  #+(and ecl (not ecl-bytecmp))
  (progn
    (bike-words-to-bytes-native out words nbytes)
    (return-from bike-words-to-bytes (values)))
  (dotimes (i nbytes)
    (setf (aref out i) (ldb (byte 8 (* (mod i 8) 8)) (aref words (ash i -3)))))
  (values))

(defun bike-function-l (e0 e1)
  (let ((rb (bike-r-bytes)))
    (let ((tmp (make-array (* 2 rb) :element-type '(unsigned-byte 8))))
      (replace tmp e0)
      (replace tmp e1 :start1 rb)
      (bike-sha384 tmp 32))))

(defun bike-function-k (m c0 c1)
  (let ((rb (bike-r-bytes)))
    (let ((tmp (make-array (+ 32 rb 32) :element-type '(unsigned-byte 8))))
      (replace tmp m)
      (replace tmp c0 :start1 32)
      (replace tmp c1 :start1 (+ 32 rb))
      (bike-sha384 tmp 32))))

(defun bike-store-sk (sk w0 w1 h0 h1 h sigma)
  (let ((dd (bike-dd)))
    (let ((rb (bike-r-bytes)))
      (let ((off (* 4 dd)))
        (dotimes (i (* 4 dd))
          (setf (aref sk i)
                (ldb (byte 8 (* (mod i 4) 8)) (aref w0 (ash i -2))))
          (setf (aref sk (+ off i))
                (ldb (byte 8 (* (mod i 4) 8)) (aref w1 (ash i -2)))))
        (setf off (* 8 dd))
        (dotimes (i rb)
          (setf (aref sk (+ off i)) (bike-get-u8 h0 i)))
        (setf off (+ (* 8 dd) rb))
        (dotimes (i rb)
          (setf (aref sk (+ off i)) (bike-get-u8 h1 i)))
        (setf off (+ (* 8 dd) (* 2 rb)))
        (dotimes (i rb)
          (setf (aref sk (+ off i)) (bike-get-u8 h i)))
        (setf off (+ (* 8 dd) (* 3 rb)))
        (replace sk sigma :start1 off)
        sk))))

(defun bike-load-wlists-sigma (w0 w1 sigma sk)
  (let ((dd (bike-dd)))
    (dotimes (i dd)
      (setf (aref w0 i)
            (logior (aref sk (* 4 i))
                    (ash (aref sk (+ (* 4 i) 1)) 8)
                    (ash (aref sk (+ (* 4 i) 2)) 16)
                    (ash (aref sk (+ (* 4 i) 3)) 24)))
      (setf (aref w1 i)
            (logior (aref sk (+ (* 4 dd) (* 4 i)))
                    (ash (aref sk (+ (* 4 dd) (* 4 i) 1)) 8)
                    (ash (aref sk (+ (* 4 dd) (* 4 i) 2)) 16)
                    (ash (aref sk (+ (* 4 dd) (* 4 i) 3)) 24))))
    (replace sigma (subseq sk (+ (* 8 dd) (* 3 (bike-r-bytes)))))
    (values)))

(defun bike-sk-h0-bytes (sk)
  (let ((dd (bike-dd)))
    (let ((rb (bike-r-bytes)))
      (subseq sk (* 8 dd) (+ (* 8 dd) rb)))))

(defun bike-sk-pk-bytes (sk)
  (let ((dd (bike-dd)))
    (let ((rb (bike-r-bytes)))
      (subseq sk (+ (* 8 dd) (* 2 rb)) (+ (* 8 dd) (* 3 rb))))))

(defun bike-keypair-from-seeds (seed0 seed1)
  (let ((pad (bike-r-padded-qwords)))
    (let ((rb (bike-r-bytes)))
      (let ((dd (bike-dd)))
        (let ((h0 (bike-u64vec pad)))
          (let ((h1 (bike-u64vec pad)))
            (let ((w0 (make-array dd :element-type '(unsigned-byte 32) :initial-element 0)))
              (let ((w1 (make-array dd :element-type '(unsigned-byte 32) :initial-element 0)))
                (bike-generate-secret-key h0 h1 w0 w1 seed0)
                (let ((h0inv (bike-u64vec pad)))
                  (let ((h (bike-u64vec pad)))
                    (bike-gf2x-inv h0inv h0)
                    (bike-gf2x-mul h h1 h0inv)
                    (let ((pk (make-array (bike-pk-bytes) :element-type '(unsigned-byte 8) :initial-element 0)))
                      (let ((sk (make-array (bike-sk-bytes) :element-type '(unsigned-byte 8) :initial-element 0)))
                        (bike-words-to-bytes pk h rb)
                        (bike-store-sk sk w0 w1 h0 h1 h seed1)
                        (values pk sk)))))))))))))

(defun bike-generate-keypair ()
  (bike-keypair-from-seeds (ironclad-unsafe:random-data 32) (ironclad-unsafe:random-data 32)))

(defun bike-encrypt-ct (c0 c1 e0 e1 h-words m)
  (let ((pad (bike-r-padded-qwords)))
    (let ((rb (bike-r-bytes)))
      (let ((pe0 (bike-u64vec pad)))
        (let ((pe1 (bike-u64vec pad)))
          (bike-bytes-to-words pe0 e0 rb)
          (bike-bytes-to-words pe1 e1 rb)
          (let ((ct (bike-u64vec pad)))
            (bike-gf2x-mul ct pe1 h-words)
            (bike-gf2x-add ct ct pe0 pad)
            (bike-words-to-bytes c0 ct rb)
            (let ((lv (bike-function-l e0 e1)))
              (dotimes (i 32)
                (setf (aref c1 i) (logxor (aref lv i) (aref m i))))
              (values))))))))

(defun bike-kem-encaps-deterministic (m seed-e pk-bytes)
  (let ((rb (bike-r-bytes)))
    (let ((e0w (bike-u64vec (bike-r-padded-qwords))))
      (let ((e1w (bike-u64vec (bike-r-padded-qwords))))
        (bike-generate-error-vector e0w e1w seed-e)
        (let ((e0 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)))
          (let ((e1 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)))
            (bike-words-to-bytes e0 e0w rb)
            (bike-words-to-bytes e1 e1w rb)
            (let ((c0 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)))
              (let ((c1 (make-array 32 :element-type '(unsigned-byte 8) :initial-element 0)))
                (let ((h (bike-u64vec (bike-r-padded-qwords))))
                  (bike-bytes-to-words h pk-bytes rb)
                  (bike-encrypt-ct c0 c1 e0 e1 h m)
                  (let ((ct (make-array (bike-ct-bytes) :element-type '(unsigned-byte 8))))
                    (let ((ss (bike-function-k m c0 c1)))
                      (replace ct c0)
                      (replace ct c1 :start1 rb)
                      (values ct ss))))))))))))

(defun bike-kem-decaps (ct sk-bytes)
  (let* ((rb (bike-r-bytes))
         (dd (bike-dd))
         (c0 (subseq ct 0 rb))
         (c1 (subseq ct rb (+ rb 32)))
         (w0 (make-array dd :element-type '(unsigned-byte 32)))
         (w1 (make-array dd :element-type '(unsigned-byte 32)))
         (sigma (make-array 32 :element-type '(unsigned-byte 8)))
         (e0 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0))
         (e1 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)))
    (bike-load-wlists-sigma w0 w1 sigma sk-bytes)
    (bike-decode e0 e1 c0
                 (bike-sk-h0-bytes sk-bytes)
                 (bike-sk-pk-bytes sk-bytes)
                 w0 w1)
    (let* ((lv (bike-function-l e0 e1))
           (mp (make-array 32 :element-type '(unsigned-byte 8)))
           (terr0 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0))
           (terr1 (make-array rb :element-type '(unsigned-byte 8) :initial-element 0)))
      (dotimes (i 32)
        (setf (aref mp i) (logxor (aref c1 i) (aref lv i))))
      (let ((terr0w (bike-u64vec (bike-r-padded-qwords))))
        (let ((terr1w (bike-u64vec (bike-r-padded-qwords))))
          (bike-generate-error-vector terr0w terr1w mp)
          (bike-words-to-bytes terr0 terr0w rb)
          (bike-words-to-bytes terr1 terr1w rb)))
      (let ((ok (and (equalp terr0 e0) (equalp terr1 e1))))
        (bike-function-k (if ok mp sigma) c0 c1)))))
;;; BIKE public API: key classes, generation, encapsulation.

(defclass bike-key ()
  ((kind :initarg :kind :reader bike-key-kind)
   (bytes :initarg :bytes :reader bike-key-bytes)))

(defclass bike-public-key (bike-key)
  ())

(defclass bike-private-key (bike-key)
  ())

(defclass bike-l1-public-key (bike-public-key)
  ())

(defclass bike-l1-private-key (bike-private-key)
  ())

(defclass bike-l3-public-key (bike-public-key)
  ())

(defclass bike-l3-private-key (bike-private-key)
  ())

(defclass bike-l5-public-key (bike-public-key)
  ())

(defclass bike-l5-private-key (bike-private-key)
  ())

(defun bike-check-bytes (bytes length kind)
  (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
               (= (length bytes) length))
    (error 'missing-key-parameter
           :kind kind
           :parameter 'bytes
           :description "BIKE key bytes"))
  (copy-seq bytes))

(defmacro bike-define-key-constructors (kind public-class private-class)
  `(progn
     (defmethod make-public-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (let ((*bike-params* (bike-params-for-kind ,kind)))
         (make-instance ',public-class :kind ,kind
                        :bytes (bike-check-bytes bytes (bike-pk-bytes) ,kind))))
     (defmethod make-private-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (let ((*bike-params* (bike-params-for-kind ,kind)))
         (make-instance ',private-class :kind ,kind
                        :bytes (bike-check-bytes bytes (bike-sk-bytes) ,kind))))
     (defmethod generate-key-pair ((kind (eql ,kind)) &key &allow-other-keys)
       (let ((*bike-params* (bike-params-for-kind ,kind)))
         (multiple-value-bind (pk sk) (bike-generate-keypair)
           (values (make-private-key ,kind :bytes sk)
                   (make-public-key ,kind :bytes pk)))))))

(bike-define-key-constructors :bike-l1 bike-l1-public-key bike-l1-private-key)
(bike-define-key-constructors :bike-l3 bike-l3-public-key bike-l3-private-key)
(bike-define-key-constructors :bike-l5 bike-l5-public-key bike-l5-private-key)

(defmethod destructure-public-key ((public-key bike-public-key))
  (list :bytes (copy-seq (bike-key-bytes public-key))))

(defmethod destructure-private-key ((private-key bike-private-key))
  (list :bytes (copy-seq (bike-key-bytes private-key))))

(defmethod encapsulate-key ((public-key bike-public-key))
  (let* ((kind (bike-key-kind public-key))
         (*bike-params* (bike-params-for-kind kind)))
    (let ((m (random-data 32)))
      (bike-kem-encaps-deterministic m m (bike-key-bytes public-key)))))

(defmethod decapsulate-key ((private-key bike-private-key) ciphertext)
  (let* ((kind (bike-key-kind private-key))
         (*bike-params* (bike-params-for-kind kind)))
    (unless (and (typep ciphertext '(simple-array (unsigned-byte 8) (*)))
                 (= (length ciphertext) (bike-ct-bytes)))
      (error 'invalid-message-length :kind kind))
    (bike-kem-decaps ciphertext (bike-key-bytes private-key))))
