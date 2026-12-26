;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; xmss.lisp -- XMSS-SHA2_10_256 hash-based signatures (RFC 8391).

(in-package :crypto-unsafe)

;;; The tree hash serializes an 8-word address and a 32-byte padding block
;;; before every hash, and a key generation does about a million hashes;
;;; at the default safety the byte-at-a-time stores carry bounds checks
;;; and dominate the profile (the SHA-256 compression itself was 4%).
(declaim (optimize (speed 3) (safety 0) (space 0) (debug 0)))

(defconstant +xmss-n+ 32)
(defconstant +xmss-padding-len+ 32)
(defconstant +xmss-full-height+ 10)
(defconstant +xmss-tree-height+ 10)
(defconstant +xmss-d+ 1)
(defconstant +xmss-w+ 16)
(defconstant +xmss-logw+ 4)
(defconstant +xmss-len1+ 64)
(defconstant +xmss-len2+ 3)
(defconstant +xmss-len+ 67)
(defconstant +xmss-wots-sig-bytes+ (* +xmss-len+ +xmss-n+))
(defconstant +xmss-index-bytes+ 4)
(defconstant +xmss-pk-bytes+ (* 2 +xmss-n+))
(defconstant +xmss-sk-bytes+ (+ +xmss-index-bytes+ (* 4 +xmss-n+)))
(defconstant +xmss-sig-bytes+ (+ +xmss-index-bytes+ +xmss-n+
                                 (* +xmss-d+ +xmss-wots-sig-bytes+)
                                 (* +xmss-full-height+ +xmss-n+)))
(defconstant +xmss-pad-f+ 0)
(defconstant +xmss-pad-h+ 1)
(defconstant +xmss-pad-hash+ 2)
(defconstant +xmss-pad-prf+ 3)
(defconstant +xmss-pad-prf-keygen+ 4)

(defun xmss-bytes (n)
  (make-array n :element-type '(unsigned-byte 8) :initial-element 0))

(defun xmss-slice (buffer offset length)
  (make-array length :element-type '(unsigned-byte 8)
              :displaced-to buffer
              :displaced-index-offset offset))

(defun xmss-ull-to-bytes (v start outlen value)
  "Write the low OUTLEN bytes of VALUE at V[START..] in big-endian order.
Four bytes go out at a time through UB32REF/BE, which is a byte swap and
a store, instead of eight shifts and eight bounds-checked stores."
  (declare (type (simple-array (unsigned-byte 8) (*)) v)
           (type index start)
           (type (integer 0 64) outlen)
           (type unsigned-byte value))
  (let ((i (+ start outlen)))
    (declare (type index i))
    (loop while (>= outlen 4)
          do (decf i 4)
             (setf (ub32ref/be v i) (logand value #xFFFFFFFF))
             (setf value (ash value -32))
             (decf outlen 4))
    (loop repeat outlen
          do (decf i)
             (setf (aref v i) (logand value #xFF))
             (setf value (ash value -8))))
  (values))

(defun xmss-bytes-to-ull (v start outlen)
  (let ((acc 0))
    (loop for i below outlen
          do (setf acc (logior (ash acc 8) (aref v (+ start i)))))
    acc))

(defun xmss-sha256-octets (octets)
  "The SHA-256 of OCTETS, as a fresh 32-octet vector.
This is called about a million times per XMSS operation, so it uses the
concrete SHA-256 state and the finalizer directly instead of the generic
MAKE-DIGEST/PRODUCE-DIGEST pair; the finalizer may consume the state
because it is fresh here."
  (declare (type (simple-array (unsigned-byte 8) (*)) octets))
  #+(and ecl (not ecl-bytecmp))
  (sha256-native-octets octets)
  #-(and ecl (not ecl-bytecmp))
  (progn
    #+allegro
    (when *allegro-native-sha2-p*
      (let ((out (xmss-bytes 32)))
        (allegro-native-sha256-digest octets 0 (length octets) out 0)
        (return-from xmss-sha256-octets out)))
    (let ((d (%make-sha256-digest))
          (out (xmss-bytes 32)))
      (update-digest d octets)
      (finalize-sha256-state d out 0)
      out)))

;; Address helpers.
(defun xmss-alloc-addr () (make-array 8 :element-type 'integer :initial-element 0))
(defun xmss-set-layer-addr (a layer) (setf (aref a 0) layer))
(defun xmss-set-tree-addr (a tree)
  (setf (aref a 1) (ldb (byte 32 32) tree))
  (setf (aref a 2) (ldb (byte 32 0) tree)))
(defun xmss-set-type (a typ) (setf (aref a 3) typ))
(defun xmss-set-key-and-mask (a v) (setf (aref a 7) v))
(defun xmss-copy-subtree-addr (out in)
  (setf (aref out 0) (aref in 0))
  (setf (aref out 1) (aref in 1))
  (setf (aref out 2) (aref in 2)))
(defun xmss-set-ots-addr (a v) (setf (aref a 4) v))
(defun xmss-set-chain-addr (a v) (setf (aref a 5) v))
(defun xmss-set-hash-addr (a v) (setf (aref a 6) v))
(defun xmss-set-ltree-addr (a v) (setf (aref a 4) v))
(defun xmss-set-tree-height (a v) (setf (aref a 5) v))
(defun xmss-set-tree-index (a v) (setf (aref a 6) v))
(defun xmss-addr-to-bytes (addr buf start)
  (declare (type simple-vector addr)
           (type (simple-array (unsigned-byte 8) (*)) buf)
           (type index start))
  (dotimes (i 8)
    (xmss-ull-to-bytes buf (+ start (* i 4)) 4 (aref addr i))))

;; PRF.
(defun xmss-prf (key in32)
  (let ((buf (xmss-bytes (+ +xmss-padding-len+ +xmss-n+ 32))))
    (xmss-ull-to-bytes buf 0 +xmss-padding-len+ +xmss-pad-prf+)
    (replace buf key :start1 +xmss-padding-len+)
    (replace buf in32 :start1 (+ +xmss-padding-len+ +xmss-n+))
    (xmss-sha256-octets buf)))
(defun xmss-prf-keygen (key inbytes)
  (let* ((inlen (length inbytes))
         (buf (xmss-bytes (+ +xmss-padding-len+ +xmss-n+ inlen))))
    (xmss-ull-to-bytes buf 0 +xmss-padding-len+ +xmss-pad-prf-keygen+)
    (replace buf key :start1 +xmss-padding-len+)
    (replace buf inbytes :start1 (+ +xmss-padding-len+ +xmss-n+))
    (xmss-sha256-octets buf)))
;;; ECL's Lisp-side buffer construction and XOR loop dominate XMSS tree
;;; hashing even after SHA-256 itself runs in C.  Do each THASH call in C
;;; as well, building the padded PRF inputs on the stack and feeding them
;;; to a local SHA-256 compression helper.
#+(and ecl (not ecl-bytecmp))
(ffi:clines "
#ifndef IRONCLAD_XMSS_THASH_NATIVE
#define IRONCLAD_XMSS_THASH_NATIVE
#define IRONCLAD_XSHA_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void
ironclad_xsha256_compress(uint32_t *s, const uint8_t *b)
{
  static const uint32_t k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
  };
  uint32_t w[64], a, bb, c, d, e, f, g, h, s0, s1, S0, S1, ch, maj, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = ((uint32_t) b[4 * i] << 24)
         | ((uint32_t) b[4 * i + 1] << 16)
         | ((uint32_t) b[4 * i + 2] << 8)
         | (uint32_t) b[4 * i + 3];
  for (i = 16; i < 64; i++)
    {
      s0 = IRONCLAD_XSHA_ROTR(w[i - 15], 7)
         ^ IRONCLAD_XSHA_ROTR(w[i - 15], 18)
         ^ (w[i - 15] >> 3);
      s1 = IRONCLAD_XSHA_ROTR(w[i - 2], 17)
         ^ IRONCLAD_XSHA_ROTR(w[i - 2], 19)
         ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
  a = s[0]; bb = s[1]; c = s[2]; d = s[3];
  e = s[4]; f = s[5]; g = s[6]; h = s[7];
  for (i = 0; i < 64; i++)
    {
      S1 = IRONCLAD_XSHA_ROTR(e, 6)
         ^ IRONCLAD_XSHA_ROTR(e, 11)
         ^ IRONCLAD_XSHA_ROTR(e, 25);
      ch = (e & f) ^ ((~e) & g);
      t1 = h + S1 + ch + k[i] + w[i];
      S0 = IRONCLAD_XSHA_ROTR(a, 2)
         ^ IRONCLAD_XSHA_ROTR(a, 13)
         ^ IRONCLAD_XSHA_ROTR(a, 22);
      maj = (a & bb) ^ (a & c) ^ (bb & c);
      t2 = S0 + maj;
      h = g; g = f; f = e; e = d + t1;
      d = c; c = bb; bb = a; a = t1 + t2;
    }
  s[0] += a; s[1] += bb; s[2] += c; s[3] += d;
  s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}
static void
ironclad_xsha256_digest(uint8_t *out, const uint8_t *msg, size_t len)
{
  uint32_t s[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                   0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
  uint8_t block[64];
  size_t rem;
  uint64_t bits = (uint64_t) len * 8;
  int i;
  while (len >= 64)
    {
      ironclad_xsha256_compress(s, msg);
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
      ironclad_xsha256_compress(s, block);
      for (i = 0; i < 64; i++)
        block[i] = 0;
    }
  for (i = 0; i < 8; i++)
    block[56 + i] = (uint8_t) (bits >> (56 - 8 * i));
  ironclad_xsha256_compress(s, block);
  for (i = 0; i < 8; i++)
    {
      out[4 * i] = (uint8_t) (s[i] >> 24);
      out[4 * i + 1] = (uint8_t) (s[i] >> 16);
      out[4 * i + 2] = (uint8_t) (s[i] >> 8);
      out[4 * i + 3] = (uint8_t) s[i];
    }
}
static void
ironclad_xmss_thash_native(const uint8_t *pub, const uint32_t *aw,
                           const uint8_t *in, uint8_t *out,
                           int is_h, unsigned int pad_prf,
                           unsigned int pad_f, unsigned int pad_h)
{
  uint8_t msg[128], h0[32], h1[32], h2[32];
  int i;
  for (i = 0; i < 32; i++)
    msg[i] = 0;
  msg[31] = (uint8_t) pad_prf;
  for (i = 0; i < 32; i++)
    msg[32 + i] = pub[i];
  for (i = 0; i < 7; i++)
    {
      uint32_t w = aw[i];
      msg[64 + 4 * i] = (uint8_t) (w >> 24);
      msg[64 + 4 * i + 1] = (uint8_t) (w >> 16);
      msg[64 + 4 * i + 2] = (uint8_t) (w >> 8);
      msg[64 + 4 * i + 3] = (uint8_t) w;
    }
  msg[92] = msg[93] = msg[94] = msg[95] = 0;
  ironclad_xsha256_digest(h0, msg, 96);
  msg[95] = 1;
  ironclad_xsha256_digest(h1, msg, 96);
  if (is_h)
    {
      msg[95] = 2;
      ironclad_xsha256_digest(h2, msg, 96);
      for (i = 0; i < 32; i++)
        msg[i] = 0;
      msg[31] = (uint8_t) pad_h;
      for (i = 0; i < 32; i++)
        msg[32 + i] = h0[i];
      for (i = 0; i < 32; i++)
        msg[64 + i] = in[i] ^ h1[i];
      for (i = 0; i < 32; i++)
        msg[96 + i] = in[32 + i] ^ h2[i];
      ironclad_xsha256_digest(out, msg, 128);
    }
  else
    {
      for (i = 0; i < 32; i++)
        msg[i] = 0;
      msg[31] = (uint8_t) pad_f;
      for (i = 0; i < 32; i++)
        msg[32 + i] = h0[i];
      for (i = 0; i < 32; i++)
        msg[64 + i] = in[i] ^ h1[i];
      ironclad_xsha256_digest(out, msg, 96);
    }
}
#endif
")

#+(and ecl (not ecl-bytecmp))
(defun xmss-thash-native (pub-seed addr in is-h)
  (declare (type (simple-array (unsigned-byte 8) (*)) pub-seed)
           (type simple-vector addr)
           (type (simple-array (unsigned-byte 8) (*)) in))
  (let ((out (xmss-bytes 32)))
    (ffi:c-inline (pub-seed addr in out (if is-h 1 0)
                            +xmss-pad-prf+ +xmss-pad-f+ +xmss-pad-h+)
                  (t t t t :unsigned-int :unsigned-int :unsigned-int :unsigned-int)
                  :void
                  "{
uint32_t aw[8];
int i;
for (i = 0; i < 8; i++)
  aw[i] = (uint32_t) ecl_fixnum((#1)->vector.self.t[i]);
ironclad_xmss_thash_native((#0)->array.self.b8, aw, (#2)->array.self.b8,
                           (#3)->array.self.b8, #4, #5, #6, #7);
}"
                  :side-effects t)
    out))

(defun xmss-thash (pub-seed addr in is-h)
  #+(and ecl (not ecl-bytecmp))
  (xmss-thash-native pub-seed addr in is-h)
  #-(and ecl (not ecl-bytecmp))
  (if is-h
      (let* ((buf (xmss-bytes (+ +xmss-padding-len+ (* 3 +xmss-n+))))
             (bitmask (xmss-bytes (* 2 +xmss-n+)))
             (addrbytes (xmss-bytes 32)))
        (xmss-ull-to-bytes buf 0 +xmss-padding-len+ +xmss-pad-h+)
        (xmss-set-key-and-mask addr 0)
        (xmss-addr-to-bytes addr addrbytes 0)
        (replace buf (xmss-prf pub-seed addrbytes) :start1 +xmss-padding-len+)
        (xmss-set-key-and-mask addr 1)
        (xmss-addr-to-bytes addr addrbytes 0)
        (replace bitmask (xmss-prf pub-seed addrbytes) :start1 0)
        (xmss-set-key-and-mask addr 2)
        (xmss-addr-to-bytes addr addrbytes 0)
        (replace bitmask (xmss-prf pub-seed addrbytes) :start1 +xmss-n+)
        (dotimes (i (* 2 +xmss-n+))
          (setf (aref buf (+ +xmss-padding-len+ +xmss-n+ i))
                (logxor (aref in i) (aref bitmask i))))
        (xmss-sha256-octets buf))
      (let* ((buf (xmss-bytes (+ +xmss-padding-len+ (* 2 +xmss-n+))))
             (bitmask (xmss-bytes +xmss-n+))
             (addrbytes (xmss-bytes 32)))
        (xmss-ull-to-bytes buf 0 +xmss-padding-len+ +xmss-pad-f+)
        (xmss-set-key-and-mask addr 0)
        (xmss-addr-to-bytes addr addrbytes 0)
        (replace buf (xmss-prf pub-seed addrbytes) :start1 +xmss-padding-len+)
        (xmss-set-key-and-mask addr 1)
        (xmss-addr-to-bytes addr addrbytes 0)
        (replace bitmask (xmss-prf pub-seed addrbytes))
        (dotimes (i +xmss-n+)
          (setf (aref buf (+ +xmss-padding-len+ +xmss-n+ i))
                (logxor (aref in i) (aref bitmask i))))
        (xmss-sha256-octets buf))))
(defun xmss-thash-h (pub-seed addr in) (xmss-thash pub-seed addr in t))
(defun xmss-thash-f (pub-seed addr in) (xmss-thash pub-seed addr in nil))

(defun xmss-hash-message (r root idx msg)
  (let* ((prefix-len (+ +xmss-padding-len+ (* 3 +xmss-n+)))
         (buf (xmss-bytes (+ prefix-len (length msg)))))
    (xmss-ull-to-bytes buf 0 +xmss-padding-len+ +xmss-pad-hash+)
    (replace buf r :start1 +xmss-padding-len+)
    (replace buf root :start1 (+ +xmss-padding-len+ +xmss-n+))
    (xmss-ull-to-bytes buf (+ +xmss-padding-len+ (* 2 +xmss-n+)) +xmss-n+ idx)
    (replace buf msg :start1 prefix-len)
    (xmss-sha256-octets buf)))

;; WOTS.
(defun xmss-wots-expand-seed (inseed pub-seed addr out)
  (let ((buf (xmss-bytes (+ +xmss-n+ 32))))
    (replace buf pub-seed :start1 0)
    (xmss-set-hash-addr addr 0)
    (xmss-set-key-and-mask addr 0)
    (dotimes (i +xmss-len+)
      (xmss-set-chain-addr addr i)
      (xmss-addr-to-bytes addr buf +xmss-n+)
      (let ((outseed (xmss-prf-keygen inseed buf)))
        (replace out outseed :start1 (* i +xmss-n+))))))
(defun xmss-gen-chain (buf start steps pub-seed addr)
  (loop for i from start below (min (+ start steps) +xmss-w+)
        do (xmss-set-hash-addr addr i)
           (let ((new (xmss-thash-f pub-seed addr buf)))
             (replace buf new))))

(defun xmss-base-w (output out-len input)
  (let ((in 0) (out 0) (total 0) (bits 0) (consumed 0))
    (loop while (< consumed out-len)
          do (when (= bits 0)
               (setf total (aref input in))
               (incf in)
               (setf bits 8))
             (decf bits +xmss-logw+)
             (setf (aref output out)
                   (logand (ash total (- bits)) (1- +xmss-w+)))
             (incf out)
             (incf consumed))))

(defun xmss-chain-lengths (lengths msg)
  (xmss-base-w lengths +xmss-len1+ msg)
  (let ((csum 0))
    (dotimes (i +xmss-len1+)
      (incf csum (- (1- +xmss-w+) (aref lengths i))))
    (let* ((shift (- 8 (mod (* +xmss-len2+ +xmss-logw+) 8)))
           (csum (ash csum shift))
           (nbytes (ceiling (* +xmss-len2+ +xmss-logw+) 8))
           (buf (xmss-bytes nbytes))
           (tmp (make-array +xmss-len2+ :element-type 'integer)))
      (xmss-ull-to-bytes buf 0 nbytes csum)
      (xmss-base-w tmp +xmss-len2+ buf)
      (dotimes (i +xmss-len2+)
        (setf (aref lengths (+ +xmss-len1+ i)) (aref tmp i))))))

(defun xmss-wots-pkgen (pk seed pub-seed addr)
  (xmss-wots-expand-seed seed pub-seed addr pk)
  (dotimes (i +xmss-len+)
    (xmss-set-chain-addr addr i)
    (xmss-gen-chain (make-array +xmss-n+ :element-type '(unsigned-byte 8)
                                :displaced-to pk
                                :displaced-index-offset (* i +xmss-n+))
                    0 (1- +xmss-w+) pub-seed addr)))

(defun xmss-wots-sign (sig msg seed pub-seed addr)
  (let ((lengths (make-array +xmss-len+ :element-type 'integer)))
    (xmss-chain-lengths lengths msg)
    (xmss-wots-expand-seed seed pub-seed addr sig)
    (dotimes (i +xmss-len+)
      (xmss-set-chain-addr addr i)
      (xmss-gen-chain (make-array +xmss-n+ :element-type '(unsigned-byte 8)
                                  :displaced-to sig
                                  :displaced-index-offset (* i +xmss-n+))
                      0 (aref lengths i) pub-seed addr))))

(defun xmss-wots-pk-from-sig (pk sig msg pub-seed addr)
  (let ((lengths (make-array +xmss-len+ :element-type 'integer)))
    (xmss-chain-lengths lengths msg)
    (dotimes (i +xmss-len+)
      (xmss-set-chain-addr addr i)
      (let ((out (make-array +xmss-n+ :element-type '(unsigned-byte 8)
                              :displaced-to pk
                              :displaced-index-offset (* i +xmss-n+)))
            (in (make-array +xmss-n+ :element-type '(unsigned-byte 8)
                              :displaced-to sig
                              :displaced-index-offset (* i +xmss-n+))))
        (replace out in)
        (xmss-gen-chain out
                        (aref lengths i)
                        (- (1- +xmss-w+) (aref lengths i))
                        pub-seed addr))))) 

;; L-tree.
(defun xmss-l-tree (leaf wots-pk pub-seed addr)
  (let* ((pk (copy-seq wots-pk))
         (l +xmss-len+)
         (height 0))
    (xmss-set-tree-height addr height)
    (loop while (> l 1)
          do (let ((parents (ash l -1)))
               (dotimes (i parents)
                 (xmss-set-tree-index addr i)
                 (let* ((start (* (* i 2) +xmss-n+))
                        (end (* (+ (* i 2) 2) +xmss-n+))
                        (in (subseq pk start end))
                        (out (xmss-thash-h pub-seed addr in)))
                   (replace pk out :start1 (* i +xmss-n+))))
               (when (oddp l)
                 (replace pk pk :start1 (* parents +xmss-n+)
                          :start2 (* (1- l) +xmss-n+)
                          :end2 (+ (* (1- l) +xmss-n+) +xmss-n+))
                 (setf parents (1+ parents)))
               (setf l parents)
               (incf height)
               (xmss-set-tree-height addr height)))
    (replace leaf (subseq pk 0 +xmss-n+))))


(defun xmss-gen-leaf-wots (leaf sk-seed pub-seed ltree-addr ots-addr)
  (let ((wpk (xmss-bytes +xmss-wots-sig-bytes+)))
    (xmss-wots-pkgen wpk sk-seed pub-seed ots-addr)
    (xmss-l-tree leaf wpk pub-seed ltree-addr)))

;; Treehash.
(defun xmss-treehash (root auth-path sk-seed pub-seed leaf-idx subtree-addr)
  (let* ((n +xmss-n+)
         (stack (xmss-bytes (* (1+ +xmss-tree-height+) n)))
         (heights (make-array (1+ +xmss-tree-height+) :element-type 'integer :initial-element 0))
         (offset 0)
         (ots-addr (xmss-alloc-addr))
         (ltree-addr (xmss-alloc-addr))
         (node-addr (xmss-alloc-addr)))
    (xmss-copy-subtree-addr ots-addr subtree-addr)
    (xmss-copy-subtree-addr ltree-addr subtree-addr)
    (xmss-copy-subtree-addr node-addr subtree-addr)
    (xmss-set-type ots-addr 0)
    (xmss-set-type ltree-addr 1)
    (xmss-set-type node-addr 2)
    (dotimes (idx (ash 1 +xmss-tree-height+))
      (let ((lt (xmss-alloc-addr)) (ot (xmss-alloc-addr)))
        (xmss-copy-subtree-addr lt ltree-addr)
        (xmss-copy-subtree-addr ot ots-addr)
        (xmss-set-type lt 1)
        (xmss-set-type ot 0)
        (xmss-set-ltree-addr lt idx)
        (xmss-set-ots-addr ot idx)
        (xmss-gen-leaf-wots (xmss-slice stack (* offset n) n)
                              sk-seed pub-seed lt ot))
      (incf offset)
      (setf (aref heights (1- offset)) 0)
      (when (= (logxor leaf-idx 1) idx)
        (replace auth-path (subseq stack (* (- offset 1) n) (* offset n)) :start1 0))
      (loop while (and (>= offset 2)
                      (= (aref heights (1- offset)) (aref heights (- offset 2))))
            do (let* ((h (aref heights (1- offset)))
                       (tree-idx (ash idx (- (+ h 1)))))
               (xmss-set-tree-height node-addr h)
               (xmss-set-tree-index node-addr tree-idx)
               (let ((new (xmss-thash-h pub-seed node-addr
                                (subseq stack (* (- offset 2) n) (* offset n)))))
                 (replace stack new :start1 (* (- offset 2) n)))
               (decf offset)
               (incf (aref heights (1- offset)))
               (when (= (logxor (ash leaf-idx (- (aref heights (1- offset)))) 1)
                        tree-idx)
                 (let ((h2 (aref heights (1- offset))))
                   (replace auth-path
                           (subseq stack (* (1- offset) n) (* offset n))
                           :start1 (* h2 n)))))))
    (replace root (subseq stack 0 n)))
  (values))

;; Compute root from leaf + auth path.
(defun xmss-compute-root (leaf leafidx auth-path pub-seed addr nbits)
  (declare (ignore nbits))
  (let* ((n +xmss-n+)
         (buf (xmss-bytes (* 2 n)))
         (root (xmss-bytes n))
         (auth auth-path))
    (if (oddp leafidx)
        (progn (replace buf leaf :start1 n) (replace buf auth :start1 0 :end1 n))
        (progn (replace buf leaf :start1 0) (replace buf auth :start1 n :end1 (* 2 n))))
    (setf auth (subseq auth n))
    (dotimes (i (1- +xmss-tree-height+))
        (xmss-set-tree-height addr i)
        (setf leafidx (ash leafidx -1))
        (xmss-set-tree-index addr leafidx)
        (if (oddp leafidx)
            (progn
              (let ((out (xmss-thash-h pub-seed addr buf)))
                (replace buf out :start1 n))
              (replace buf auth :start1 0 :end1 n))
            (progn
              (let ((out (xmss-thash-h pub-seed addr buf)))
                (replace buf out :start1 0))
              (replace buf auth :start1 n :end1 (* 2 n))))
        (setf auth (subseq auth n)))
      (xmss-set-tree-height addr (1- +xmss-tree-height+))
      (setf leafidx (ash leafidx -1))
      (xmss-set-tree-index addr leafidx)
      (let ((out (xmss-thash-h pub-seed addr buf)))
        (replace root out))
    root))

;; Seed keypair.
(defun xmss-mt-core-seed-keypair (pk sk seed)
  (let* ((n +xmss-n+)
         (index-bytes +xmss-index-bytes+)
         (skptr index-bytes))
    (dotimes (i index-bytes) (setf (aref sk i) 0))
    (replace sk seed :start1 skptr :end1 (+ skptr (* 2 n)))
    (replace sk (subseq seed (* 2 n) (* 3 n)) :start1 (+ skptr (* 3 n)))
    (replace pk (subseq sk (+ skptr (* 3 n)) (+ skptr (* 4 n))) :start1 n)
    (let ((auth (xmss-bytes (* +xmss-tree-height+ n)))
          (top-addr (xmss-alloc-addr)))
      (xmss-set-layer-addr top-addr (1- +xmss-d+))
      (xmss-treehash pk auth (subseq sk skptr (+ skptr n)) (subseq pk n (* 2 n)) 0 top-addr)
      (replace sk pk :start1 (+ skptr (* 2 n)) :end1 (+ skptr (* 3 n)))))
  (values pk sk))

(defun xmss-keypair-from-coins (seed)
  (let ((pk (xmss-bytes +xmss-pk-bytes+))
        (sk (xmss-bytes +xmss-sk-bytes+)))
    (xmss-mt-core-seed-keypair pk sk seed)
    (values pk sk)))

(defun xmss-key-exhausted (sk)
  "Return true when an XMSS secret key has no remaining one-time signatures."
  (>= (xmss-bytes-to-ull sk 0 +xmss-index-bytes+)
      (ash 1 +xmss-full-height+)))

;; Core sign.
(defun xmss-core-sign (sk msg)
  (let* ((n +xmss-n+)
         (index-bytes +xmss-index-bytes+)
         (tree-h +xmss-tree-height+)
         (layers +xmss-d+)
         (sigbytes +xmss-sig-bytes+)
         (mlen (length msg))
         (sm (xmss-bytes (+ sigbytes mlen)))
         (idx (xmss-bytes-to-ull sk 0 index-bytes))
         (sk-seed (subseq sk index-bytes (+ index-bytes n)))
         (sk-prf (subseq sk (+ index-bytes n) (+ index-bytes (* 2 n))))
         (pub-root (subseq sk (+ index-bytes (* 2 n)) (+ index-bytes (* 3 n))))
         (pub-seed (subseq sk (+ index-bytes (* 3 n)) (+ index-bytes (* 4 n))))
         (root (xmss-bytes n)))
    (when (xmss-key-exhausted sk)
      (error 'stateful-key-exhausted
             :kind :xmss-sha2-10-256
             :index idx
             :limit (ash 1 +xmss-full-height+)))
    (replace sm msg :start1 sigbytes)
    (let ((idx-bytes (xmss-bytes index-bytes)))
      (xmss-ull-to-bytes idx-bytes 0 index-bytes idx)
      (replace sm idx-bytes :start1 0))
    (xmss-ull-to-bytes sk 0 index-bytes (1+ idx))
    (let* ((idx32 (xmss-bytes 32)))
      (xmss-ull-to-bytes idx32 0 32 idx)
      (let ((r (xmss-prf sk-prf idx32)))
        (replace sm r :start1 index-bytes)))
    (let ((mhash (xmss-hash-message (subseq sm index-bytes (+ index-bytes n)) pub-root idx msg)))
      (replace root mhash))
    (let ((sm-offset (+ index-bytes n))
          (idx-cur idx))
      (dotimes (i layers)
        (let ((idx-leaf (logand idx-cur (1- (ash 1 tree-h)))))
          (setf idx-cur (ash idx-cur (- tree-h)))
          (let ((ots-addr (xmss-alloc-addr)))
            (xmss-set-type ots-addr 0)
            (xmss-set-layer-addr ots-addr i)
            (xmss-set-tree-addr ots-addr idx-cur)
            (xmss-set-ots-addr ots-addr idx-leaf)
            (xmss-wots-sign (xmss-slice sm sm-offset +xmss-wots-sig-bytes+)
                            root sk-seed pub-seed ots-addr)
            (incf sm-offset +xmss-wots-sig-bytes+)
            (let ((auth (xmss-slice sm sm-offset (* tree-h n)))
                  (addr (xmss-alloc-addr)))
              (xmss-copy-subtree-addr addr ots-addr)
              (xmss-treehash root auth sk-seed pub-seed idx-leaf addr)
              (incf sm-offset (* tree-h n))))))
    (subseq sm 0 sigbytes)))

)
;; Core sign open.
(defun xmss-core-sign-open (pk sm)
  (let* ((n +xmss-n+)
         (index-bytes +xmss-index-bytes+)
         (sigbytes +xmss-sig-bytes+)
         (pub-root (subseq pk 0 n))
         (pub-seed (subseq pk n (* 2 n)))
         (idx (xmss-bytes-to-ull sm 0 index-bytes))
         (root (xmss-bytes n))
         (sm-offset (+ index-bytes n)))
    (let ((r (subseq sm index-bytes (+ index-bytes n)))
          (m (subseq sm sigbytes)))
      (replace root (xmss-hash-message r pub-root idx m)))
    (let ((idx-cur idx)
          (wots-pk (xmss-bytes +xmss-wots-sig-bytes+))
          (leaf (xmss-bytes n)))
      (dotimes (i +xmss-d+)
        (let ((idx-leaf (logand idx-cur (1- (ash 1 +xmss-tree-height+)))))
          (setf idx-cur (ash idx-cur (- +xmss-tree-height+)))
          (let ((ots (xmss-alloc-addr))
                (lt (xmss-alloc-addr))
                (node (xmss-alloc-addr)))
            (xmss-set-type ots 0)
            (xmss-set-type lt 1)
            (xmss-set-type node 2)
            (xmss-set-layer-addr ots i)
            (xmss-set-layer-addr lt i)
            (xmss-set-layer-addr node i)
            (xmss-set-tree-addr ots idx-cur)
            (xmss-set-tree-addr lt idx-cur)
            (xmss-set-tree-addr node idx-cur)
            (xmss-set-ots-addr ots idx-leaf)
            (xmss-set-ltree-addr lt idx-leaf)
            (xmss-wots-pk-from-sig wots-pk (subseq sm sm-offset (+ sm-offset +xmss-wots-sig-bytes+))
                                   root pub-seed ots)
            (incf sm-offset +xmss-wots-sig-bytes+)
            (xmss-l-tree leaf wots-pk pub-seed lt)
            (let ((auth (subseq sm sm-offset (+ sm-offset (* +xmss-tree-height+ n)))))
              (setf root (xmss-compute-root leaf idx-leaf auth pub-seed node (1- +xmss-tree-height+)))) ; returns new array
            (incf sm-offset (* +xmss-tree-height+ n))))))
    (if (equalp root pub-root) 0 -1)))

;; Key classes / API.
(defclass xmss-public-key ()
  ((kind :initarg :kind :reader xmss-key-kind-pub)
   (bytes :initarg :bytes :reader xmss-key-bytes-pub)))
(defclass xmss-private-key ()
  ((kind :initarg :kind :reader xmss-key-kind-priv)
   (bytes :initarg :bytes :accessor xmss-key-bytes-priv)))

(defclass xmss-sha256-h10-public-key (xmss-public-key) ())
(defclass xmss-sha256-h10-private-key (xmss-private-key) ())

(defun xmss-check-bytes (bytes len kind)
  (unless (and (typep bytes '(simple-array (unsigned-byte 8) (*)))
               (= (length bytes) len))
    (error 'missing-key-parameter :kind kind :parameter 'bytes :description "XMSS key bytes"))
  (copy-seq bytes))

(defmacro xmss-define-constructors (kind public-class private-class)
  `(progn
     (defmethod make-public-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (make-instance ',public-class :kind ,kind
                      :bytes (xmss-check-bytes bytes +xmss-pk-bytes+ ,kind)))
     (defmethod make-private-key ((kind (eql ,kind)) &key bytes &allow-other-keys)
       (make-instance ',private-class :kind ,kind
                      :bytes (xmss-check-bytes bytes +xmss-sk-bytes+ ,kind)))
     (defmethod generate-key-pair ((kind (eql ,kind)) &key &allow-other-keys)
       (multiple-value-bind (pk sk)
           (xmss-keypair-from-coins (random-data (* 3 +xmss-n+)))
         (values (make-instance ',private-class :kind ,kind :bytes sk)
                 (make-instance ',public-class :kind ,kind :bytes pk))))))

(xmss-define-constructors :xmss-sha256-h10 xmss-sha256-h10-public-key xmss-sha256-h10-private-key)
(xmss-define-constructors :xmss-sha2-10-256 xmss-sha256-h10-public-key xmss-sha256-h10-private-key)

(defmethod destructure-public-key ((public-key xmss-public-key))
  (list :bytes (copy-seq (xmss-key-bytes-pub public-key))))
(defmethod destructure-private-key ((private-key xmss-private-key))
  (list :bytes (copy-seq (xmss-key-bytes-priv private-key))))

(defun xmss-sign-bytes (sk-bytes msg)
  (xmss-core-sign sk-bytes msg))
(defun xmss-verify-bytes (pk-bytes msg sig)
  (let ((sm (concatenate '(vector (unsigned-byte 8)) sig msg)))
    (zerop (xmss-core-sign-open pk-bytes sm))))

(defmethod sign-message ((private-key xmss-private-key) message &key &allow-other-keys)
  (let* ((msg (copy-seq message))
         (sk (xmss-key-bytes-priv private-key))
         (sig (xmss-core-sign sk msg)))
    (setf (xmss-key-bytes-priv private-key) (copy-seq sk))
    sig))

(defmethod verify-signature ((public-key xmss-public-key) message signature &key &allow-other-keys)
  (let ((pk (xmss-key-bytes-pub public-key)))
    (xmss-verify-bytes pk (copy-seq message) (copy-seq signature))))

;; Test helper function.
(defun xmss-test (file kind name pk-bytes sk-bytes sig msg)
  (declare (ignore file))
  (let ((pk (make-public-key kind :bytes pk-bytes))
        (sk (make-private-key kind :bytes sk-bytes)))
    (unless (verify-signature pk msg sig)
      (error "XMSS verification failed for ~A" name))
    (let ((sig2 (sign-message sk msg)))
      (unless (and (= (length sig2) (length sig))
                   (verify-signature pk msg sig2))
        (error "XMSS roundtrip failed for ~A" name)))
    (let ((bad (copy-seq sig)))
      (setf (aref bad 100) (logxor (aref bad 100) 1))
      (when (verify-signature pk msg bad)
        (error "XMSS tampered signature accepted for ~A" name)))))
