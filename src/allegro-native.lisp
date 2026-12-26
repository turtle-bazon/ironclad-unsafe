;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; allegro-native.lisp -- optional native primitives for Allegro CL
;;;;
;;;; Nothing here is required.  On Allegro CL we try to load system
;;;; cryptographic libraries and expose a few block-level primitives that
;;;; the digest implementations can use.  If a library is missing or does
;;;; not have the expected entry points, the digest code takes its existing
;;;; pure-Lisp path.  The load is intentionally done at compile time as well
;;;; as at load time so that calls in a FASL compiled with the libraries
;;;; present are direct foreign calls rather than generic dynamic ones.

(in-package :crypto-unsafe)

#+allegro
(progn
  (defvar *allegro-native-sha2-p* nil
    "True when the optional native SHA-256/SHA-512 block primitives are usable.")
  (defvar *allegro-native-keccak-p* nil
    "True when the optional native Keccak-f[1600] permutation is usable.")
  (defvar *allegro-native-shake256-p* nil
    "True when the optional native single-call SHAKE256 operation is usable.")
  (defvar *allegro-native-nettle-sha256-p* nil
    "True when Nettle's SHA-256 context layout matches our seeded state.")
  (defvar *allegro-native-libcrypto-loaded* nil)
  (defvar *allegro-native-libnettle-loaded* nil)
  (declaim (type boolean *allegro-native-sha2-p*
                   *allegro-native-keccak-p*
                   *allegro-native-shake256-p*
                   *allegro-native-nettle-sha256-p*
                   *allegro-native-libcrypto-loaded*
                   *allegro-native-libnettle-loaded*))

  (eval-when (:compile-toplevel :load-toplevel :execute)
    (defun allegro-native-load-first (names)
      (loop for name in names
            for handle = (handler-bind ((warning #'muffle-warning))
                           (handler-case
                               (excl::load-foreign-file name t nil nil)
                             (error () nil)))
            when handle
              do (return handle)))

    (defun allegro-native-libcrypto-names ()
      '("libcrypto.so.3"
        "libcrypto.so.1.1"
        "libcrypto.so"
        "libcrypto.3.dylib"
        "libcrypto.dylib"
        "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
        "/lib/x86_64-linux-gnu/libcrypto.so.3"
        "/usr/lib64/libcrypto.so.3"
        "/usr/lib/libcrypto.so.3"))

    (defun allegro-native-libnettle-names ()
      '("libnettle.so.8"
        "libnettle.so.7"
        "libnettle.so.6"
        "libnettle.so"
        "libnettle.8.dylib"
        "libnettle.dylib"
        "/usr/lib/x86_64-linux-gnu/libnettle.so.8"
        "/lib/x86_64-linux-gnu/libnettle.so.8"
        "/usr/lib64/libnettle.so.8"
        "/usr/lib/libnettle.so.8"))
    )

  (eval-when (:compile-toplevel :load-toplevel :execute)
    (when (allegro-native-load-first (allegro-native-libcrypto-names))
      (ff:def-foreign-call (allegro-c-sha256 "SHA256")
          ((data :unsigned-long) (len :unsigned-long) (md :unsigned-long))
        :returning :unsigned-long :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-sha512 "SHA512")
          ((data :unsigned-long) (len :unsigned-long) (md :unsigned-long))
        :returning :unsigned-long :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-sha256-transform "SHA256_Transform")
          ((ctx :unsigned-long) (data :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-sha512-transform "SHA512_Transform")
          ((ctx :unsigned-long) (data :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (setf *allegro-native-libcrypto-loaded* t))

    (when (allegro-native-load-first (allegro-native-libnettle-names))
      (ff:def-foreign-call (allegro-c-keccak-permute "nettle_sha3_permute")
          ((state :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-memxor "nettle_memxor")
          ((dst :unsigned-long) (src :unsigned-long) (n :unsigned-long))
        :returning :unsigned-long :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-write-le64 "_nettle_write_le64")
          ((length :unsigned-long) (dst :unsigned-long) (src :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-shake256 "nettle_sha3_256_shake")
          ((ctx :unsigned-long) (length :unsigned-long) (dst :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (ff:def-foreign-call (allegro-c-nettle-sha256-digest "nettle_sha256_digest")
          ((ctx :unsigned-long) (length :unsigned-long) (dst :unsigned-long))
        :returning :void :strings-convert nil :call-direct t)
      (setf *allegro-native-libnettle-loaded* t)))

  (declaim (inline allegro-native-array-address))

  (defun allegro-native-array-address (array)
    (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (- (excl::lispval-to-address array) 2))

  (defun allegro-native-sha256-transform (regs block offset)
    "Compress the 64-byte block at BLOCK+OFFSET into REGS (8 little-endian u32)."
    (declare (type (simple-array (unsigned-byte 32) (8)) regs)
             (type (simple-array (unsigned-byte 8) (*)) block)
             (type fixnum offset)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-sha256-transform
     (allegro-native-array-address regs)
     (+ (allegro-native-array-address block) offset))
    (values))

  (defun allegro-native-sha512-transform (regs block offset)
    "Compress the 128-byte block at BLOCK+OFFSET into REGS (8 little-endian u64)."
    (declare (type (simple-array (unsigned-byte 64) (8)) regs)
             (type (simple-array (unsigned-byte 8) (*)) block)
             (type fixnum offset)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-sha512-transform
     (allegro-native-array-address regs)
     (+ (allegro-native-array-address block) offset))
    (values))

  (defun allegro-native-sha256-digest (input start end output output-start)
    "Write SHA-256 of INPUT[START..END) to OUTPUT at OUTPUT-START (32 bytes)."
    (declare (type (simple-array (unsigned-byte 8) (*)) input output)
             (type fixnum start end output-start)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-sha256 (+ (allegro-native-array-address input) start)
                      (- end start)
                      (+ (allegro-native-array-address output) output-start))
    output)

  (defun allegro-native-sha512-digest (input start end output output-start)
    "Write SHA-512 of INPUT[START..END) to OUTPUT at OUTPUT-START (64 bytes)."
    (declare (type (simple-array (unsigned-byte 8) (*)) input output)
             (type fixnum start end output-start)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-sha512 (+ (allegro-native-array-address input) start)
                      (- end start)
                      (+ (allegro-native-array-address output) output-start))
    output)

  (defun allegro-native-keccak-permute (state)
    "Apply Keccak-f[1600] to STATE, a 25-lane (unsigned-byte 64) array."
    (declare (type (simple-array (unsigned-byte 64) (25)) state)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-keccak-permute (allegro-native-array-address state))
    (values))

  (defun allegro-native-keccak-memxor (state state-start input input-start nbytes)
    "XOR NBYTES of INPUT[INPUT-START..] into STATE at byte offset STATE-START."
    (declare (type (simple-array (unsigned-byte 64) (25)) state)
             (type (simple-array (unsigned-byte 8) (*)) input)
             (type fixnum state-start input-start nbytes)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (when (> nbytes 0)
      (allegro-c-memxor (+ (allegro-native-array-address state) state-start)
                        (+ (allegro-native-array-address input) input-start)
                        nbytes))
    (values))

  (defun allegro-native-keccak-extract (state output nbytes)
    "Write NBYTES little-endian bytes of the lanes of STATE to OUTPUT."
    (declare (type (simple-array (unsigned-byte 64) (25)) state)
             (type (simple-array (unsigned-byte 8) (*)) output)
             (type fixnum nbytes)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (when (> nbytes 0)
      (allegro-c-write-le64 nbytes
                            (allegro-native-array-address output)
                            (allegro-native-array-address state)))
    (values))

  (defun allegro-native-memxor (target source source-start length)
    "XOR LENGTH bytes of SOURCE[SOURCE-START..] into TARGET in place."
    (declare (type (simple-array (unsigned-byte 8) (*)) target source)
             (type fixnum source-start length)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (when (> length 0)
      (allegro-c-memxor (allegro-native-array-address target)
                        (+ (allegro-native-array-address source) source-start)
                        length))
    (values))

  (defun allegro-native-shake256-finalize (state output output-length)
    "Pad and permute the Nettle sha3_256 context STATE into OUTPUT.
STATE is a 340-byte octet vector laid out as Nettle's struct
sha3_256: 25 little-endian 64-bit state lanes at offset 0, a
little-endian 32-bit block index at 200, and a 136-byte block at
204.  Nettle's shake operation pads with the SHAKE domain byte,
permutes, extracts OUTPUT-LENGTH bytes and resets the state and
index, leaving only bytes before the old block index untouched."
    (declare (type (simple-array (unsigned-byte 8) (*)) state output)
             (type fixnum output-length)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-shake256 (allegro-native-array-address state)
                        output-length
                        (allegro-native-array-address output))
    (values))

  (defun allegro-native-shake256-finalize-full (state output output-length)
    "Absorb one full 136-byte block already stored in STATE's first
bytes, permute, then pad an empty block, permute again, extract
OUTPUT-LENGTH bytes and reset the context.  Used for messages whose
length is exactly the SHAKE256 rate."
    (declare (type (simple-array (unsigned-byte 8) (*)) state output)
             (type fixnum output-length)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-keccak-permute (allegro-native-array-address state))
    (allegro-c-shake256 (allegro-native-array-address state)
                        output-length
                        (allegro-native-array-address output))
    (values))

  (defun allegro-native-nettle-sha256-digest (ctx outlen out)
    "Finish the Nettle sha256 context CTX into the first OUTLEN bytes of OUT.
CTX must be a 512-byte octet vector laid out as Nettle's struct sha256_ctx:
31-byte state words at 0..31, block count at 32..39, buffered byte count
at 40..43, and the 64-byte block at 44..107.  It is mutated in place."
    (declare (type (simple-array (unsigned-byte 8) (*)) ctx out)
             (type fixnum outlen)
             (optimize (speed 3) (safety 0) (space 0) (debug 0)))
    (allegro-c-nettle-sha256-digest
     (allegro-native-array-address ctx)
     outlen
     (allegro-native-array-address out))
    out)

  (eval-when (:load-toplevel :execute)
    (defun allegro-native-sha2-selftest ()
      (when *allegro-native-libcrypto-loaded*
        (handler-case
            (let ((msg (make-array 3 :element-type '(unsigned-byte 8)
                                    :initial-contents '(97 98 99)))
                  (out (make-array 64 :element-type '(unsigned-byte 8)
                                    :initial-element 0))
                  (regs32 (make-array 8 :element-type '(unsigned-byte 32)
                                       :initial-element 0))
                  (regs64 (make-array 8 :element-type '(unsigned-byte 64)
                                       :initial-element 0))
                  (block (make-array 128 :element-type '(unsigned-byte 8)
                                      :initial-element 0)))
              ;; One-shot SHA-256("abc")
              (allegro-c-sha256 (allegro-native-array-address msg) 3
                                (allegro-native-array-address out))
              (let ((expected #(186 120 22 191 143 1 207 234
                                65 65 64 222 93 174 34 35
                                176 3 97 163 150 23 122 156
                                180 16 255 97 242 0 21 173)))
                (unless (loop for i below 32
                              always (= (aref out i) (aref expected i)))
                  (error "SHA-256 self-test mismatch")))
              ;; Raw SHA-256 compression of bytes 0..63 from the IV.
              (replace regs32 #(#x6a09e667 #xbb67ae85 #x3c6ef372 #xa54ff53a
                                #x510e527f #x9b05688c #x1f83d9ab #x5be0cd19))
              (dotimes (i 64) (setf (aref block i) i))
              (allegro-c-sha256-transform
               (allegro-native-array-address regs32)
               (allegro-native-array-address block))
              (unless (and (= (aref regs32 0) #xfc99a2df)
                           (= (aref regs32 1) #x88f42a7a))
                (error "SHA-256 transform self-test mismatch"))
              ;; One-shot SHA-512("abc")
              (allegro-c-sha512 (allegro-native-array-address msg) 3
                                (allegro-native-array-address out))
              (let ((expected #(221 175 53 161 147 97 122 186
                                204 65 115 73 174 32 65 49
                                18 230 250 78 137 169 126 162
                                10 158 238 230 75 85 211 154
                                33 146 153 42 39 79 193 168
                                54 186 60 35 163 254 235 189
                                69 77 68 35 100 60 232 14
                                42 154 201 79 165 76 164 159)))
                (unless (loop for i below 64
                              always (= (aref out i) (aref expected i)))
                  (error "SHA-512 self-test mismatch")))
              ;; Raw SHA-512 compression of bytes 0..127 from the IV.
              (replace regs64 #(#x6a09e667f3bcc908 #xbb67ae8584caa73b
                                #x3c6ef372fe94f82b #xa54ff53a5f1d36f1
                                #x510e527fade682d1 #x9b05688c2b3e6c1f
                                #x1f83d9abfb41bd6b #x5be0cd19137e2179))
              (dotimes (i 128) (setf (aref block i) i))
              (allegro-c-sha512-transform
               (allegro-native-array-address regs64)
               (allegro-native-array-address block))
              (unless (and (= (aref regs64 0) #x8e03953cd57cd687)
                           (= (aref regs64 1) #x9321270afa70c582))
                (error "SHA-512 transform self-test mismatch"))
              (setf *allegro-native-sha2-p* t))
          (error ()
            (setf *allegro-native-sha2-p* nil)))))

    (defun allegro-native-keccak-selftest ()
      (when *allegro-native-libnettle-loaded*
        (handler-case
            (let ((state (make-array 25 :element-type '(unsigned-byte 64)
                                        :initial-element 0))
                  (out (make-array 16 :element-type '(unsigned-byte 8)
                                       :initial-element 0))
                  (input (make-array 8 :element-type '(unsigned-byte 8)
                                       :initial-contents '(1 2 3 4 5 6 7 8)))
                  (expected-permuted #(21 129 237 82 82 176 116 131
                                       0 148 86 182 118 166 247 29)))
              ;; Lane i = i.
              (dotimes (i 25)
                (setf (aref state i) i))
              (allegro-c-keccak-permute (allegro-native-array-address state))
              (allegro-c-write-le64 16
                                    (allegro-native-array-address out)
                                    (allegro-native-array-address state))
              (unless (loop for i below 16
                            always (= (aref out i) (aref expected-permuted i)))
                (error "Keccak permutation/extract self-test mismatch"))
              ;; memxor check on the first eight bytes.
              (allegro-c-memxor (allegro-native-array-address state)
                                (allegro-native-array-address input) 8)
              (unless (= (aref state 0)
                         (logxor #x8374B05252ED8115 #x0807060504030201))
                (error "memxor self-test mismatch"))
              (allegro-c-write-le64 7
                                    (allegro-native-array-address out)
                                    (allegro-native-array-address state))
              (let ((lane (logxor #x8374B05252ED8115 #x0807060504030201)))
                (unless (loop for i below 7
                              always (= (aref out i)
                                        (ldb (byte 8 (* 8 i)) lane)))
                  (error "partial extract self-test mismatch")))
              (setf *allegro-native-keccak-p* t))
          (error ()
            (setf *allegro-native-keccak-p* nil)))))

    (defun allegro-native-nettle-sha256-selftest ()
      (when (and *allegro-native-libnettle-loaded*
                 (fboundp 'allegro-c-nettle-sha256-digest))
        (handler-case
            (let ((ctx (make-array 108 :element-type '(unsigned-byte 8)
                                       :initial-element 0))
                  (out (make-array 32 :element-type '(unsigned-byte 8)
                                      :initial-element 0))
                  (block (make-array 64 :element-type '(unsigned-byte 8)
                                       :initial-element 0))
                  (regs32 (make-array 8 :element-type '(unsigned-byte 32)
                                        :initial-element 0)))
              (unless (zerop (logand (allegro-native-array-address ctx) 7))
                (error "unaligned Nettle context"))
              (unless *allegro-native-sha2-p*
                (error "SHA-256 transform unavailable for Nettle layout test"))
              ;; State after compressing the 64-byte block 0..63 from IV.
              (replace regs32 #(#x6a09e667 #xbb67ae85 #x3c6ef372 #xa54ff53a
                                #x510e527f #x9b05688c #x1f83d9ab #x5be0cd19))
              (dotimes (i 64) (setf (aref block i) i))
              (allegro-c-sha256-transform
               (allegro-native-array-address regs32)
               (allegro-native-array-address block))
              (loop for i from 0 below 8
                    for base = (* i 4)
                    for r of-type (unsigned-byte 32) = (aref regs32 i)
                    do (setf (aref ctx base) (ldb (byte 8 0) r)
                             (aref ctx (+ base 1)) (ldb (byte 8 8) r)
                             (aref ctx (+ base 2)) (ldb (byte 8 16) r)
                             (aref ctx (+ base 3)) (ldb (byte 8 24) r)))
              (setf (aref ctx 32) 1          ; one completed block
                    (aref ctx 40) 3)         ; three bytes buffered
              (setf (aref ctx 44) 97 (aref ctx 45) 98 (aref ctx 46) 99)
              (allegro-c-nettle-sha256-digest
               (allegro-native-array-address ctx) 32
               (allegro-native-array-address out))
              ;; SHA-256(bytes 0..63 || "abc").
              (let ((expected #(235 28 147 69 195 76 138 73
                                17 208 0 109 241 142 106 180
                                49 203 151 81 164 153 33 151
                                127 220 0 162 78 202 255 183)))
                (unless (loop for i below 32
                              always (= (aref out i) (aref expected i)))
                  (error "Nettle SHA-256 layout self-test mismatch"))
                (setf *allegro-native-nettle-sha256-p* t)))
          (error ()
            (setf *allegro-native-nettle-sha256-p* nil)))))

    (allegro-native-sha2-selftest)
    (allegro-native-keccak-selftest)
    (allegro-native-nettle-sha256-selftest)

    (defun allegro-native-shake256-selftest ()
      (when (and *allegro-native-libnettle-loaded*
                 (zerop (mod (allegro-native-array-address
                              (make-array 340 :element-type '(unsigned-byte 8)))
                             8)))
        (handler-case
            (let ((work (make-array 340 :element-type '(unsigned-byte 8)
                                      :initial-element 0))
                  (out (make-array 16 :element-type '(unsigned-byte 8)
                                     :initial-element 0))
                  (msg (make-array 3 :element-type '(unsigned-byte 8)
                                    :initial-contents '(97 98 99)))
                  (expected #(72 51 102 96 19 96 168 119
                              28 104 99 8 12 196 17 77)))
              (replace work msg :start1 204)
              (setf (aref work 200) 3)
              (allegro-native-shake256-finalize work out 16)
              (unless (loop for i below 16
                            always (= (aref out i) (aref expected i)))
                (error "SHAKE256 self-test mismatch"))
              ;; The call must have reset state and index, and the next
              ;; message must fit even when shorter than the previous one.
              (unless (and (zerop (aref work 0))
                           (zerop (aref work 200)))
                (error "SHAKE256 context was not reset"))
              (setf (aref work 204) 120)
              (setf (aref work 200) 1)
              (allegro-native-shake256-finalize work out 16)
              ;; SHAKE256("x"), first 16 bytes.
              (let ((expected-x #(200 81 18 26 190 128 149 151
                                  60 155 220 27 68 96 137 243)))
                (unless (loop for i below 16
                              always (= (aref out i) (aref expected-x i)))
                  (error "SHAKE256 reuse self-test mismatch")))
              ;; One full 136-byte block followed by the pad block.
              (dotimes (i 136) (setf (aref work i) i))
              (setf (aref work 200) 0)
              (allegro-native-shake256-finalize-full work out 16)
              (let ((expected-136 #(183 255 64 115 179 245 168 234
                                    189 110 23 112 92 167 246 118)))
                (unless (loop for i below 16
                              always (= (aref out i) (aref expected-136 i)))
                  (error "SHAKE256 full-block self-test mismatch")))
              (setf *allegro-native-shake256-p* t))
          (error ()
            (setf *allegro-native-shake256-p* nil)))))

    (allegro-native-shake256-selftest)))
