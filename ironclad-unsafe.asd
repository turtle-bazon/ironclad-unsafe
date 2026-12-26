;;;; -*- mode: lisp; indent-tabs-mode: nil -*-

(cl:defpackage #:ironclad-unsafe-system
  (:use :cl :asdf))

(cl:in-package #:ironclad-unsafe-system)

(defclass ironclad-unsafe-source-file (cl-source-file) ())

(defclass ironclad-unsafe-system (system)
  ()
  (:default-initargs
   :version "0.61"
   :author "Nathan Froyd <froydnj@gmail.com>"
   :maintainer "Guillaume LE VAILLANT <glv@posteo.net>"
   :description "A cryptographic toolkit written in pure Common Lisp"
   :license "BSD 3-Clause"
   :default-component-class 'ironclad-unsafe-source-file))

(defmacro define-ironclad-unsafe-subsystems (aggregate-system kind path &body components)
  (let ((subsystems (loop for spec in (mapcar #'uiop:ensure-list components)
                          collect (format nil "ironclad-unsafe/~a/~a" kind (first spec)))))
    `(progn
       ,@(loop for (component . options) in (mapcar #'uiop:ensure-list components)
               for subsystem in subsystems
               collect `(defsystem ,subsystem
                          :class ironclad-unsafe-system
                          :description ,(format nil "Ironclad ~a: ~a" kind component)
                          :depends-on ,(cons "ironclad-unsafe/core" (getf options :depends-on))
                          :pathname ,path
                          :serial t
                          :components ,(or (getf options :components)
                                           `((:file ,component)))))
       (defsystem ,aggregate-system
         :class ironclad-unsafe-system
         :depends-on ("ironclad-unsafe/core" ,@subsystems)))))

(defsystem "ironclad-unsafe/core"
  :class ironclad-unsafe-system
  ;; Implementation-specific support is declared with (:feature ...) instead
  ;; of #+ reader conditionals: dist metadata (Quicklisp's systems.txt) is
  ;; generated from :depends-on under a single build Lisp, and a plain
  ;; #+sbcl string would be recorded as an unconditional dependency that
  ;; CCL (or any other implementation) cannot satisfy.
  :depends-on ((:feature :sbcl "sb-rotate-byte")
               (:feature :sbcl "sb-posix")
               ;; CPU feature detection, re-probed at image startup; the
               ;; assembly paths are gated on it (src/opt/sbcl/cpu-features).
               (:feature :sbcl "sb-cpu-features")
               ;; BORDEAUX-THREADS signals an error at system-definition
               ;; time on an implementation it does not support (CLISP
               ;; without MT, for instance).  Depend on it only where it
               ;; can load; the OS PRNG then runs without a lock.
               #+(or armedbear
                     (and allegro multiprocessing)
                     (and clasp threads)
                     (and clisp mt)
                     (and openmcl openmcl-native-threads)
                     (and cmu mp)
                     corman
                     (and ecl threads)
                     genera
                     mezzano
                     mkcl
                     lispworks
                     (and digitool ccl-5.1)
                     (and sbcl sb-thread)
                     scl)
               "bordeaux-threads")
  :serial t
  :components ((:static-file "LICENSE")
               (:static-file "NEWS")
               (:static-file "README.org")
               (:static-file "TODO")
               (:module "doc"
                :components ((:html-file "ironclad-unsafe")))
               (:module "src"
                :serial t
                :components ((:file "package")
                             (:file "conditions")
                             (:file "generic")
                             (:file "macro-utils")
                             (:file "util")
                             (:module "opt"
                              :serial t
                              :components ((:module "ccl"
                                            :if-feature :ccl
                                            :components ((:file "x86oid-vm")))
                                           (:module "ecl"
                                            :if-feature :ecl
                                            :components ((:file "c-functions")))
                                           (:module "sbcl"
                                            :if-feature :sbcl
                                            :serial t
                                            :components ((:file "fndb")
                                                         (:file "x86oid-vm")
                                                         (:file "ed25519-comb")
                                                         (:file "cpu-features")))))
                             (:file "common")
                             (:file "allegro-native")
                             (:module "ciphers"
                              :serial t
                              :components ((:file "cipher")
                                           (:file "padding")
                                           (:file "make-cipher")
                                           (:file "modes")))
                             (:module "digests"
                              :serial t
                              :components ((:file "digest")))
                             (:module "macs"
                              :serial t
                              :components ((:file "mac")))
                             (:module "prng"
                              :serial t
                              :components ((:file "prng")
                                           (:file "os-prng")))
                             (:file "math")
                             #+(or lispworks sbcl openmcl cmu allegro abcl ecl clisp)
                             (:file "octet-stream")
                             (:module "aead"
                              :serial t
                              :components ((:file "aead")))
                             (:module "kdf"
                              :serial t
                              :components ((:file "kdf")))
                             (:module "public-key"
                              :serial t
                              :components ((:file "public-key")
                                           (:file "pkcs1")
                                           (:file "elliptic-curve")
                                           (:file "rfc6979")))))))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/ciphers" "cipher" #p"src/ciphers/"
  "aes"
  "arcfour"
  "aria"
  "blowfish"
  "camellia"
  "cast5"
  "chacha"
  ("xchacha" :depends-on ("ironclad-unsafe/cipher/chacha"))
  "des"
  "idea"
  "kalyna"
  ("keystream" :depends-on ("ironclad-unsafe/cipher/chacha"
                            "ironclad-unsafe/cipher/salsa20"))
  "kuznyechik"
  "misty1"
  "rc2"
  "rc5"
  "rc6"
  "salsa20"
  ("xsalsa20" :depends-on ("ironclad-unsafe/cipher/salsa20"))
  "seed"
  "serpent"
  "sm4"
  "sosemanuk"
  "square"
  "tea"
  "threefish"
  "twofish"
  "xor"
  "xtea")

(define-ironclad-unsafe-subsystems "ironclad-unsafe/digests" "digest" #p"src/digests/"
  "adler32"
  "ascon"
  "blake2"
  "blake2s"
  "blake3"
  "crc24"
  "crc32"
  ("cshake" :depends-on ("ironclad-unsafe/digest/sha3"))
  "groestl"
  "jh"
  ("kupyna" :depends-on ("ironclad-unsafe/cipher/kalyna"))
  "md2"
  "md4"
  ("md5" :components ((:file "md5")
                      (:file "md5-lispworks-int32")))
  "ripemd-128"
  "ripemd-160"
  "sha1"
  "sha256"
  "sha3"
  "sha512"
  ("skein" :depends-on ("ironclad-unsafe/cipher/threefish"))
  "sm3"
  "streebog"
  "tiger"
  ("tree-hash" :depends-on ("ironclad-unsafe/digest/tiger"))
  "whirlpool")

(define-ironclad-unsafe-subsystems "ironclad-unsafe/macs" "mac" #p"src/macs/"
  ("blake2-mac" :depends-on ("ironclad-unsafe/digest/blake2"))
  ("blake2s-mac" :depends-on ("ironclad-unsafe/digest/blake2s"))
  "cmac"
  "hmac"
  "gmac"
  ("kmac" :depends-on ("ironclad-unsafe/digest/cshake"))
  "poly1305"
  "siphash"
  ("skein-mac" :depends-on ("ironclad-unsafe/cipher/threefish"
                            "ironclad-unsafe/digest/skein")))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/prngs" "prng" #p"src/prng/"
  ("fortuna" :depends-on ("ironclad-unsafe/cipher/aes"
                          "ironclad-unsafe/digest/sha256")
             :components ((:file "generator")
                          (:file "fortuna"))))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/aeads" "aead" #p"src/aead/"
  ("eax" :depends-on ("ironclad-unsafe/mac/cmac"))
  "etm"
  ("gcm" :depends-on ("ironclad-unsafe/mac/gmac"))
  ("ccm" :depends-on ("ironclad-unsafe/cipher/aes"))
  ("gcm-siv" :depends-on ("ironclad-unsafe/cipher/aes"))
  ("chacha-poly" :depends-on ("ironclad-unsafe/cipher/chacha"
                              "ironclad-unsafe/cipher/xchacha"
                              "ironclad-unsafe/mac/poly1305"))
  ("ascon-aead" :depends-on ("ironclad-unsafe/digest/ascon")))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/hpke" "hpke" #p"src/hpke/"
  ("hpke" :depends-on ("ironclad-unsafe/public-key/curve25519"
                       "ironclad-unsafe/public-key/curve448"
                       "ironclad-unsafe/public-key/secp256r1"
                       "ironclad-unsafe/public-key/secp384r1"
                       "ironclad-unsafe/public-key/secp521r1"
                       "ironclad-unsafe/aead/gcm"
                       "ironclad-unsafe/aead/chacha-poly"
                       "ironclad-unsafe/cipher/aes"
                       "ironclad-unsafe/kdf/hmac")))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/kdfs" "kdf" #p"src/kdf/"
  ("argon2" :depends-on ("ironclad-unsafe/mac/blake2-mac"))
  ("bcrypt" :depends-on ("ironclad-unsafe/cipher/blowfish"
                         "ironclad-unsafe/digest/sha512"))
  ("hmac" :depends-on ("ironclad-unsafe/mac/hmac"))
  "pkcs5"
  ("password-hash" :depends-on ("ironclad-unsafe/digest/sha256"))
  ("scrypt" :depends-on ("ironclad-unsafe/cipher/salsa20"
                         "ironclad-unsafe/digest/sha256"
                         "ironclad-unsafe/kdf/pkcs5")))

(define-ironclad-unsafe-subsystems "ironclad-unsafe/public-keys" "public-key" #p"src/public-key/"
  "dsa"
  "rsa"
  "elgamal"
  ("ed25519" :depends-on ("ironclad-unsafe/digest/sha512"))
  ("curve25519" :depends-on ("ironclad-unsafe/public-key/ed25519"))
  "goldilocks"
  ("curve448" :depends-on ("ironclad-unsafe/public-key/goldilocks"))
  ("ed448" :depends-on ("ironclad-unsafe/digest/sha3"
                        "ironclad-unsafe/public-key/goldilocks"))
  "secp256k1"
  "secp224r1"
  "secp256r1"
  "secp384r1"
  "secp521r1"
  ("ecdsa" :depends-on ("ironclad-unsafe/public-key/secp224r1"
                        "ironclad-unsafe/public-key/secp256k1"
                        "ironclad-unsafe/public-key/secp256r1"
                        "ironclad-unsafe/public-key/secp384r1"
                        "ironclad-unsafe/public-key/secp521r1"))
  ("ecies" :depends-on ("ironclad-unsafe/public-key/secp256k1"
                        "ironclad-unsafe/public-key/secp256r1"
                        "ironclad-unsafe/public-key/secp384r1"
                        "ironclad-unsafe/public-key/secp521r1"
                        "ironclad-unsafe/aead/gcm"
                        "ironclad-unsafe/cipher/aes"
                        "ironclad-unsafe/kdf/hmac"))
  ("ml-kem" :depends-on ("ironclad-unsafe/digest/sha3"))
  ("slh-dsa" :depends-on ("ironclad-unsafe/digest/sha256"))
  ("ml-dsa" :depends-on ("ironclad-unsafe/digest/sha3"))
  ("falcon" :depends-on ("ironclad-unsafe/digest/sha3")
   :components ((:file "falcon-tables") (:file "falcon-fft-tables")
                (:file "falcon")))
  ("mceliece" :depends-on ("ironclad-unsafe/digest/sha3"))
  ("hqc" :depends-on ("ironclad-unsafe/digest/sha3"))
  ("bike" :depends-on ("ironclad-unsafe/digest/sha512" "ironclad-unsafe/cipher/aes"))
  ("lms" :depends-on ("ironclad-unsafe/digest/sha256"))
  ("xmss" :depends-on ("ironclad-unsafe/digest/sha256"))
  ("x-wing" :depends-on ("ironclad-unsafe/public-key/ml-kem"
                         "ironclad-unsafe/public-key/curve25519"
                         "ironclad-unsafe/digest/sha3"))
  ("sntrup761" :depends-on ("ironclad-unsafe/digest/sha512")))

(defsystem "ironclad-unsafe"
  :class ironclad-unsafe-system
  :in-order-to ((test-op (test-op "ironclad-unsafe/tests")))
  :depends-on ("ironclad-unsafe/core"
               "ironclad-unsafe/ciphers"
               "ironclad-unsafe/digests"
               "ironclad-unsafe/macs"
               "ironclad-unsafe/prngs"
               "ironclad-unsafe/aeads"
               "ironclad-unsafe/kdfs"
               "ironclad-unsafe/hpke"
               "ironclad-unsafe/public-keys"))

(macrolet ((do-silently (&body body)
             `(handler-bind ((style-warning #'muffle-warning)
                             ;; It's about as fast as we can make it,
                             ;; and a number of the notes relate to code
                             ;; that we're running at compile time,
                             ;; which we don't care about the speed of
                             ;; anyway...
                             #+sbcl (sb-ext:compiler-note #'muffle-warning))
                ,@body)))
  (defmethod perform :around ((op compile-op) (c ironclad-unsafe-source-file))
    (let ((*print-base* 10)               ; INTERN'ing FORMAT'd symbols
          (*print-case* :upcase)
          #+sbcl (sb-ext:*inline-expansion-limit* (max sb-ext:*inline-expansion-limit* 1000))
          #+cmu (ext:*inline-expansion-limit* (max ext:*inline-expansion-limit* 1000)))
      (do-silently (call-next-method))))

  (defmethod perform :around ((op load-op) (c ironclad-unsafe-source-file))
    (do-silently (call-next-method))))

(defmethod perform :after ((op load-op) (c (eql (find-system "ironclad-unsafe"))))
  (provide :ironclad-unsafe))


;;; testing

(defclass test-vector-file (static-file)
  ((type :initform "testvec")))

(defpackage :ironclad-unsafe-tests
  (:nicknames :crypto-unsafe-tests)
  (:use :cl))

(defsystem "ironclad-unsafe/tests"
  :depends-on ("ironclad-unsafe" "rt")
  :version "0.61"
  :in-order-to ((test-op (load-op "ironclad-unsafe/tests")))
  :perform (test-op (o s)
             (or (funcall (intern "DO-TESTS" (find-package "RTEST")))
                 (error "TEST-OP failed for IRONCLAD/TESTS")))
  :components ((:module "testing"
                :components ((:file "testfuns")
                             (:module "test-vectors"
                              :depends-on ("testfuns")
                              :components ((:file "ironclad-unsafe")
                                           (:file "padding")
                                           ;; aead
                                           (:file "aead")
                                           (:test-vector-file "eax")
                                           (:test-vector-file "etm")
                                           (:test-vector-file "gcm")
                                           (:test-vector-file "gcm-siv")
                                           (:test-vector-file "chacha-poly")
                                           (:test-vector-file "ascon-aead")
                                           (:test-vector-file "xchacha-poly")
                                           (:test-vector-file "ccm")
                                           ;; ciphers
                                           (:file "ciphers")
                                           (:file "modes")
                                           (:test-vector-file "3des")
                                           (:test-vector-file "aes")
                                           (:test-vector-file "arcfour")
                                           (:test-vector-file "aria")
                                           (:test-vector-file "blowfish")
                                           (:test-vector-file "camellia")
                                           (:test-vector-file "cast5")
                                           (:test-vector-file "cbc")
                                           (:test-vector-file "cfb")
                                           (:test-vector-file "cfb8")
                                           (:test-vector-file "chacha")
                                           (:test-vector-file "chacha-12")
                                           (:test-vector-file "chacha-8")
                                           (:test-vector-file "ctr")
                                           (:test-vector-file "des")
                                           (:test-vector-file "idea")
                                           (:test-vector-file "kalyna128")
                                           (:test-vector-file "kalyna256")
                                           (:test-vector-file "kalyna512")
                                           (:test-vector-file "kuznyechik")
                                           (:test-vector-file "misty1")
                                           (:test-vector-file "xor")
                                           (:test-vector-file "ofb")
                                           (:test-vector-file "rc2")
                                           (:test-vector-file "rc5")
                                           (:test-vector-file "rc6")
                                           (:test-vector-file "salsa20")
                                           (:test-vector-file "salsa20-12")
                                           (:test-vector-file "salsa20-8")
                                           (:test-vector-file "seed")
                                           (:test-vector-file "serpent")
                                           (:test-vector-file "sm4")
                                           (:test-vector-file "sosemanuk")
                                           (:test-vector-file "square")
                                           (:test-vector-file "tea")
                                           (:test-vector-file "threefish1024")
                                           (:test-vector-file "threefish256")
                                           (:test-vector-file "threefish512")
                                           (:test-vector-file "twofish")
                                           (:test-vector-file "xchacha")
                                           (:test-vector-file "xchacha-12")
                                           (:test-vector-file "xchacha-8")
                                           (:test-vector-file "xsalsa20")
                                           (:test-vector-file "xsalsa20-12")
                                           (:test-vector-file "xsalsa20-8")
                                           (:test-vector-file "xtea")
                                           ;; digests
                                           (:file "digests")
                                           (:test-vector-file "adler32")
                                           (:test-vector-file "blake2")
                                           (:test-vector-file "blake2-160")
                                           (:test-vector-file "blake2-256")
                                           (:test-vector-file "blake2-384")
                                           (:test-vector-file "blake2s")
                                           (:test-vector-file "blake2s-128")
                                           (:test-vector-file "blake2s-160")
                                           (:test-vector-file "blake2s-224")
                                           (:test-vector-file "blake3")
                                           (:test-vector-file "ascon-hash256")
                                           (:test-vector-file "ascon-xof128")
                                           (:test-vector-file "blake3-keyed")
                                           (:test-vector-file "cshake128")
                                           (:test-vector-file "cshake256")
                                           (:test-vector-file "crc24")
                                           (:test-vector-file "crc32")
                                           (:test-vector-file "crc32c")
                                           (:test-vector-file "groestl")
                                           (:test-vector-file "groestl-224")
                                           (:test-vector-file "groestl-256")
                                           (:test-vector-file "groestl-384")
                                           (:test-vector-file "jh")
                                           (:test-vector-file "jh-224")
                                           (:test-vector-file "jh-256")
                                           (:test-vector-file "jh-384")
                                           (:test-vector-file "keccak")
                                           (:test-vector-file "keccak-224")
                                           (:test-vector-file "keccak-256")
                                           (:test-vector-file "keccak-384")
                                           (:test-vector-file "kupyna")
                                           (:test-vector-file "kupyna-256")
                                           (:test-vector-file "md2")
                                           (:test-vector-file "md4")
                                           (:test-vector-file "md5")
                                           (:test-vector-file "ripemd-128")
                                           (:test-vector-file "ripemd-160")
                                           (:test-vector-file "sha1")
                                           (:test-vector-file "sha224")
                                           (:test-vector-file "sha256")
                                           (:test-vector-file "sha3")
                                           (:test-vector-file "sha3-224")
                                           (:test-vector-file "sha3-256")
                                           (:test-vector-file "sha3-384")
                                           (:test-vector-file "sha384")
                                           (:test-vector-file "sha512")
                                           (:test-vector-file "sha512-224")
                                           (:test-vector-file "sha512-256")
                                           (:test-vector-file "shake128")
                                           (:test-vector-file "shake256")
                                           (:test-vector-file "skein1024")
                                           (:test-vector-file "skein1024-384")
                                           (:test-vector-file "skein1024-512")
                                           (:test-vector-file "skein256")
                                           (:test-vector-file "skein256-128")
                                           (:test-vector-file "skein256-160")
                                           (:test-vector-file "skein256-224")
                                           (:test-vector-file "skein512")
                                           (:test-vector-file "skein512-128")
                                           (:test-vector-file "skein512-160")
                                           (:test-vector-file "skein512-224")
                                           (:test-vector-file "skein512-256")
                                           (:test-vector-file "skein512-384")
                                           (:test-vector-file "sm3")
                                           (:test-vector-file "streebog")
                                           (:test-vector-file "streebog-256")
                                           (:test-vector-file "tiger")
                                           (:test-vector-file "tree-hash")
                                           (:test-vector-file "whirlpool")
                                           ;; kdf
                                           (:file "pkcs5")
                                           (:file "argon2d")
                                           (:file "argon2i")
                                           (:file "argon2id")
                                           (:file "bcrypt")
                                           (:file "scrypt")
                                           (:file "hmac-kdf")
                                           ;; macs
                                           (:file "macs")
                                           (:test-vector-file "blake2-mac")
                                           (:test-vector-file "blake2s-mac")
                                           (:test-vector-file "cmac")
                                           (:test-vector-file "hmac")
                                           (:test-vector-file "gmac")
                                           (:test-vector-file "kmac128")
                                           (:test-vector-file "kmac256")
                                           (:test-vector-file "poly1305")
                                           (:test-vector-file "siphash")
                                           (:test-vector-file "skein-mac")
                                           ;; prng
                                           (:file "prng-tests")
                                           (:test-vector-file "prng")
                                           ;; public key
                                           (:file "public-key")
                                           (:test-vector-file "curve25519")
                                           (:test-vector-file "curve448")
                                           (:test-vector-file "dsa")
                                           (:test-vector-file "ecdsa-codec")
                                           (:test-vector-file "ecdsa-dh")
                                           (:test-vector-file "ecdsa-rfc6979")
                                           (:test-vector-file "ecdsa-sig")
                                           (:test-vector-file "ecies")
                                           (:test-vector-file "ml-kem")
                                           (:test-vector-file "mceliece")
                                           (:test-vector-file "mceliece460896")
                                           (:test-vector-file "mceliece6688128")
                                           (:test-vector-file "mceliece6960119")
                                           (:test-vector-file "mceliece8192128")
                                           (:test-vector-file "hqc-128")
                                           (:test-vector-file "hqc-192")
                                           (:test-vector-file "hqc-256")
                                           (:test-vector-file "bike-l1")
                                           (:test-vector-file "bike-l3")
                                           (:test-vector-file "bike-l5")
                                           (:test-vector-file "lms-h5w8")
                                           (:test-vector-file "lms-h10w4")
                                           (:test-vector-file "hss-2xh5w8")
                                           (:test-vector-file "xmss-h10")
                                           (:test-vector-file "x-wing")
                                           (:test-vector-file "sntrup761")
                                           (:test-vector-file "hpke")
                                           (:test-vector-file "ml-dsa")
                                           (:test-vector-file "slh-dsa")
                                           (:test-vector-file "falcon-512-keymat")
                                           (:test-vector-file "falcon")
                                           (:test-vector-file "ed25519")
                                           (:test-vector-file "ed448")
                                           (:test-vector-file "elgamal-dh")
                                           (:test-vector-file "elgamal-enc")
                                           (:test-vector-file "elgamal-sig")
                                           (:test-vector-file "rsa-enc")
                                           (:test-vector-file "rsa-sig")
                                           (:test-vector-file "secp256k1-dh")
                                           (:test-vector-file "secp256k1-sig")
                                           (:test-vector-file "secp224r1-dh")
                                           (:test-vector-file "secp224r1-sig")
                                           (:test-vector-file "secp256r1-dh")
                                           (:test-vector-file "secp256r1-sig")
                                           (:test-vector-file "secp384r1-dh")
                                           (:test-vector-file "secp384r1-sig")
                                           (:test-vector-file "secp521r1-dh")
                                           (:test-vector-file "secp521r1-sig")))))))
