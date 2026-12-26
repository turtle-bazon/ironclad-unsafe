;;;; -*- mode: lisp; indent-tabs-mode: nil -*-
;;;; common.lisp -- efficient implementations of mod32 arithmetic and macros

;;; Functions in this file are intended to be fast
(in-package :crypto-unsafe)

(defmacro defconst (name value)
  `(defconstant ,name
    (if (boundp ',name)
        (symbol-value ',name)
        ,value)))

;;; CMUCL and SBCL both have an internal type for this, but we'd like to
;;; be portable, so we define our own.

(deftype index () '(mod #.array-dimension-limit))
(deftype index+1 () `(mod ,(1+ array-dimension-limit)))

;;; We write something like this all over the place.

(deftype simple-octet-vector (&optional length)
  (let ((length (or length '*)))
    `(simple-array (unsigned-byte 8) (,length))))


;;; a global specification of optimization settings

(eval-when (:compile-toplevel :load-toplevel :execute)
(defun burn-baby-burn ()
  '(optimize (speed 3) (safety 0) (space 0)
    (debug 0) (compilation-speed 0)))

(defun hold-me-back ()
  '(declare (optimize (speed 3) (space 0) (compilation-speed 0)
             #-cmu (safety 1) #-cmu (debug 1)
             #+cmu (safety 0) #+cmu (debug 0))
    #+cmu (ext:optimize-interface (safety 1) (debug 1))))
) ; EVAL-WHEN


;;; extracting individual bytes from integers

;;; We used to declare these functions with much stricter types (e.g.
;;; (UNSIGNED-BYTE 32) as the lone argument), but we need to access
;;; bytes of both 32-bit and 64-bit words and the types would just get
;;; in our way.  We declare these functions as inline; a good Common
;;; Lisp compiler should be able to generate efficient code from the
;;; declarations at the point of the call.

;;; These functions are named according to big-endian conventions.  The
;;; comment is here because I always forget and need to be reminded.
#.(loop for i from 1 to 8
        collect (let ((name (intern (format nil  "~:@(~:R~)-~A"  i (string '#:byte)))))
                  `(progn
                    (declaim (inline ,name))
                    (declaim (ftype (function (unsigned-byte) (unsigned-byte 8)) ,name))
                    (defun ,name (ub)
                      (declare (type unsigned-byte ub))
                      (ldb (byte 8 ,(* 8 (1- i))) ub)))) into forms
        finally (return `(progn ,@forms)))


;;; fetching/storing appropriately-sized integers from octet vectors

(eval-when (:compile-toplevel :load-toplevel :execute)
(defun ubref-fun-name (bitsize big-endian-p)
  (symbolicate '#:ub bitsize (if big-endian-p '#:ref/be '#:ref/le)))
) ; EVAL-WHEN

(declaim (inline ub16ref/le (setf ub16ref/le)
                 ub16ref/be (setf ub16ref/be)
                 ub32ref/le (setf ub32ref/le)
                 ub32ref/be (setf ub32ref/be)
                 ub64ref/le (setf ub64ref/le)
                 ub64ref/be (setf ub64ref/be)))

(defun ub16ref/le (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (aref vector offset)
          (ash (aref vector (1+ offset)) 8))
  #+ccl
  (ccl::%little-endian-u8-ref-u16 vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset)
                (t :unsigned-int)
                :uint16-t
                "*((uint16_t *) ((#0)->array.self.b8 + #1))"
                :one-liner t
                :side-effects nil)

  #+(and sbcl little-endian)
  (sb-sys:sap-ref-16 (sb-sys:vector-sap vector) offset)

  #-(or allegro ccl
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl little-endian))
  (dpb (aref vector (1+ offset))
       (byte 8 8)
       (aref vector offset)))

(defun (setf ub16ref/le) (value vector offset)
  (declare (type (unsigned-byte 16) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (aref vector offset) (logand value #xff)
        (aref vector (1+ offset)) (ldb (byte 8 8) value))
  #+ccl
  (setf (ccl::%little-endian-u8-ref-u16 vector offset) value)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset value)
                (t :unsigned-int :uint16-t)
                :void
                "*((uint16_t *) ((#0)->array.self.b8 + #1)) = #2"
                :one-liner t)

  #+(and sbcl little-endian)
  (setf (sb-sys:sap-ref-16 (sb-sys:vector-sap vector) offset) value)

  #-(or allegro ccl
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl little-endian))
  (setf (aref vector offset) (logand value #xff)
        (aref vector (1+ offset)) (ldb (byte 8 8) value))

  value)

(defun ub16ref/be (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (ash (aref vector offset) 8)
          (aref vector (1+ offset)))
  #+ccl
  (ccl::%big-endian-u8-ref-u16 vector offset)

  #+(and sbcl big-endian)
  (sb-sys:sap-ref-16 (sb-sys:vector-sap vector) offset)

  #-(or allegro ccl (and sbcl big-endian))
  (dpb (aref vector offset)
       (byte 8 8)
       (aref vector (1+ offset))))

(defun (setf ub16ref/be) (value vector offset)
  (declare (type (unsigned-byte 16) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (aref vector (1+ offset)) (logand value #xff)
        (aref vector offset) (ldb (byte 8 8) value))
  #+ccl
  (setf (ccl::%big-endian-u8-ref-u16 vector offset) value)

  #+(and sbcl big-endian)
  (setf (sb-sys:sap-ref-16 (sb-sys:vector-sap vector) offset) value)

  #-(or allegro ccl (and sbcl big-endian))
  (setf (aref vector (1+ offset)) (logand value #xff)
        (aref vector offset) (ldb (byte 8 8) value))

  value)

(defun ub32ref/le (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (aref vector offset)
          (ash (aref vector (+ offset 1)) 8)
          (ash (aref vector (+ offset 2)) 16)
          (ash (aref vector (+ offset 3)) 24))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub32ref/le vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset)
                (t :unsigned-int)
                :uint32-t
                "*((uint32_t *) ((#0)->array.self.b8 + #1))"
                :one-liner t
                :side-effects nil)

  #+(and sbcl little-endian)
  (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset)

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl little-endian))
  (dpb (ub16ref/le vector (+ offset 2))
       (byte 16 16)
       (ub16ref/le vector offset)))

(defun (setf ub32ref/le) (value vector offset)
  (declare (type (unsigned-byte 32) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (aref vector offset) (logand value #xff)
        (aref vector (+ offset 1)) (ldb (byte 8 8) value)
        (aref vector (+ offset 2)) (ldb (byte 8 16) value)
        (aref vector (+ offset 3)) (ldb (byte 8 24) value))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub32set/le value vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset value)
                (t :unsigned-int :uint32-t)
                :void
                "*((uint32_t *) ((#0)->array.self.b8 + #1)) = #2"
                :one-liner t)

  #+(and sbcl little-endian)
  (setf (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset) value)

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl little-endian))
  (setf (ub16ref/le vector offset) (logand value #xffff)
        (ub16ref/le vector (+ offset 2)) (ldb (byte 16 16) value))

  value)

(defun ub32ref/be (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (ash (aref vector offset) 24)
          (ash (aref vector (+ offset 1)) 16)
          (ash (aref vector (+ offset 2)) 8)
          (aref vector (+ offset 3)))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub32ref/be vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset)
                (t :unsigned-int)
                :uint32-t
                "{
uint32_t n = *((uint32_t *) ((#0)->array.self.b8 + #1));
uint32_t r = (n << 24)
           | ((n & 0xff00) << 8)
           | ((n >> 8) & 0xff00)
           | (n >> 24);
@(return 0) = r;
}"
                :side-effects nil)

  #+(and sbcl big-endian)
  (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset)

  #+(and sbcl ironclad-unsafe-assembly (or x86 x86-64))
  (swap32 (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset))

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl big-endian)
        (and sbcl ironclad-unsafe-assembly (or x86 x86-64)))
  (dpb (ub16ref/be vector offset)
       (byte 16 16)
       (ub16ref/be vector (+ offset 2))))

(defun (setf ub32ref/be) (value vector offset)
  (declare (type (unsigned-byte 32) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (aref vector (+ offset 3)) (logand value #xff)
        (aref vector (+ offset 2)) (ldb (byte 8 8) value)
        (aref vector (+ offset 1)) (ldb (byte 8 16) value)
        (aref vector offset) (ldb (byte 8 24) value))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub32set/be value vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian)
  (ffi:c-inline (vector offset value)
                (t :unsigned-int :uint32-t)
                :void
                "{
uint32_t n = #2;
uint32_t r = (n << 24)
           | ((n & 0xff00) << 8)
           | ((n >> 8) & 0xff00)
           | (n >> 24);
*((uint32_t *) ((#0)->array.self.b8 + #1)) = r;
}")

  #+(and sbcl big-endian)
  (setf (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset) value)

  #+(and sbcl ironclad-unsafe-assembly (or x86 x86-64))
  (setf (sb-sys:sap-ref-32 (sb-sys:vector-sap vector) offset) (swap32 value))

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian)
        (and sbcl big-endian)
        (and sbcl ironclad-unsafe-assembly (or x86 x86-64)))
  (setf (ub16ref/be vector (+ offset 2)) (logand value #xffff)
        (ub16ref/be vector offset) (ldb (byte 16 16) value))

  value)

(defun ub64ref/le (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (ash (ub32ref/le vector (+ offset 4)) 32)
          (ub32ref/le vector offset))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub64ref/le vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian uint64-t)
  (ffi:c-inline (vector offset)
                (t :unsigned-int)
                :uint64-t
                "*((uint64_t *) ((#0)->array.self.b8 + #1))"
                :one-liner t
                :side-effects nil)

  #+(and sbcl little-endian 64-bit)
  (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset)

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian uint64-t)
        (and sbcl little-endian 64-bit))
  (dpb (ub32ref/le vector (+ offset 4))
       (byte 32 32)
       (ub32ref/le vector offset)))

(defun (setf ub64ref/le) (value vector offset)
  (declare (type (unsigned-byte 64) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (ub32ref/le vector offset) (logand value #xffffffff)
        (ub32ref/le vector (+ offset 4)) (ldb (byte 32 32) value))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub64set/le value vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian uint64-t)
  (ffi:c-inline (vector offset value)
                (t :unsigned-int :uint64-t)
                :void
                "*((uint64_t *) ((#0)->array.self.b8 + #1)) = #2"
                :one-liner t)

  #+(and sbcl little-endian 64-bit)
  (setf (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset) value)

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian uint64-t)
        (and sbcl little-endian 64-bit))
  (setf (ub32ref/le vector offset) (logand value #xffffffff)
        (ub32ref/le vector (+ offset 4)) (ldb (byte 32 32) value))

  value)

(defun ub64ref/be (vector offset)
  (declare (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (logior (ash (ub32ref/be vector offset) 32)
          (ub32ref/be vector (+ offset 4)))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub64ref/be vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian uint64-t)
  (ffi:c-inline (vector offset)
                (t :unsigned-int)
                :uint64-t
                "{
uint64_t n = *((uint64_t *) ((#0)->array.self.b8 + #1));
uint64_t r = (n << 56)
           | ((n & 0xff00) << 40)
           | ((n & 0xff0000) << 24)
           | ((n & 0xff000000) << 8)
           | ((n >> 8) & 0xff000000)
           | ((n >> 24) & 0xff0000)
           | ((n >> 40) & 0xff00)
           | (n >> 56);
@(return 0) = r;
}"
                :side-effects nil)

  #+(and sbcl big-endian 64-bit)
  (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset)

  #+(and sbcl ironclad-unsafe-assembly x86-64)
  (swap64 (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset))

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian uint64-t)
        (and sbcl big-endian 64-bit)
        (and sbcl ironclad-unsafe-assembly x86-64))
  (dpb (ub32ref/be vector offset)
       (byte 32 32)
       (ub32ref/be vector (+ offset 4))))

(defun (setf ub64ref/be) (value vector offset)
  (declare (type (unsigned-byte 64) value)
           (type simple-octet-vector vector)
           (type index offset))
  #+allegro
  (declare (optimize (speed 3) (safety 0) (space 0) (debug 0)))
  #+allegro
  (setf (ub32ref/be vector (+ offset 4)) (logand value #xffffffff)
        (ub32ref/be vector offset) (ldb (byte 32 32) value))
  #+(and ccl ironclad-unsafe-assembly x86-64)
  (%ub64set/be value vector offset)

  #+(and ecl ironclad-unsafe-assembly little-endian uint64-t)
  (ffi:c-inline (vector offset value)
                (t :unsigned-int :uint64-t)
                :void
                "{
uint64_t n = #2;
uint64_t r = (n << 56)
           | ((n & 0xff00) << 40)
           | ((n & 0xff0000) << 24)
           | ((n & 0xff000000) << 8)
           | ((n >> 8) & 0xff000000)
           | ((n >> 24) & 0xff0000)
           | ((n >> 40) & 0xff00)
           | (n >> 56);
*((uint64_t *) ((#0)->array.self.b8 + #1)) = r;
}")

  #+(and sbcl big-endian 64-bit)
  (setf (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset) value)

  #+(and sbcl ironclad-unsafe-assembly x86-64)
  (setf (sb-sys:sap-ref-64 (sb-sys:vector-sap vector) offset) (swap64 value))

  #-(or allegro
        (and ccl ironclad-unsafe-assembly x86-64)
        (and ecl ironclad-unsafe-assembly little-endian uint64-t)
        (and sbcl big-endian 64-bit)
        (and sbcl ironclad-unsafe-assembly x86-64))
  (setf (ub32ref/be vector (+ offset 4)) (logand value #xffffffff)
        (ub32ref/be vector offset) (ldb (byte 32 32) value))

  value)


;;; efficient 32-bit arithmetic, which a lot of algorithms require

(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline mod32+)
         (ftype (function ((unsigned-byte 32) (unsigned-byte 32)) (unsigned-byte 32)) mod32+))

(defun mod32+ (a b)
  (declare (type (unsigned-byte 32) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod32+ a b)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (a b)
                (:uint32-t :uint32-t)
                :uint32-t
                "#0 + #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly))
  (ldb (byte 32 0) (+ a b)))

#+cmu
(define-compiler-macro mod32+ (a b)
  `(ext:truly-the (unsigned-byte 32) (+ ,a ,b)))

#+sbcl
(define-compiler-macro mod32+ (a b)
  `(logand #xffffffff (+ ,a ,b)))

;;; mostly needed for CAST*
(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline mod32-)
         (ftype (function ((unsigned-byte 32) (unsigned-byte 32)) (unsigned-byte 32)) mod32-))

(defun mod32- (a b)
  (declare (type (unsigned-byte 32) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod32- a b)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (a b)
                (:uint32-t :uint32-t)
                :uint32-t
                "#0 - #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly))
  (ldb (byte 32 0) (- a b)))

#+cmu
(define-compiler-macro mod32- (a b)
  `(ext:truly-the (unsigned-byte 32) (- ,a ,b)))

#+sbcl
(define-compiler-macro mod32- (a b)
  `(ldb (byte 32 0) (- ,a ,b)))

;;; mostly needed for RC6
(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline mod32*)
         (ftype (function ((unsigned-byte 32) (unsigned-byte 32)) (unsigned-byte 32)) mod32*))

(defun mod32* (a b)
  (declare (type (unsigned-byte 32) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod32* a b)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (a b)
                (:uint32-t :uint32-t)
                :uint32-t
                "#0 * #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly))
  (ldb (byte 32 0) (* a b)))

#+cmu
(define-compiler-macro mod32* (a b)
  `(ext:truly-the (unsigned-byte 32) (* ,a ,b)))

#+sbcl
(define-compiler-macro mod32* (a b)
  `(ldb (byte 32 0) (* ,a ,b)))

(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline mod32ash)
         (ftype (function ((unsigned-byte 32) (integer -31 31)) (unsigned-byte 32)) mod32ash))

(defun mod32ash (num count)
  (declare (type (unsigned-byte 32) num)
           (type (integer -31 31) count))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod32ash num count)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (num count)
                (:uint32-t :int8-t)
                :uint32-t
                "(#1 > 0) ? (#0 << #1) : (#0 >> -#1)"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly))
  (ldb (byte 32 0) (ash num count)))

#+sbcl
(define-compiler-macro mod32ash (num count)
  ;; work around SBCL optimizing bug as described by APD:
  ;;  http://www.caddr.com/macho/archives/sbcl-devel/2004-8/3877.html
  `(logand #xffffffff (ash ,num ,count)))

(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline mod32lognot)
         (ftype (function ((unsigned-byte 32)) (unsigned-byte 32)) mod32lognot))

(defun mod32lognot (num)
  (declare (type (unsigned-byte 32) num))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod32lognot num)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (num)
                (:uint32-t)
                :uint32-t
                "~#0"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly))
  (ldb (byte 32 0) (lognot num)))

#+sbcl
(define-compiler-macro mod32lognot (num)
  `(ldb (byte 32 0) (lognot ,num)))

(declaim #+ironclad-unsafe-fast-mod32-arithmetic (inline rol32 ror32)
         (ftype (function ((unsigned-byte 32) (unsigned-byte 5)) (unsigned-byte 32)) rol32 ror32))

(defun rol32 (a s)
  (declare (type (unsigned-byte 32) a)
           (type (integer 0 32) s))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%rol32 a s)

  #+cmu
  (kernel:32bit-logical-or #+little-endian (kernel:shift-towards-end a s)
                           #+big-endian (kernel:shift-towards-start a s)
                           (ash a (- s 32)))

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (a s)
                (:uint32-t :uint8-t)
                :uint32-t
                "(#0 << #1) | (#0 >> (-#1 & 31))"
                :one-liner t
                :side-effects nil)

  #+sbcl
  (sb-rotate-byte:rotate-byte s (byte 32 0) a)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        cmu
        (and ecl ironclad-unsafe-assembly)
        sbcl)
  (logior (ldb (byte 32 0) (ash a s)) (ash a (- s 32))))

(defun ror32 (a s)
  (declare (type (unsigned-byte 32) a)
           (type (integer 0 32) s))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%ror32 a s)

  #+(and ecl ironclad-unsafe-assembly)
  (ffi:c-inline (a s)
                (:uint32-t :uint8-t)
                :uint32-t
                "(#0 << (-#1 & 31)) | (#0 >> #1)"
                :one-liner t
                :side-effects nil)

  #+sbcl
  (sb-rotate-byte:rotate-byte (- s) (byte 32 0) a)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly)
        sbcl)
  (rol32 a (- 32 s)))

;;; Allegro does not honor INLINE declarations for these primitives.  Give
;;; it compiler macros so the hot digest loops compile to machine arithmetic
;;; instead of going through generic function calls.
#+allegro
(progn
  (define-compiler-macro mod32+ (a b)
    `(logand #xffffffff (+ ,a ,b)))

  (define-compiler-macro mod32- (a b)
    `(logand #xffffffff (- ,a ,b)))

  (define-compiler-macro mod32* (a b)
    `(logand #xffffffff (* ,a ,b)))

  (define-compiler-macro mod32ash (num count)
    `(logand #xffffffff (ash ,num ,count)))

  (define-compiler-macro mod32lognot (num)
    `(logand #xffffffff (lognot ,num)))

  (define-compiler-macro rol32 (a s)
    `(let ((x (logand #xffffffff ,a))
           (n (logand ,s 31)))
       (logand #xffffffff
               (logior (ash x n) (ash x (- n 32))))))

  (define-compiler-macro ror32 (a s)
    `(let ((x (logand #xffffffff ,a))
           (n (logand ,s 31)))
       (logand #xffffffff
               (logior (ash x (- n)) (ash x (- 32 n))))))

  (define-compiler-macro mod64+ (a b)
    `(logand #xffffffffffffffff (+ ,a ,b)))

  (define-compiler-macro mod64- (a b)
    `(logand #xffffffffffffffff (- ,a ,b)))

  (define-compiler-macro mod64* (a b)
    `(logand #xffffffffffffffff (* ,a ,b)))

  (define-compiler-macro mod64ash (num count)
    `(logand #xffffffffffffffff (ash ,num ,count)))

  (define-compiler-macro mod64lognot (num)
    `(logand #xffffffffffffffff (lognot ,num)))

  (define-compiler-macro rol64 (a s)
    `(let ((x (logand #xffffffffffffffff ,a))
           (n (logand ,s 63)))
       (logand #xffffffffffffffff
               (logior (ash x n) (ash x (- n 64))))))

  (define-compiler-macro ror64 (a s)
    `(let ((x (logand #xffffffffffffffff ,a))
           (n (logand ,s 63)))
       (logand #xffffffffffffffff
               (logior (ash x (- n)) (ash x (- 64 n)))))))

;;; On Allegro CL 64-bit, fixnums are only 60 bits wide, so every
;;; (UNSIGNED-BYTE 64) operation is a heap-allocating bignum operation.
;;; 64-bit digests instead split each word into two 32-bit fixnums and
;;; perform the hot loops on the halves.  These macros return two values
;;; (LOW HIGH).
#+allegro
(progn
  (defmacro pair64-split (x)
    (let ((v (gensym "X")))
      `(let ((,v ,x))
         (values (the (unsigned-byte 32) (logand #xffffffff ,v))
                 (the (unsigned-byte 32) (ash ,v -32))))))

  (defmacro pair64-join (lo hi)
    `(logior (ash (the (unsigned-byte 32) ,hi) 32)
             (the (unsigned-byte 32) ,lo)))

  (defmacro pair64-add (alo ahi blo bhi)
    (let ((a0 (gensym "A0")) (a1 (gensym "A1"))
          (b0 (gensym "B0")) (b1 (gensym "B1"))
          (s (gensym "S")) (h (gensym "H"))
          (lo (gensym "LO")) (hi (gensym "HI")))
      `(let* ((,a0 (the (unsigned-byte 32) ,alo))
              (,a1 (the (unsigned-byte 32) ,ahi))
              (,b0 (the (unsigned-byte 32) ,blo))
              (,b1 (the (unsigned-byte 32) ,bhi))
              (,s (+ ,a0 ,b0))
              (,h (+ ,a1 ,b1 (the (unsigned-byte 32) (ash ,s -32))))
              (,lo (logand #xffffffff ,s))
              (,hi (logand #xffffffff ,h)))
         (declare (type (unsigned-byte 32) ,lo ,hi))
         (values ,lo ,hi))))

  (defmacro pair64-xor2 (alo ahi blo bhi)
    (let ((a0 (gensym)) (a1 (gensym)) (b0 (gensym)) (b1 (gensym)))
      `(let ((,a0 (the (unsigned-byte 32) ,alo))
             (,a1 (the (unsigned-byte 32) ,ahi))
             (,b0 (the (unsigned-byte 32) ,blo))
             (,b1 (the (unsigned-byte 32) ,bhi)))
         (declare (type (unsigned-byte 32) ,a0 ,a1 ,b0 ,b1))
         (values (the (unsigned-byte 32) (logxor ,a0 ,b0))
                 (the (unsigned-byte 32) (logxor ,a1 ,b1))))))

  (defmacro pair64-andc1 (alo ahi blo bhi)
    (let ((a0 (gensym)) (a1 (gensym)) (b0 (gensym)) (b1 (gensym)))
      `(let ((,a0 (the (unsigned-byte 32) ,alo))
             (,a1 (the (unsigned-byte 32) ,ahi))
             (,b0 (the (unsigned-byte 32) ,blo))
             (,b1 (the (unsigned-byte 32) ,bhi)))
         (declare (type (unsigned-byte 32) ,a0 ,a1 ,b0 ,b1))
         (values (the (unsigned-byte 32)
                      (logand (lognot ,a0) ,b0))
                 (the (unsigned-byte 32)
                      (logand (lognot ,a1) ,b1))))))

  (defmacro pair64-rol (alo ahi n)
    (let ((n (eval n)))
      (if (zerop n)
          `(let ((a0 (the (unsigned-byte 32) ,alo))
                 (a1 (the (unsigned-byte 32) ,ahi)))
             (declare (type (unsigned-byte 32) a0 a1))
             (values a0 a1))
          `(pair64-ror ,alo ,ahi ,(- 64 n)))))

  (defmacro pair64-xor3 (alo ahi blo bhi clo chi)
    (let ((a0 (gensym)) (a1 (gensym)) (b0 (gensym)) (b1 (gensym))
          (c0 (gensym)) (c1 (gensym)))
      `(let ((,a0 (the (unsigned-byte 32) ,alo))
             (,a1 (the (unsigned-byte 32) ,ahi))
             (,b0 (the (unsigned-byte 32) ,blo))
             (,b1 (the (unsigned-byte 32) ,bhi))
             (,c0 (the (unsigned-byte 32) ,clo))
             (,c1 (the (unsigned-byte 32) ,chi)))
         (declare (type (unsigned-byte 32) ,a0 ,a1 ,b0 ,b1 ,c0 ,c1))
         (values (the (unsigned-byte 32) (logxor ,a0 ,b0 ,c0))
                 (the (unsigned-byte 32) (logxor ,a1 ,b1 ,c1))))))

  (defmacro pair64-xor5 (a0l a0h a1l a1h a2l a2h a3l a3h a4l a4h)
    (let ((v0l (gensym)) (v0h (gensym)) (v1l (gensym)) (v1h (gensym))
          (v2l (gensym)) (v2h (gensym)) (v3l (gensym)) (v3h (gensym))
          (v4l (gensym)) (v4h (gensym)))
      `(let ((,v0l (the (unsigned-byte 32) ,a0l))
             (,v0h (the (unsigned-byte 32) ,a0h))
             (,v1l (the (unsigned-byte 32) ,a1l))
             (,v1h (the (unsigned-byte 32) ,a1h))
             (,v2l (the (unsigned-byte 32) ,a2l))
             (,v2h (the (unsigned-byte 32) ,a2h))
             (,v3l (the (unsigned-byte 32) ,a3l))
             (,v3h (the (unsigned-byte 32) ,a3h))
             (,v4l (the (unsigned-byte 32) ,a4l))
             (,v4h (the (unsigned-byte 32) ,a4h)))
         (declare (type (unsigned-byte 32)
                        ,v0l ,v0h ,v1l ,v1h ,v2l ,v2h
                        ,v3l ,v3h ,v4l ,v4h))
         (values (the (unsigned-byte 32)
                      (logxor ,v0l ,v1l ,v2l ,v3l ,v4l))
                 (the (unsigned-byte 32)
                      (logxor ,v0h ,v1h ,v2h ,v3h ,v4h))))))

  (defmacro pair64-and (alo ahi blo bhi)
    (let ((a0 (gensym)) (a1 (gensym)) (b0 (gensym)) (b1 (gensym)))
      `(let ((,a0 (the (unsigned-byte 32) ,alo))
             (,a1 (the (unsigned-byte 32) ,ahi))
             (,b0 (the (unsigned-byte 32) ,blo))
             (,b1 (the (unsigned-byte 32) ,bhi)))
         (declare (type (unsigned-byte 32) ,a0 ,a1 ,b0 ,b1))
         (values (the (unsigned-byte 32) (logand ,a0 ,b0))
                 (the (unsigned-byte 32) (logand ,a1 ,b1))))))

  (defmacro pair64-ch (elo ehi flo fhi glo ghi)
    (let ((e0 (gensym)) (e1 (gensym)) (f0 (gensym)) (f1 (gensym))
          (g0 (gensym)) (g1 (gensym)))
      `(let ((,e0 (the (unsigned-byte 32) ,elo))
             (,e1 (the (unsigned-byte 32) ,ehi))
             (,f0 (the (unsigned-byte 32) ,flo))
             (,f1 (the (unsigned-byte 32) ,fhi))
             (,g0 (the (unsigned-byte 32) ,glo))
             (,g1 (the (unsigned-byte 32) ,ghi)))
         (declare (type (unsigned-byte 32) ,e0 ,e1 ,f0 ,f1 ,g0 ,g1))
         (values (the (unsigned-byte 32)
                      (logxor ,g0 (logand ,e0 (logxor ,f0 ,g0))))
                 (the (unsigned-byte 32)
                      (logxor ,g1 (logand ,e1 (logxor ,f1 ,g1))))))))

  (defmacro pair64-maj (alo ahi blo bhi clo chi)
    (let ((a0 (gensym)) (a1 (gensym)) (b0 (gensym)) (b1 (gensym))
          (c0 (gensym)) (c1 (gensym)))
      `(let ((,a0 (the (unsigned-byte 32) ,alo))
             (,a1 (the (unsigned-byte 32) ,ahi))
             (,b0 (the (unsigned-byte 32) ,blo))
             (,b1 (the (unsigned-byte 32) ,bhi))
             (,c0 (the (unsigned-byte 32) ,clo))
             (,c1 (the (unsigned-byte 32) ,chi)))
         (declare (type (unsigned-byte 32) ,a0 ,a1 ,b0 ,b1 ,c0 ,c1))
         (values (the (unsigned-byte 32)
                      (logxor (logand ,a0 ,b0) (logand ,a0 ,c0)
                              (logand ,b0 ,c0)))
                 (the (unsigned-byte 32)
                      (logxor (logand ,a1 ,b1) (logand ,a1 ,c1)
                              (logand ,b1 ,c1)))))))

  (defmacro pair64-ror (alo ahi r)
    (let ((r (eval r))
          (a0 (gensym)) (a1 (gensym)))
      (cond
        ((= r 32)
         `(let ((,a0 (the (unsigned-byte 32) ,alo))
                (,a1 (the (unsigned-byte 32) ,ahi)))
            (declare (type (unsigned-byte 32) ,a0 ,a1))
            (values ,a1 ,a0)))
        ((< r 32)
         ;; Mask the bits that would shift past bit 31 before shifting so
         ;; every intermediate stays within an Allegro 61-bit fixnum.  An
         ;; unmasked left shift (e.g. by 30) can reach bit 61, turning the
         ;; whole round into generic bignum arithmetic.  The bounded
         ;; (UNSIGNED-BYTE R) declarations are needed so the compiler knows
         ;; the shifted mask result fits in a fixnum too.
         (let ((mask (1- (ash 1 r)))
               (rsh (- 32 r))
               (m0 (gensym "M0")) (m1 (gensym "M1")))
           `(let ((,a0 (the (unsigned-byte 32) ,alo))
                  (,a1 (the (unsigned-byte 32) ,ahi)))
              (declare (type (unsigned-byte 32) ,a0 ,a1))
              (let ((,m0 (logand ,a0 ,mask))
                    (,m1 (logand ,a1 ,mask)))
                (declare (type (unsigned-byte ,r) ,m0 ,m1))
                (values (the (unsigned-byte 32)
                             (logior (ash ,a0 ,(- r))
                                     (ash ,m1 ,rsh)))
                        (the (unsigned-byte 32)
                             (logior (ash ,a1 ,(- r))
                                     (ash ,m0 ,rsh))))))))
        (t
         (let ((s (- r 32)))
           (if (zerop s)
               `(let ((,a0 (the (unsigned-byte 32) ,alo))
                      (,a1 (the (unsigned-byte 32) ,ahi)))
                  (declare (type (unsigned-byte 32) ,a0 ,a1))
                  (values ,a0 ,a1))
               (let ((mask (1- (ash 1 s)))
                     (lsh (- 32 s))
                     (m0 (gensym "M0")) (m1 (gensym "M1")))
                 `(let ((,a0 (the (unsigned-byte 32) ,alo))
                        (,a1 (the (unsigned-byte 32) ,ahi)))
                    (declare (type (unsigned-byte 32) ,a0 ,a1))
                    (let ((,m0 (logand ,a0 ,mask))
                          (,m1 (logand ,a1 ,mask)))
                      (declare (type (unsigned-byte ,s) ,m0 ,m1))
                      (values (the (unsigned-byte 32)
                                   (logior (ash ,a1 ,(- s))
                                           (ash ,m0 ,lsh)))
                              (the (unsigned-byte 32)
                                   (logior (ash ,a0 ,(- s))
                                           (ash ,m1 ,lsh)))))))))))))

  (defmacro pair64-shr (alo ahi n)
    (let ((n (eval n))
          (a0 (gensym)) (a1 (gensym)))
      (if (zerop n)
          `(let ((,a0 (the (unsigned-byte 32) ,alo))
                 (,a1 (the (unsigned-byte 32) ,ahi)))
             (declare (type (unsigned-byte 32) ,a0 ,a1))
             (values ,a0 ,a1))
          (let ((mask (1- (ash 1 n)))
                (m1 (gensym "M1")))
            `(let ((,a0 (the (unsigned-byte 32) ,alo))
                   (,a1 (the (unsigned-byte 32) ,ahi)))
               (declare (type (unsigned-byte 32) ,a0 ,a1))
               (let ((,m1 (logand ,a1 ,mask)))
                 (declare (type (unsigned-byte ,n) ,m1))
                 (values (the (unsigned-byte 32)
                              (logand #xffffffff
                                      (logior (ash ,a0 ,(- n))
                                              (ash ,m1 ,(- 32 n)))))
                         (the (unsigned-byte 32) (ash ,a1 ,(- n)))))))))))

(declaim #+ironclad-unsafe-fast-mod64-arithmetic (inline mod64+ mod64- mod64*)
         (ftype (function ((unsigned-byte 64) (unsigned-byte 64)) (unsigned-byte 64)) mod64+))

(defun mod64+ (a b)
  (declare (type (unsigned-byte 64) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod64+ a b)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (a b)
                (:uint64-t :uint64-t)
                :uint64-t
                "#0 + #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t))
  (ldb (byte 64 0) (+ a b)))

#+sbcl
(define-compiler-macro mod64+ (a b)
  `(ldb (byte 64 0) (+ ,a ,b)))

(defun mod64- (a b)
  (declare (type (unsigned-byte 64) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod64- a b)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (a b)
                (:uint64-t :uint64-t)
                :uint64-t
                "#0 - #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t))
  (ldb (byte 64 0) (- a b)))

#+sbcl
(define-compiler-macro mod64- (a b)
  `(ldb (byte 64 0) (- ,a ,b)))

(defun mod64* (a b)
  (declare (type (unsigned-byte 64) a b))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod64* a b)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (a b)
                (:uint64-t :uint64-t)
                :uint64-t
                "#0 * #1"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t))
  (ldb (byte 64 0) (* a b)))

#+sbcl
(define-compiler-macro mod64* (a b)
  `(ldb (byte 64 0) (* ,a ,b)))

(declaim #+ironclad-unsafe-fast-mod64-arithmetic (inline mod64ash)
         (ftype (function ((unsigned-byte 64) (integer -63 63)) (unsigned-byte 64)) mod64ash))

(defun mod64ash (num count)
  (declare (type (unsigned-byte 64) num)
           (type (integer -63 63) count))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod64ash num count)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (num count)
                (:uint64-t :int8-t)
                :uint64-t
                "(#1 > 0) ? (#0 << #1) : (#0 >> -#1)"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t))
  (ldb (byte 64 0) (ash num count)))

#+sbcl
(define-compiler-macro mod64ash (num count)
  ;; work around SBCL optimizing bug as described by APD:
  ;;  http://www.caddr.com/macho/archives/sbcl-devel/2004-8/3877.html
  `(logand #xffffffffffffffff (ash ,num ,count)))

(declaim #+ironclad-unsafe-fast-mod64-arithmetic (inline mod64lognot)
         (ftype (function ((unsigned-byte 64)) (unsigned-byte 64)) mod64lognot))

(defun mod64lognot (num)
  (declare (type (unsigned-byte 64) num))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%mod64lognot num)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (num)
                (:uint64-t)
                :uint64-t
                "~#0"
                :one-liner t
                :side-effects nil)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t))
  (ldb (byte 64 0) (lognot num)))

#+sbcl
(define-compiler-macro mod64lognot (num)
  `(ldb (byte 64 0) (lognot ,num)))

(declaim #+ironclad-unsafe-fast-mod64-arithmetic (inline rol64 ror64)
         (ftype (function ((unsigned-byte 64) (unsigned-byte 6)) (unsigned-byte 64)) rol64 ror64))

(defun rol64 (a s)
  (declare (type (unsigned-byte 64) a)
           (type (integer 0 64) s))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%rol64 a s)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (a s)
                (:uint64-t :uint8-t)
                :uint64-t
                "(#0 << #1) | (#0 >> (-#1 & 63))"
                :one-liner t
                :side-effects nil)

  #+sbcl
  (sb-rotate-byte:rotate-byte s (byte 64 0) a)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t)
        sbcl)
  (logior (ldb (byte 64 0) (ash a s)) (ash a (- s 64))))

(defun ror64 (a s)
  (declare (type (unsigned-byte 64) a)
           (type (integer 0 64) s))
  #+(and ccl x86-64 ironclad-unsafe-assembly)
  (%ror64 a s)

  #+(and ecl ironclad-unsafe-assembly uint64-t)
  (ffi:c-inline (a s)
                (:uint64-t :uint8-t)
                :uint64-t
                "(#0 << (-#1 & 63)) | (#0 >> #1)"
                :one-liner t
                :side-effects nil)

  #+sbcl
  (sb-rotate-byte:rotate-byte (- s) (byte 64 0) a)

  #-(or (and ccl x86-64 ironclad-unsafe-assembly)
        (and ecl ironclad-unsafe-assembly uint64-t)
        sbcl)
  (rol64 a (- 64 s)))


;;; 64-bit utilities

(declaim #+ironclad-unsafe-fast-mod32-arithmetic
         (inline %add-with-carry %subtract-with-borrow))

;;; The names are taken from sbcl and cmucl's bignum routines.
;;; Naturally, they work the same way (which means %SUBTRACT-WITH-BORROW
;;; is a little weird).
(defun %add-with-carry (x y carry)
  (declare (type (unsigned-byte 32) x y)
           (type (mod 2) carry))
  (let* ((temp (mod32+ x y))
         (temp-carry (if (< temp x) 1 0))
         (result (mod32+ temp carry)))
    (values result (logior temp-carry (if (< result temp) 1 0)))))

(defun %subtract-with-borrow (x y borrow)
  (declare (type (unsigned-byte 32) x y)
           (type (mod 2) borrow))
  (let ((temp (mod32- x y)))
    (cond
      ((zerop borrow)
       (values (mod32- temp 1) (if (< y x) 1 0)))
      (t
       (values temp (logxor (if (< x y) 1 0) 1))))))

;;; efficient 8-byte -> 32-byte buffer copy routines, mostly used by
;;; the hash functions.  we provide big-endian and little-endian
;;; versions.

(declaim (inline fill-block-le-ub8 fill-block-be-ub8))

(declaim (inline copy-to-buffer))
(defun copy-to-buffer (from from-offset count buffer buffer-offset)
  "Copy a partial segment from input vector from starting at
from-offset and copying count elements into the 64 byte buffer
starting at buffer-offset."
  (declare (type index from-offset)
           (type (integer 0 127) count buffer-offset)
           (type simple-octet-vector from)
           (type simple-octet-vector buffer)
           #.(burn-baby-burn))
  #+cmu
  (kernel:bit-bash-copy
   from (+ (* vm:vector-data-offset vm:word-bits) (* from-offset vm:byte-bits))
   buffer (+ (* vm:vector-data-offset vm:word-bits)
             (* buffer-offset vm:byte-bits))
   (* count vm:byte-bits))
  #+sbcl
  (sb-kernel:ub8-bash-copy from from-offset buffer buffer-offset count)
  #-(or cmu sbcl)
  (loop for buffer-index of-type (integer 0 64) from buffer-offset
        for from-index of-type fixnum from from-offset
        below (+ from-offset count)
        do
        (setf (aref buffer buffer-index) (aref from from-index))))

(defun fill-block-ub8-le (block buffer offset)
  "Convert a complete 64 (UNSIGNED-BYTE 8) input BUFFER starting from
OFFSET into the given (UNSIGNED-BYTE 32) BLOCK."
  (declare (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (type (simple-array (unsigned-byte 32) (16)) block)
           (type simple-octet-vector buffer))
  #+(and :cmu :little-endian)
  (kernel:bit-bash-copy
   buffer (+ (* vm:vector-data-offset vm:word-bits) (* offset vm:byte-bits))
   block (* vm:vector-data-offset vm:word-bits)
   (* 64 vm:byte-bits))
  #+(and :sbcl :little-endian)
  (sb-kernel:ub8-bash-copy buffer offset block 0 64)
  #-(or (and :sbcl :little-endian) (and :cmu :little-endian))
  (loop for i of-type (integer 0 16) from 0
        for j of-type (integer 0 #.array-dimension-limit)
        from offset to (+ offset 63) by 4
        do
        (setf (aref block i) (ub32ref/le buffer j)))
  (values))

(defun fill-block-ub8-be (block buffer offset)
  "Convert a complete 64 (unsigned-byte 8) input vector segment
starting from offset into the given 16 word SHA1 block.  Calling this function
without subsequently calling EXPAND-BLOCK results in undefined behavior."
  (declare (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (type (simple-array (unsigned-byte 32) (*)) block)
           (type simple-octet-vector buffer))
  ;; convert to 32-bit words
  #+(and :cmu :big-endian)
  (kernel:bit-bash-copy
   buffer (+ (* vm:vector-data-offset vm:word-bits)
             (* offset vm:byte-bits))
   block (* vm:vector-data-offset vm:word-bits)
   (* 64 vm:byte-bits))
  #+(and :sbcl :big-endian)
  (sb-kernel:ub8-bash-copy buffer offset block 0 64)
  #+(and ecl (not ecl-bytecmp))
  (ffi:c-inline (block buffer offset)
                (t t :unsigned-int)
                :void
                "{
uint32_t *out = (#0)->array.self.b32;
uint8_t *in = (#1)->array.self.b8 + #2;
int i;
for (i = 0; i < 16; i++)
  out[i] = ((uint32_t) in[4 * i] << 24)
         | ((uint32_t) in[4 * i + 1] << 16)
         | ((uint32_t) in[4 * i + 2] << 8)
         | (uint32_t) in[4 * i + 3];
}"
                :side-effects t)
  #-(or (and :sbcl :big-endian) (and :cmu :big-endian)
        (and ecl (not ecl-bytecmp)))
  (loop for i of-type (integer 0 16) from 0
        for j of-type (integer 0 #.array-dimension-limit)
        from offset to (+ offset 63) by 4
        do (setf (aref block i) (ub32ref/be buffer j)))
  (values))

(defun fill-block-ub8-le/64 (block buffer offset)
  "Convert a complete 128 (unsigned-byte 8) input vector segment
starting from offset into the given 16 qword SHA1 block.  Calling this
function without subsequently calling EXPAND-BLOCK results in undefined
behavior."
  (declare (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (type (simple-array (unsigned-byte 64) (*)) block)
           (type simple-octet-vector buffer)
           #.(burn-baby-burn))
  ;; convert to 64-bit words
  #+(and :cmu :little-endian :64-bit)
  (kernel:bit-bash-copy
   buffer (+ (* vm:vector-data-offset vm:word-bits)
             (* offset vm:byte-bits))
   block (* vm:vector-data-offset vm:word-bits)
   (* 64 vm:byte-bits))
  #+(and :sbcl :little-endian :64-bit)
  (sb-kernel:ub8-bash-copy buffer offset block 0 64)
  #-(or (and :sbcl :little-endian :64-bit) (and :cmu :little-endian :64-bit))
  (loop for i of-type (integer 0 8) from 0
        for j of-type (integer 0 #.array-dimension-limit)
        from offset to (+ offset 63) by 8
        do (setf (aref block i) (ub64ref/le buffer j)))
  (values))

(defun fill-block-ub8-be/64-8 (block buffer offset)
  "Convert a complete 64 (unsigned-byte 8) input vector segment starting at
OFFSET into the given eight-qword big-endian block."
  (declare (type (integer 0 #.(- array-dimension-limit 64)) offset)
           (type (simple-array (unsigned-byte 64) (*)) block)
           (type simple-octet-vector buffer)
           #.(burn-baby-burn))
  (loop for i of-type (integer 0 8) from 0
        for j of-type (integer 0 #.array-dimension-limit)
        from offset to (+ offset 63) by 8
        do (setf (aref block i) (ub64ref/be buffer j)))
  (values))

(defun fill-block-ub8-be/64 (block buffer offset)
  "Convert a complete 128 (unsigned-byte 8) input vector segment
starting from offset into the given 16 qword SHA1 block.  Calling this
function without subsequently calling EXPAND-BLOCK results in undefined
behavior."
  (declare (type (integer 0 #.(- array-dimension-limit 128)) offset)
           (type (simple-array (unsigned-byte 64) (*)) block)
           (type simple-octet-vector buffer)
           #.(burn-baby-burn))
  ;; convert to 64-bit words
  #+(and :cmu :big-endian :64-bit)
  (kernel:bit-bash-copy
   buffer (+ (* vm:vector-data-offset vm:word-bits)
             (* offset vm:byte-bits))
   block (* vm:vector-data-offset vm:word-bits)
   (* 128 vm:byte-bits))
  #+(and :sbcl :big-endian :64-bit)
  (sb-kernel:ub8-bash-copy buffer offset block 0 128)
  #-(or (and :sbcl :big-endian) (and :cmu :big-endian))
  (loop for i of-type (integer 0 16) from 0
        for j of-type (integer 0 #.array-dimension-limit)
        from offset to (+ offset 127) by 8
        do (setf (aref block i) (ub64ref/be buffer j)))
  (values))

(defun xor-block (block-length input-block1 input-block1-start input-block2 input-block2-start output-block output-block-start)
  (declare (type (simple-array (unsigned-byte 8) (*)) input-block1 input-block2 output-block)
           (type index block-length input-block1-start input-block2-start output-block-start)
           #.(burn-baby-burn))
  (macrolet ((xor-bytes (size xor-form)
               `(loop until (< block-length ,size) do
                  ,xor-form
                  (incf output-block-start ,size)
                  (incf input-block1-start ,size)
                  (incf input-block2-start ,size)
                  (decf block-length ,size))))
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    (xor-bytes 16 (xor128 input-block1 input-block1-start
                          input-block2 input-block2-start
                          output-block output-block-start))
    #+(and sbcl x86-64)
    (xor-bytes 8 (setf (ub64ref/le output-block output-block-start)
                       (logxor (ub64ref/le input-block1 input-block1-start)
                               (ub64ref/le input-block2 input-block2-start))))
    #+(and sbcl (or x86 x86-64))
    (xor-bytes 4 (setf (ub32ref/le output-block output-block-start)
                       (logxor (ub32ref/le input-block1 input-block1-start)
                               (ub32ref/le input-block2 input-block2-start))))
    (xor-bytes 1 (setf (aref output-block output-block-start)
                       (logxor (aref input-block1 input-block1-start)
                               (aref input-block2 input-block2-start))))))

(define-compiler-macro xor-block (&whole form &environment env block-length input-block1 input-block1-start input-block2 input-block2-start output-block output-block-start)
  (declare (ignorable env block-length input-block1 input-block1-start input-block2 input-block2-start output-block output-block-start))
  (cond
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    ((and (constantp block-length env)
          (= block-length 16))
     `(xor128 ,input-block1 ,input-block1-start
              ,input-block2 ,input-block2-start
              ,output-block ,output-block-start))
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    ((and (constantp block-length env)
          (zerop (mod block-length 16)))
     (let ((i (gensym)))
       `(loop for ,i from 0 below ,block-length by 16 do
          (xor128 ,input-block1 (+ ,input-block1-start ,i)
                  ,input-block2 (+ ,input-block2-start ,i)
                  ,output-block (+ ,output-block-start ,i)))))
    #+(and sbcl x86-64)
    ((and (constantp block-length env)
          (= block-length 8))
     `(setf (ub64ref/le ,output-block ,output-block-start)
            (logxor (ub64ref/le ,input-block1 ,input-block1-start)
                    (ub64ref/le ,input-block2 ,input-block2-start))))
    #+(and sbcl (or x86 x86-64))
    ((and (constantp block-length env)
          (= block-length 4))
     `(setf (ub32ref/le ,output-block ,output-block-start)
            (logxor (ub32ref/le ,input-block1 ,input-block1-start)
                    (ub32ref/le ,input-block2 ,input-block2-start))))
    #+(and sbcl x86)
    ((and (constantp block-length env)
          (zerop (mod block-length 4)))
     (let ((i (gensym)))
       `(loop for ,i from 0 below ,block-length by 4 do
          (setf (ub32ref/le ,output-block (+ ,output-block-start ,i))
                (logxor (ub32ref/le ,input-block1 (+ ,input-block1-start ,i))
                        (ub32ref/le ,input-block2 (+ ,input-block2-start ,i)))))))
    (t
     form)))

(defun copy-block (block-length input-block input-block-start output-block output-block-start)
  (declare (type (simple-array (unsigned-byte 8) (*)) input-block output-block)
           (type index block-length input-block-start output-block-start)
           #.(burn-baby-burn))
  (macrolet ((copy-bytes (size copy-form)
               `(loop until (< block-length ,size) do
                      ,copy-form
                      (incf input-block-start ,size)
                      (incf output-block-start ,size)
                      (decf block-length ,size))))
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    (copy-bytes 16 (mov128 input-block input-block-start
                           output-block output-block-start))
    #+(and sbcl x86-64)
    (copy-bytes 8 (setf (ub64ref/le output-block output-block-start)
                        (ub64ref/le input-block input-block-start)))
    #+(and sbcl (or x86 x86-64))
    (copy-bytes 4 (setf (ub32ref/le output-block output-block-start)
                        (ub32ref/le input-block input-block-start)))
    (replace output-block input-block
             :start1 output-block-start :end1 (+ output-block-start block-length)
             :start2 input-block-start :end2 (+ input-block-start block-length))))

(define-compiler-macro copy-block (&whole form &environment env
                                          block-length
                                          input-block input-block-start
                                          output-block output-block-start)
  (declare (ignorable env block-length input-block input-block-start output-block output-block-start))
  (cond
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    ((and (constantp block-length env)
          (= block-length 16))
     `(mov128  ,input-block ,input-block-start
               ,output-block ,output-block-start))
    #+(and sbcl x86-64 ironclad-unsafe-assembly)
    ((and (constantp block-length env)
          (zerop (mod block-length 16)))
     (let ((i (gensym)))
       `(loop for ,i from 0 below ,block-length by 16 do
          (mov128 ,input-block (+ ,input-block-start ,i)
                  ,output-block (+ ,output-block-start ,i)))))
    #+(and sbcl x86-64)
    ((and (constantp block-length env)
          (= block-length 8))
     `(setf (ub64ref/le ,output-block ,output-block-start)
            (ub64ref/le ,input-block ,input-block-start)))
    #+(and sbcl (or x86 x86-64))
    ((and (constantp block-length env)
          (= block-length 4))
     `(setf (ub32ref/le ,output-block ,output-block-start)
            (ub32ref/le ,input-block ,input-block-start)))
    #+(and sbcl x86)
    ((and (constantp block-length env)
          (zerop (mod block-length 4)))
     (let ((i (gensym)))
       `(loop for ,i from 0 below ,block-length by 4 do
          (setf (ub32ref/le ,output-block (+ ,output-block-start ,i))
                (ub32ref/le ,input-block (+ ,input-block-start ,i))))))
    (t
     form)))
