;;; -*- Gerbil -*-
(import :std/error :std/interface)
(export (interface-out DoublyLinked)
        DoublyLinkedList? new-doubly-linked-list
        doubly-linked-append! doubly-linked-prepend! LinkedNode LinkedNode?)

;; Nodes are opaque handles. #f marks either end of a traversal.
(deftype @LinkedNode LinkedNode)
(defstruct LinkedNode ((owner : :t) (value : :t) (prev :- @LinkedNode) (next :- @LinkedNode)) final: #t)
(interface DoublyLinked
  (first)
  (last)
  (next (node : LinkedNode))
  (previous (node : LinkedNode))
  (value (node : LinkedNode))
  (unlink! (node : LinkedNode)) => :void)

(defstruct DoublyLinkedList ((head :- LinkedNode) (tail :- LinkedNode)) final: #t)
(def (new-doubly-linked-list)
  => DoublyLinkedList
  (make-DoublyLinkedList #f #f))

(def (check-owner xs node)
  (unless (eq? xs (LinkedNode-owner node))
    (raise-contract-violation DoublyLinked "Node does not belong to this list")))

(def (doubly-linked-append! (xs : DoublyLinkedList) (value : :t))
  => LinkedNode
  (let* ((tail xs.tail) (node (make-LinkedNode xs value tail #f)))
    (if tail (LinkedNode-next-set! tail node) (set! xs.head node))
    (set! xs.tail node)
    node))

(def (doubly-linked-prepend! (xs : DoublyLinkedList) (value : :t))
  => LinkedNode
  (let* ((head xs.head) (node (make-LinkedNode xs value #f head)))
    (if head (LinkedNode-prev-set! head node) (set! xs.tail node))
    (set! xs.head node)
    node))

(def (unlink! (xs : DoublyLinkedList) node)
  (check-owner xs node)
  (let ((prev (LinkedNode-prev node)) (next (LinkedNode-next node)))
    (if prev (LinkedNode-next-set! prev next) (set! xs.head next))
    (if next (LinkedNode-prev-set! next prev) (set! xs.tail prev))
    (LinkedNode-owner-set! node #f)
    (LinkedNode-prev-set! node #f)
    (LinkedNode-next-set! node #f)
    (LinkedNode-value-set! node #f)))

(implement DoublyLinked DoublyLinkedList
  (first DoublyLinkedList-head)
  (last DoublyLinkedList-tail)
  (next (lambda (xs n) (check-owner xs n) (LinkedNode-next n)))
  (previous (lambda (xs n) (check-owner xs n) (LinkedNode-prev n)))
  (value (lambda (xs n) (check-owner xs n) (LinkedNode-value n)))
  (unlink! unlink!))
