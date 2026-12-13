;;; -*- Gerbil -*-
(import :std/error :std/interface :std/iter/interface :std/struct/doubly-linked)
(export (interface-out DoublyLinkedSequence)
        DoublyLinkedList DoublyLinkedList? new-doubly-linked-list
        DoublyLinkedNode DoublyLinkedNode? DoublyLinkedBox DoublyLinkedBox?
        unsafe-doubly-linked-insert-before!
        doubly-linked->list
        doubly-linked-append! doubly-linked-prepend!
        doubly-linked-transfer! unsafe-doubly-linked-transfer!
        doubly-linked-concatenate! doubly-linked-splice!
        unsafe-doubly-linked-concatenate! unsafe-doubly-linked-splice!
        unsafe-doubly-linked-next unsafe-doubly-linked-previous
        unsafe-doubly-linked-value unsafe-doubly-linked-unlink!)

(defstruct (DoublyLinkedBox DoublyLinkedNode) ((value : :t)) constructor: :init!)
(defmethod {:init! DoublyLinkedBox}
  (lambda (self value) (struct-instance-init! self self self value)))
(defstruct (DoublyLinkedList DoublyLinkedNode) () constructor: :init!)
(defmethod {:init! DoublyLinkedList}
  (lambda (self) (struct-instance-init! self self self)))

(interface DoublyLinkedSequence
  (head)
  (to-list) => :list
  (first)
  (last)
  (next (node : DoublyLinkedNode))
  (previous (node : DoublyLinkedNode))
  (value (node : DoublyLinkedNode))
  (unlink! (node : DoublyLinkedNode)) => :void)

(def doubly-linked->list DoublyLinkedSequence-to-list)

(def (new-doubly-linked-list) => DoublyLinkedList (make-DoublyLinkedList))

;; Indexed subclasses must keep their own index synchronized.
(def (check-list xs)
  (unless (eq? (class-of xs) DoublyLinkedList::t)
    (raise-contract-violation DoublyLinkedSequence "Expected a plain doubly linked list")))

;; Membership follows the current ring, even after unchecked range transfers.
(def (check-member head node)
  (unless (eq? head node)
    (let loop ((cur (DoublyLinkedNode-next head)))
      (cond ((eq? cur head)
             (raise-contract-violation DoublyLinkedSequence "Node does not belong to this list"))
            ((eq? cur node) (void))
            (else (loop (DoublyLinkedNode-next cur)))))))

(def (check-element head node)
  (when (eq? head node)
    (raise-contract-violation DoublyLinkedSequence "Expected a data node, got the list head"))
  (check-member head node))

(def (insert-before! pos value)
  => DoublyLinkedBox
  (let (n (make-DoublyLinkedBox value))
    (unsafe-doubly-linked-insert-before! pos n)
    n))

(def (doubly-linked-append! (xs : DoublyLinkedList) value)
  => DoublyLinkedBox
  (check-list xs)
  (insert-before! xs value))

(def (doubly-linked-prepend! (xs : DoublyLinkedList) value)
  => DoublyLinkedBox
  (check-list xs)
  (insert-before! (DoublyLinkedNode-next xs) value))

(def unsafe-doubly-linked-next DoublyLinkedNode-next)
(def unsafe-doubly-linked-previous DoublyLinkedNode-prev)
(def unsafe-doubly-linked-value DoublyLinkedBox-value)

(def (unsafe-doubly-linked-transfer! (dst-before : DoublyLinkedNode)
                                    (src-start : DoublyLinkedNode)
                                    (src-end : DoublyLinkedNode))
  => :void
  (unless (eq? src-start src-end)
    ;; Close [src-start, src-end) into a ring, then join it to the destination.
    (doubly-linked-swap-predecessors! src-start src-end)
    (doubly-linked-swap-predecessors! src-start dst-before))
  (void))

(def (check-distinct dst src)
  (check-list dst)
  (check-list src)
  (when (eq? dst src)
    (raise-contract-violation doubly-linked-transfer! "Source and destination must differ")))

(def (doubly-linked-transfer! (dst : DoublyLinkedList) (src : DoublyLinkedList)
                             (src-start : DoublyLinkedNode)
                             (src-end : DoublyLinkedNode := src)
                             (dst-before : DoublyLinkedNode := dst))
  => :void
  (check-distinct dst src)
  (check-member dst dst-before)
  (check-member src src-start)
  (let loop ((cur src-start))
    (cond ((eq? cur src-end)
           (unsafe-doubly-linked-transfer! dst-before src-start src-end))
          ((eq? cur src)
           (raise-contract-violation doubly-linked-transfer!
             "Range end is not reachable before crossing the source head"))
          (else (loop (DoublyLinkedNode-next cur))))))

(def (unsafe-doubly-linked-concatenate! (dst : DoublyLinkedList) (src : DoublyLinkedList))
  => :void
  (unsafe-doubly-linked-transfer! dst (DoublyLinkedNode-next src) src))

(def (doubly-linked-concatenate! (dst : DoublyLinkedList) (src : DoublyLinkedList))
  => :void
  (check-distinct dst src)
  (unsafe-doubly-linked-concatenate! dst src))

(def (unsafe-doubly-linked-splice! (src : DoublyLinkedList) (start : DoublyLinkedNode)
                                   (end : DoublyLinkedNode := src))
  => DoublyLinkedList
  (let (dst (new-doubly-linked-list))
    (unsafe-doubly-linked-transfer! dst start end)
    dst))

(def (doubly-linked-splice! (src : DoublyLinkedList) (start : DoublyLinkedNode)
                            (end : DoublyLinkedNode := src))
  => DoublyLinkedList
  (let (dst (new-doubly-linked-list))
    (doubly-linked-transfer! dst src start end)
    dst))

(implement DoublyLinkedSequence DoublyLinkedList
  (head (lambda (xs) xs))
  (to-list (lambda (xs) (doubly-linked-nodes->list xs.next DoublyLinkedBox-value xs)))
  (first (lambda ((xs : DoublyLinkedList)) (DoublyLinkedNode-next xs)))
  (last (lambda ((xs : DoublyLinkedList)) (DoublyLinkedNode-prev xs)))
  (next (lambda ((xs : DoublyLinkedList) n) (check-member xs n) (DoublyLinkedNode-next n)))
  (previous (lambda ((xs : DoublyLinkedList) n) (check-member xs n) (DoublyLinkedNode-prev n)))
  (value (lambda ((xs : DoublyLinkedList) n) (check-element xs n) (DoublyLinkedBox-value n)))
  (unlink! (lambda ((xs : DoublyLinkedList) n)
             (check-list xs)
             (check-element xs n)
             (unsafe-doubly-linked-unlink! n))))

(defstruct ListCursor (head node) final: #t)

(implement Iterator ListCursor
  (next!
   (lambda (self)
     (let (node self.node)
       (if (eq? node self.head)
         #!eof
         (begin
           (set! self.node (DoublyLinkedNode-next node))
           (DoublyLinkedBox-value node)))))))

(implement Iterable DoublyLinkedList
  (iter (lambda (xs) (Iterator (make-ListCursor xs xs.next)))))
