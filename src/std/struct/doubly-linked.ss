;;; -*- Gerbil -*-
(import :std/error)
(export DoublyLinkedNode DoublyLinkedNode? DoublyLinkedNode-next DoublyLinkedNode-prev
        doubly-linked-swap-predecessors! doubly-linked-nodes->list
        unsafe-doubly-linked-insert-before! unsafe-doubly-linked-unlink!)

(deftype @DoublyLinkedNode DoublyLinkedNode)
(defstruct DoublyLinkedNode ((prev :- @DoublyLinkedNode) (next :- @DoublyLinkedNode))
  constructor: :init!)

(defmethod {:init! DoublyLinkedNode}
  (lambda (self) (struct-instance-init! self self self)))

(def (link! left right)
  (DoublyLinkedNode-next-set! left right)
  (DoublyLinkedNode-prev-set! right left))

(def (unsafe-doubly-linked-insert-before! (pos : DoublyLinkedNode) (node : DoublyLinkedNode))
  => :void
  (link! pos.prev node)
  (link! node pos)
  (void))

(def (unsafe-doubly-linked-unlink! (node : DoublyLinkedNode))
  => :void
  (link! node.prev node.next)
  (link! node node)
  (void))

(def (doubly-linked-swap-predecessors! (a : DoublyLinkedNode) (b : DoublyLinkedNode))
  => :void
  (let ((left a.prev) (right b.prev))
    (link! left b)
    (link! right a)
    (void)))

(def (doubly-linked-nodes->list (start : DoublyLinkedNode) (project : :procedure)
                               (end :? DoublyLinkedNode := #f))
  => :list
  ;; An omitted end means one full turn. Equal explicit bounds are empty.
  (if (eq? start end)
    []
    (let loop ((node (DoublyLinkedNode-prev (or end start))) (result [] :- :list))
      => :list
      (when (eq? node end)
        (raise-contract-violation doubly-linked-nodes->list
          "Range endpoints belong to different rings"))
      (let (out (cons (project node) result))
        (if (eq? node start) out (loop (DoublyLinkedNode-prev node) out))))))
