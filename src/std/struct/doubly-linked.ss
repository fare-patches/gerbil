;;; -*- Gerbil -*-
(export DoublyLinkedNode DoublyLinkedNode? DoublyLinkedNode-next DoublyLinkedNode-prev
        doubly-linked-swap-predecessors!
        unsafe-doubly-linked-insert-before! unsafe-doubly-linked-unlink!)

(deftype @DoublyLinkedNode DoublyLinkedNode)
(defstruct DoublyLinkedNode ((prev :- @DoublyLinkedNode) (next :- @DoublyLinkedNode)))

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
