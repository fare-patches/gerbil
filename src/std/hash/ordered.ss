;;; -*- Gerbil -*-
(import :std/interface :std/struct/doubly-linked-list)
(export OrderedHashTable? new-ordered-hash-table)

(defstruct OrderedHashTable ((index : HashTable) (order : :t)) final: #t)

(def* new-ordered-hash-table
  (() => OrderedHashTable
   (make-OrderedHashTable (make-hash-table) (new-doubly-linked-list)))
  (((prototype : HashTable)) => OrderedHashTable
   (make-OrderedHashTable (hash-new prototype) (new-doubly-linked-list))))

(def (lookup (ht : OrderedHashTable) key default)
  (cond ((hash-get ht.index key)
         => (lambda (n) (cdr (DoublyLinked-value ht.order n))))
        (else default)))

(def (put! (ht : OrderedHashTable) key value)
  (cond
   ((hash-get ht.index key)
    => (lambda (n) (set-cdr! (DoublyLinked-value ht.order n) value)))
   (else
    (let (node (doubly-linked-append! ht.order (cons key value)))
      (with-catch
       (lambda (e) (DoublyLinked-unlink! ht.order node) (raise e))
       (lambda () (hash-put! ht.index key node)))))))

(def (unlink! (ht : OrderedHashTable) node)
  (let (entry (DoublyLinked-value ht.order node))
    (hash-remove! ht.index (car entry))
    (DoublyLinked-unlink! ht.order node)))

(def (walk (ht : OrderedHashTable) proc)
  (let loop ((node (DoublyLinked-first ht.order)))
    (when node
      (let ((next (DoublyLinked-next ht.order node))
            (entry (DoublyLinked-value ht.order node)))
        (proc (car entry) (cdr entry))
        (loop next)))))

(def (fresh (ht : OrderedHashTable) hint)
  => HashTable
  (HashTable
   (make-OrderedHashTable (HashTable-new ht.index hint) (new-doubly-linked-list))))

(implement HashTable OrderedHashTable
  (ref lookup)
  (set! put!)
  (update! (lambda (ht key proc default)
             (put! ht key (proc (lookup ht key default)))))
  (delete! (lambda ((ht : OrderedHashTable) key)
             (cond ((hash-get ht.index key) => (cut unlink! ht <>)))
             (void)))
  (for-each walk)
  (length (lambda ((ht : OrderedHashTable)) (hash-length ht.index)))
  (new fresh)
  (copy (lambda (ht)
          (let (copy (fresh ht #f))
            (walk ht (cut hash-put! copy <> <>))
            copy)))
  (clear! (lambda ((ht : OrderedHashTable))
            (hash-clear! ht.index)
            (let loop ()
              (cond ((DoublyLinked-first ht.order)
                     => (lambda (n) (DoublyLinked-unlink! ht.order n) (loop)))))
            (void))))

(implement DoublyLinked OrderedHashTable
  (first (lambda ((ht : OrderedHashTable)) (DoublyLinked-first ht.order)))
  (last (lambda ((ht : OrderedHashTable)) (DoublyLinked-last ht.order)))
  (next (lambda ((ht : OrderedHashTable) n) (DoublyLinked-next ht.order n)))
  (previous (lambda ((ht : OrderedHashTable) n) (DoublyLinked-previous ht.order n)))
  (value (lambda ((ht : OrderedHashTable) n)
           (let (entry (DoublyLinked-value ht.order n))
             (cons (car entry) (cdr entry)))))
  (unlink! unlink!))
