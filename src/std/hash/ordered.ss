;;; -*- Gerbil -*-
(import :std/error :std/interface :std/iter/interface :std/iter/iterators
        :std/struct/doubly-linked-list
        (only-in :std/struct/doubly-linked doubly-linked-nodes->list))
(export OrderedHashTable? new-ordered-hash-table list->ordered-hash-table
        ordered-hash->list ordered-hash-keys ordered-hash-values)

(defstruct (OrderedHashTable DoublyLinkedList) ((index : HashTable))
  constructor: :init! final: #t)
(defmethod {:init! OrderedHashTable}
  (lambda (self index) (struct-instance-init! self self self index)))

(defstruct (OrderedHashEntry DoublyLinkedBox) ((key : :t))
  constructor: :init! final: #t)
(defmethod {:init! OrderedHashEntry}
  (lambda (self key value) (struct-instance-init! self self self value key)))

(def (new-ordered-hash-table (index : HashTable := (make-hash-table)))
  => OrderedHashTable
  (unless (zero? (hash-length index))
    (raise-contract-violation new-ordered-hash-table "Expected an empty hash table as index"))
  (make-OrderedHashTable index))

(def (list->ordered-hash-table (entries : :list)
                               index: (index : HashTable := (make-hash-table)))
  => OrderedHashTable
  (let (ht (new-ordered-hash-table index))
    (list->hash-table! entries (HashTable ht))
    ht))

(def (lookup (ht : OrderedHashTable) key default)
  (cond ((hash-get ht.index key) => unsafe-doubly-linked-value)
        (else default)))

(def (put! (ht : OrderedHashTable) key value)
  (cond
   ((hash-get ht.index key)
    => (lambda ((n :- OrderedHashEntry)) (set! n.value value)))
   (else
    (let (entry (make-OrderedHashEntry key value))
      (hash-put! ht.index key entry)
      (unsafe-doubly-linked-insert-before! ht entry)))))

(def (remove-entry! (ht : OrderedHashTable) (entry : OrderedHashEntry))
  => :void
  (hash-remove! ht.index entry.key)
  (unsafe-doubly-linked-unlink! entry))

(def (walk (ht : OrderedHashTable) (proc : :procedure))
  (let loop ((node ht.next))
    (unless (eq? node ht)
      (using (entry node :- OrderedHashEntry)
        (let (next entry.next)
          (proc entry.key entry.value)
          (loop next))))))

(def (fresh (ht : OrderedHashTable) hint)
  => HashTable
  (HashTable (new-ordered-hash-table (HashTable-new ht.index hint))))

(implement HashTable OrderedHashTable
  (ref lookup)
  (set! put!)
  (update! (lambda (ht key proc default)
             (put! ht key (proc (lookup ht key default)))))
  (delete! (lambda ((ht : OrderedHashTable) key)
             (cond ((hash-get ht.index key) => (cut remove-entry! ht <>)))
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
              (unless (eq? ht.next ht)
                (unsafe-doubly-linked-unlink! ht.next)
                (loop)))
            (void))))

;; A replacement can reuse the same key after removal. Check node identity.
(def (check-entry (ht : OrderedHashTable) node)
  (unless (and (OrderedHashEntry? node)
               (eq? node (hash-get ht.index (OrderedHashEntry-key node))))
    (raise-contract-violation DoublyLinkedSequence "Expected an entry in this table")))

(def (entry-pair (entry : OrderedHashEntry))
  (cons entry.key entry.value))

;; The head is the concrete table even for hash-copy and hash-new wrappers.
(def (collect-entries (ht : DoublyLinkedSequence) (project : :procedure))
  => :list
  (let (head (ht.head))
    (unless (OrderedHashTable? head)
      (raise-contract-violation OrderedHashTable "Expected an ordered hash table"))
    (doubly-linked-nodes->list (unsafe-doubly-linked-next head) project head)))

(def ordered-hash->list doubly-linked->list)

(def (ordered-hash-keys (ht : DoublyLinkedSequence))
  => :list
  (collect-entries ht OrderedHashEntry-key))

(def (ordered-hash-values (ht : DoublyLinkedSequence))
  => :list
  (collect-entries ht unsafe-doubly-linked-value))

(implement DoublyLinkedSequence OrderedHashTable
  ;; Inherit head, first and last. Indexed membership and removal differ.
  (to-list (lambda (ht) (doubly-linked-nodes->list ht.next entry-pair ht)))
  (next (lambda (ht n)
          (unless (eq? ht n) (check-entry ht n))
          (unsafe-doubly-linked-next n)))
  (previous (lambda (ht n)
              (unless (eq? ht n) (check-entry ht n))
              (unsafe-doubly-linked-previous n)))
  (value (lambda (ht n)
           (check-entry ht n)
           (entry-pair n)))
  (unlink! (lambda (ht n)
             (check-entry ht n)
             (remove-entry! ht n))))

(implement Iterable OrderedHashTable
  (iter (lambda (ht) (in-hash ht))))
