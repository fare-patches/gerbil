;;; -*- Gerbil -*-
(import :std/error :std/interface :std/iter/interface :std/iter/iterators
        :std/struct/doubly-linked-list
        (only-in :std/struct/doubly-linked doubly-linked-nodes->list))
(export OrderedHashTable? new-ordered-hash-table
        ordered-hash->list ordered-hash-keys ordered-hash-values)

(defstruct (OrderedHashTable DoublyLinkedList) ((index : HashTable)) final: #t)
(defstruct (OrderedHashEntry DoublyLinkedBox) ((key : :t)) final: #t)

(def (new-table (index : HashTable))
  => OrderedHashTable
  (unless (zero? (hash-length index))
    (raise-contract-violation new-ordered-hash-table "Expected an empty hash table as index"))
  (let (ht (make-OrderedHashTable #f #f index))
    (using (ht :- OrderedHashTable)
      (set! ht.prev ht)
      (set! ht.next ht))
    ht))

(def* new-ordered-hash-table
  (() => OrderedHashTable (new-table (make-hash-table)))
  (((index : HashTable)) => OrderedHashTable (new-table index)))

(def (lookup (ht : OrderedHashTable) key default)
  (cond ((hash-get ht.index key) => unsafe-doubly-linked-value)
        (else default)))

(def (put! (ht : OrderedHashTable) key value)
  (cond
   ((hash-get ht.index key)
    => (lambda (n) (using (n :- OrderedHashEntry) (set! n.value value))))
   (else
    (let (entry (make-OrderedHashEntry #f #f value key))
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
  (HashTable (new-table (HashTable-new ht.index hint))))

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
    (raise-contract-violation DoublyLinked "Expected an entry in this table")))

(def (entry-pair (entry : OrderedHashEntry))
  (cons entry.key entry.value))

;; The head is the concrete table even for hash-copy and hash-new wrappers.
(def (collect-entries (ht : DoublyLinked) (project : :procedure))
  => :list
  (let (head (ht.head))
    (unless (OrderedHashTable? head)
      (raise-contract-violation OrderedHashTable "Expected an ordered hash table"))
    (doubly-linked-nodes->list head project)))

(def (ordered-hash->list (ht : DoublyLinked))
  => :list
  (collect-entries ht entry-pair))

(def (ordered-hash-keys (ht : DoublyLinked))
  => :list
  (collect-entries ht OrderedHashEntry-key))

(def (ordered-hash-values (ht : DoublyLinked))
  => :list
  (collect-entries ht unsafe-doubly-linked-value))

(implement DoublyLinked OrderedHashTable
  (head (lambda (ht) ht))
  (to-list (lambda (ht) (doubly-linked-nodes->list ht entry-pair)))
  (first (lambda ((ht : OrderedHashTable)) ht.next))
  (last (lambda ((ht : OrderedHashTable)) ht.prev))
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
