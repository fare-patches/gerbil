# Insertion-ordered hash tables

```scheme
(import :std/hash/ordered)
```

An `OrderedHashTable` implements `HashTable`, `Iterable` and
`DoublyLinkedSequence`. Both `hash-for-each` and iteration visit bindings
in insertion order. Replacing a value preserves the position and original
key object. Deleting and reinserting appends.

## new-ordered-hash-table

```scheme
(new-ordered-hash-table (index : HashTable := (make-hash-table)))
  => OrderedHashTable
```

Create an empty table. Each call without an argument creates a fresh
`equal?` index. A nonempty index raises `ContractViolation` without mutation.
On success the table takes exclusive ownership of the supplied mutable
index. Do not reuse it. The index must accept internal entry objects as
values. Weak tables are unsupported because the list retains all bindings.

```scheme
(def ht (new-ordered-hash-table (make-hash-table-eq)))
(hash-put! ht 'b 1)
(hash-put! ht 'a 2)
(hash-put! ht 'b 3)
(ordered-hash->list ht) ;; => ((b . 3) (a . 2))
```

`hash-new` and `hash-copy` create independent indexes via `HashTable-new`.
The copy is shallow and preserves order. With a conventional index, lookup,
insertion and removal take expected constant time.

## list->ordered-hash-table

```scheme
(list->ordered-hash-table (entries : :list)
                          index: (index : HashTable := (make-hash-table)))
  => OrderedHashTable
```

Insert the `(key . value)` pairs of an association list from left to right.
The first occurrence of a key determines its position and the last supplies
its value. The optional empty index has the same ownership requirements
as for `new-ordered-hash-table`. Pass `(make-hash-table-eq)` or
`(make-hash-table-eqv)` to select `eq?` or `eqv?` comparison.

```scheme
(def t (list->ordered-hash-table '((b . 1) (a . 2) (b . 3))
                                 index: (make-hash-table-eq)))
(ordered-hash->list t) ;; => ((b . 3) (a . 2))
```

To add bindings to an existing table, pass its interface wrapper to the
runtime's `list->hash-table!`. Updates take effect as each pair is read.

```scheme
(import (only-in :gerbil/runtime/hash HashTable))
(list->hash-table! '((a . 4) (c . 5)) (HashTable t))
(ordered-hash->list t) ;; => ((b . 3) (a . 4) (c . 5))
```

## OrderedHashTable?

```scheme
(OrderedHashTable? obj) => :boolean
```

Test for a concrete ordered table. The interface wrappers returned by
`hash-new` and `hash-copy` support the operations below but do not satisfy
this concrete type predicate.

## ordered-hash->list

```scheme
(ordered-hash->list (ht : DoublyLinkedSequence)) => :list
```

Both `ordered-hash->list` and `doubly-linked->list` call the sequence's
`to-list` method. A plain list collects the values in its boxes. An ordered
table constructs a fresh `(key . value)` pair from each entry's two fields
and returns the pairs in insertion order. Mutating a returned pair leaves
the binding unchanged. The conversion takes one linear pass.

## ordered-hash-keys and ordered-hash-values

```scheme
(ordered-hash-keys (ht : DoublyLinkedSequence)) => :list
(ordered-hash-values (ht : DoublyLinkedSequence)) => :list
```

Collect the keys or values of an ordered table in insertion order in O(n).

```scheme
(ordered-hash-keys ht)   ;; => (b a)
(ordered-hash-values ht) ;; => (3 2)
```

## Iteration and node handles

With `:std/iter`, use `(for/collect (entry ht) entry)`, `in-hash-keys` or
`in-hash-values`. During `hash-for-each` a callback may delete the current
entry. Avoid other structural changes and synchronize concurrent access.

Import [the list module](../struct/doubly-linked-list.md) for
`DoublyLinkedSequence` operations. The table is the sentinel. Reading a
node returns a fresh pair. Unlinking also removes its key. Membership
checks use indexed entry identity, so stale and foreign handles raise
`ContractViolation` even when a matching key exists.
