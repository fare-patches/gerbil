# Insertion-ordered hash tables

```scheme
(import :std/hash/ordered)
```

An ordered table implements `HashTable` and `Iterable`. Both `hash-for-each`
and iteration visit bindings in insertion order. Replacing a value preserves
the position and original key object. Deleting and reinserting appends.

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

Alias for `doubly-linked->list`. The ordered table method returns fresh
`(key . value)` pairs in insertion order. Mutating a pair leaves its binding
unchanged. The conversion takes one linear pass.

## ordered-hash-keys and ordered-hash-values

```scheme
(ordered-hash-keys (ht : DoublyLinkedSequence)) => :list
(ordered-hash-values (ht : DoublyLinkedSequence)) => :list
```

Collect the keys or values of an ordered table in insertion order in O(n)
without allocating association pairs.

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
