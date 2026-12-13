# Insertion-ordered hash tables

Import `:std/hash/ordered`. `(new-ordered-hash-table)` creates an empty
table with its own `equal?` index. To choose the comparison or hash
implementation, pass an empty mutable hash table. For example,
`(new-ordered-hash-table (make-hash-table-eq))` compares keys by identity.

A nonempty index raises `ContractViolation` and remains unchanged.
On success, the ordered table takes exclusive ownership of the supplied
index. Do not access or reuse it afterward. The index must accept the
table's internal entry objects as values. Weak hash tables are unsupported.
The linked list keeps every key and value alive while its entry is linked.
Both `hash-new` and `hash-copy` obtain independent indexes through
`HashTable-new`.

All runtime `HashTable` operations work on the result. `hash-for-each`
visits entries in insertion order. Replacing or reading a key preserves
its position and original key object. Deleting and reinserting appends.
`hash-copy` gives an independent shallow copy in the same order.
`hash-new` returns an empty ordered table with the same index policy.

With `:std/iter`, `(for/collect (entry ht) entry)` collects key-value pairs
in insertion order. Use `in-hash-keys` or `in-hash-values` to iterate over
just the keys or values.

## Collecting entries in insertion order

`ordered-hash->list` is an alias for `doubly-linked->list`. On an ordered
table, the `to-list` method builds a fresh `(key . value)` pair from each
entry's two fields. Mutating a returned pair leaves the entry unchanged.
`(ordered-hash-keys ht)` and `(ordered-hash-values ht)` collect just the
keys or values without allocating pairs for the entries. All three walk
the links backwards and prepend each result in one linear pass.

## Node handles

Import `:std/struct/doubly-linked-list` for the `DoublyLinked` operations.
The table itself is the head sentinel. Each indexed entry holds its key,
value and two links. Reading a node through the interface returns a fresh
`(key . value)` pair. Unlinking it also removes its key. Use table operations
for insertion so the index stays in sync with the ring.

With a conventional hash index, insertion, removal and checked membership
take expected constant time. Membership checks compare the indexed entry
by identity, so deleting and reinserting a key leaves the old handle invalid.

Traversal takes linear time. Use external synchronization and avoid
structural changes from callbacks, except deleting the current entry.
