# Insertion-ordered hash tables

Import `:std/hash/ordered`. `(new-ordered-hash-table)` creates an empty
table with its own default `equal?` index. To select a key comparison and hash implementation, supply a
prototype, for example `(new-ordered-hash-table (make-hash-table-eq))`.
The prototype may already contain entries. Its `HashTable-new` method
supplies an empty index, and each table can be modified independently. Use a
strong hash table. The ordered table holds strong references to entries.

All runtime `HashTable` operations work on the result. `hash-for-each`
visits entries in insertion order. Replacing or reading a key preserves
its position and original key object. Deleting and reinserting appends.
`hash-copy` gives an independent shallow copy in the same order.
`hash-new` returns an empty ordered table with the same index policy.
Gerbil's generic `hash->list` and `hash-keys` accumulate with `cons`
and consequently return the reverse of traversal order.

Import `:std/struct/doubly-linked-list` for the `DoublyLinked` operations.
Node values are fresh `(key . value)` pairs. Unlinking a node also removes
its key. Inserting a new key and removing by key or node take expected
constant time with a conventional hash index. Traversal takes linear
time. During traversal use external synchronization and avoid structural
changes from callbacks, except deleting the current entry.
