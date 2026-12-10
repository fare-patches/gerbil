# Insertion-ordered hash tables

Import `:std/hash/ordered`. `(new-ordered-hash-table)` creates an empty
table with its own default `equal?` index. To select a key comparison and hash
implementation, supply a prototype, for example `(new-ordered-hash-table (make-hash-table-eq))`.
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
The table itself is the head sentinel. Each indexed entry holds its key,
value and two links. Reading a node through the interface returns a fresh
`(key . value)` pair. Unlinking it also removes its key. Use table operations
for insertion so the index stays in sync with the ring.

With a conventional hash index, insertion, removal and checked membership
take expected constant time. Membership checks compare the indexed entry
by identity, so deleting and reinserting a key leaves the old handle invalid.

Traversal takes linear time. Use external synchronization and avoid
structural changes from callbacks, except deleting the current entry.
