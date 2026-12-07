# Doubly linked lists

Import `:std/struct/doubly-linked-list`. Create an empty list with
`(new-doubly-linked-list)`. Both `(doubly-linked-append! xs value)` and
`(doubly-linked-prepend! xs value)` return a node handle.

The `DoublyLinked` interface supports bidirectional traversal and removal.
`(DoublyLinked-first xs)` and `(DoublyLinked-last xs)` return the endpoints.
Given a node, use `(DoublyLinked-value xs node)`, `(DoublyLinked-next xs node)`
and `(DoublyLinked-previous xs node)`. An empty list or a step beyond either
end gives `#f`. Values may themselves be `#f`.

`(DoublyLinked-unlink! xs node)` removes that node in constant time.
Handles to other nodes remain valid. Using a foreign or removed handle
raises `ContractViolation`. All the listed operations take constant time.
