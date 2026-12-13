# Doubly linked rings

Import `:std/struct/doubly-linked`. A `DoublyLinkedNode` carries
two links, read with `DoublyLinkedNode-prev` and `DoublyLinkedNode-next`.
A ring has no distinguished head. The [list module](doubly-linked-list.md)
adds a sentinel and ownership checks.

`(doubly-linked-swap-predecessors! a b)` exchanges the incoming
links of two nodes, updating both old predecessors' next links as well.
On distinct rings this joins the rings. On distinct nodes in one ring
it splits the ring. Swapping twice restores the original links. Swapping
a node with itself has no effect. The operation knows nothing about heads. It
preserves the ring structure in constant time. Callers that use rings
as lists must ensure each resulting list has exactly one head.

`unsafe-doubly-linked-unlink!` detaches a node into a singleton ring.
`unsafe-doubly-linked-insert-before!` takes a position and a detached
node and inserts the node immediately before the position.

`(doubly-linked-nodes->list head project)` treats the given node as a
sentinel. It visits the other nodes backwards, calling `project` once per
node and prepending each result. The returned list starts with the
projection of the head's successor. Leave the links intact during the walk.
