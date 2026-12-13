# Doubly linked nodes

```scheme
(import :std/struct/doubly-linked)
```

Every node belongs to a circular ring. A ring has no distinguished head.
The [list module](doubly-linked-list.md) adds a sentinel and membership
checks. Raw link operations leave collection invariants to the caller.

## DoublyLinkedNode and DoublyLinkedNode?

```scheme
(DoublyLinkedNode) => DoublyLinkedNode
(DoublyLinkedNode? obj) => :boolean
```

Create a singleton ring or test for a node, including a subclass instance.
A new node is its own predecessor and successor.

## DoublyLinkedNode-next and DoublyLinkedNode-prev

```scheme
(DoublyLinkedNode-next (node : DoublyLinkedNode)) => DoublyLinkedNode
(DoublyLinkedNode-prev (node : DoublyLinkedNode)) => DoublyLinkedNode
```

Return the successor or predecessor in constant time.

## doubly-linked-swap-predecessors!

```scheme
(doubly-linked-swap-predecessors! (a : DoublyLinkedNode)
                                  (b : DoublyLinkedNode)) => :void
```

Exchange the incoming links and update the corresponding successors.
This joins two rings or splits one ring at two distinct nodes in O(1).
Swapping a node with itself has no effect. Repeating a swap undoes it.

## doubly-linked-nodes->list

```scheme
(doubly-linked-nodes->list (start : DoublyLinkedNode) (project : :procedure)
                           (end :? DoublyLinkedNode := #f)) => :list
```

Return the projections of nodes in forward order, starting at `start`
and excluding `end`. Omit `end` or pass `#f` for one complete turn.
An explicit `end` identical to `start` gives the empty list.

The walk calls `project` in reverse order and prepends each result.
Leave links intact during the walk. Different rings raise
`ContractViolation`, possibly after calls to `project`.

```scheme
(def a (DoublyLinkedNode))
(def b (DoublyLinkedNode))
(doubly-linked-swap-predecessors! a b)
(doubly-linked-nodes->list a (lambda (n) (eq? n a))) ;; => (#t #f)
(doubly-linked-nodes->list a identity a)              ;; => ()
```

## unsafe-doubly-linked-insert-before!

```scheme
(unsafe-doubly-linked-insert-before! (pos : DoublyLinkedNode)
                                     (node : DoublyLinkedNode)) => :void
```

Insert a detached node immediately before a different node in O(1).
The caller must ensure the inserted node is a singleton.

## unsafe-doubly-linked-unlink!

```scheme
(unsafe-doubly-linked-unlink! (node : DoublyLinkedNode)) => :void
```

Join the two neighbors and leave the removed node in a singleton ring.
This takes O(1) and preserves any payload.
