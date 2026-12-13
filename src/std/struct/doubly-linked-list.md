# Doubly linked lists

```scheme
(import :std/struct/doubly-linked-list)
```

A list is its own permanent sentinel. The head precedes the first node
and follows the last. An empty head points to itself in both directions.
Element handles survive transfers and follow their nodes to the new list.

## DoublyLinkedList, new-doubly-linked-list and DoublyLinkedList?

```scheme
(DoublyLinkedList) => DoublyLinkedList
(new-doubly-linked-list) => DoublyLinkedList
(DoublyLinkedList? obj) => :boolean
```

Both constructors create an empty list. The predicate includes subclasses
such as ordered tables. Operations that insert or transfer elements
directly require plain lists so an index cannot get out of sync.

## DoublyLinkedBox and DoublyLinkedBox?

```scheme
(DoublyLinkedBox value) => DoublyLinkedBox
(DoublyLinkedBox? obj) => :boolean
```

Create a detached node holding any value, or test for such a box whether
detached or linked. A list head has no value. The module also re-exports
`DoublyLinkedNode` and `DoublyLinkedNode?` from
[the node module](doubly-linked.md).

## doubly-linked-append! and doubly-linked-prepend!

```scheme
(doubly-linked-append! (xs : DoublyLinkedList) value) => DoublyLinkedBox
(doubly-linked-prepend! (xs : DoublyLinkedList) value) => DoublyLinkedBox
```

Insert at the back or front in O(1) and return the new node.

```scheme
(def xs (new-doubly-linked-list))
(def b (doubly-linked-append! xs 'b))
(def a (doubly-linked-prepend! xs 'a))
(def c (doubly-linked-append! xs 'c))
(doubly-linked->list xs) ;; => (a b c)
```

## DoublyLinkedSequence

```scheme
(DoublyLinkedSequence obj) => DoublyLinkedSequence
(try-DoublyLinkedSequence obj) => (Maybe DoublyLinkedSequence)
(DoublyLinkedSequence? obj) => :boolean
(is-DoublyLinkedSequence? obj) => :boolean
```

Plain lists and [ordered tables](../hash/ordered.md) share this interface.
Cast with `DoublyLinkedSequence` or use `try-DoublyLinkedSequence` to get
`#f` on failure. The first predicate recognizes an interface wrapper.
The second tests whether the object implements the interface.

## DoublyLinkedSequence-head, -first and -last

```scheme
(DoublyLinkedSequence-head xs) => DoublyLinkedNode
(DoublyLinkedSequence-first xs) => DoublyLinkedNode
(DoublyLinkedSequence-last xs) => DoublyLinkedNode
```

Return the sentinel, first node or last node in O(1). Both endpoints
are the sentinel when the collection is empty.

## DoublyLinkedSequence-next and DoublyLinkedSequence-previous

```scheme
(DoublyLinkedSequence-next xs (node : DoublyLinkedNode)) => DoublyLinkedNode
(DoublyLinkedSequence-previous xs (node : DoublyLinkedNode)) => DoublyLinkedNode
```

Return a neighbor, accepting the head. These operations and the next two
check membership before proceeding. Detached or foreign nodes raise
`ContractViolation`. A check takes O(n) on a list and expected O(1) on
an ordered table with a conventional index.

## DoublyLinkedSequence-value

```scheme
(DoublyLinkedSequence-value xs (node : DoublyLinkedNode)) => :t
```

Read a list payload or a fresh ordered-table association. The sentinel
raises `ContractViolation`.

## DoublyLinkedSequence-unlink!

```scheme
(DoublyLinkedSequence-unlink! xs (node : DoublyLinkedNode)) => :void
```

Detach an element, preserving its payload. On a table this also deletes
the binding. The sentinel raises `ContractViolation`.

## doubly-linked->list and DoublyLinkedSequence-to-list

```scheme
(doubly-linked->list (xs : DoublyLinkedSequence)) => :list
(DoublyLinkedSequence-to-list xs) => :list
```

Collect the values in forward order in one linear pass. Both names call
the same method. With `:std/iter`, `(for/collect (x xs) x)` also walks the
list without consuming it. Leave links intact during iteration. A stored
`#!eof` ends iteration but is preserved by `doubly-linked->list`.

## doubly-linked-transfer!

```scheme
(doubly-linked-transfer! (dst : DoublyLinkedList) (src : DoublyLinkedList)
                         (src-start : DoublyLinkedNode)
                         (src-end : DoublyLinkedNode := src)
                         (dst-before : DoublyLinkedNode := dst)) => :void
```

Move `[src-start, src-end)` in order immediately before `dst-before`.
The defaults move the suffix to the destination's back. Equal bounds
move nothing. The two lists must differ. Both bounds must belong to
`src`, the range must exclude its head, and `dst-before` must belong to
`dst`. Validation takes O(n + m) and precedes any mutation.

```scheme
(def ys (new-doubly-linked-list))
(doubly-linked-transfer! ys xs a c)
(doubly-linked->list xs) ;; => (c)
(doubly-linked->list ys) ;; => (a b)
```

## doubly-linked-splice!

```scheme
(doubly-linked-splice! (src : DoublyLinkedList) (start : DoublyLinkedNode)
                       (end : DoublyLinkedNode := src)) => DoublyLinkedList
```

Transfer `[start, end)` into a fresh list and return it. The same bounds
checks apply as for transfer. Validation takes O(n).

## doubly-linked-concatenate!

```scheme
(doubly-linked-concatenate! (dst : DoublyLinkedList)
                            (src : DoublyLinkedList)) => :void
```

Append all elements of `src` to a distinct `dst` in O(1), leaving `src` empty.

## Trusted operations

These operations take O(1). The caller guarantees membership, endpoint
order and any required separation of lists. Direct mutation of an ordered
table's links can invalidate its index.

### unsafe-doubly-linked-next and unsafe-doubly-linked-previous

```scheme
(unsafe-doubly-linked-next node) => DoublyLinkedNode
(unsafe-doubly-linked-previous node) => DoublyLinkedNode
```

Read either neighbor without a membership check. Both accept the sentinel.

### unsafe-doubly-linked-value

```scheme
(unsafe-doubly-linked-value (node : DoublyLinkedBox)) => :t
```

Read a box's payload directly, including after removal.

### unsafe-doubly-linked-insert-before! and unsafe-doubly-linked-unlink!

```scheme
(unsafe-doubly-linked-insert-before! pos node) => :void
(unsafe-doubly-linked-unlink! node) => :void
```

Insert a detached box before a position or detach a live element.
These operations are re-exported from [the node module](doubly-linked.md).

### unsafe-doubly-linked-transfer!

```scheme
(unsafe-doubly-linked-transfer! dst-before src-start src-end) => :void
```

Move the half-open range before a position in a different ring. Supply
all three nodes explicitly. The range must exclude its list head.

### unsafe-doubly-linked-splice!

```scheme
(unsafe-doubly-linked-splice! src start (end := src)) => DoublyLinkedList
```

Move the range into a fresh list without validating the bounds.

### unsafe-doubly-linked-concatenate!

```scheme
(unsafe-doubly-linked-concatenate! dst src) => :void
```

Append the source list to the destination without checking that they
are distinct plain lists.
