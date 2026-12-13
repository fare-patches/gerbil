# Doubly linked lists

Import `:std/struct/doubly-linked-list`. Each list has a permanent sentinel
returned by `DoublyLinked-head`. In an empty list the head is its own next
and previous node. Otherwise its next and previous nodes are the first and
last elements. The head follows the last element and precedes the first.

`(new-doubly-linked-list)` creates an empty list. Append or prepend with
`(doubly-linked-append! xs value)` or `(doubly-linked-prepend! xs value)`.
Both return a live node handle. Values may include `#f`.

`(doubly-linked->list xs)` calls the `DoublyLinked` method `to-list`.
It returns a fresh list in forward traversal order, including any stored
`#!eof` value. It follows previous links and prepends in one linear pass.

With `:std/iter`, `(for/collect (value xs) value)` collects the values
from first to last without consuming the list. Leave the links intact
during iteration. As with other Gerbil iterators, `#!eof` ends iteration.

## DoublyLinked

`first` and `last` return the head on an empty collection. Navigate with
`(DoublyLinked-next xs node)` and `(DoublyLinked-previous xs node)`.
Read with `(DoublyLinked-value xs node)` and remove an element with
`(DoublyLinked-unlink! xs node)`. Both reject the sentinel. Operations on
foreign or detached nodes raise `ContractViolation`.

## Moving nodes

`(doubly-linked-transfer! dst src src-start [src-end [dst-before]])`
moves the half-open range `[src-start, src-end)` in order, inserting it
immediately before `dst-before`. The default end is the source head.
The default insertion position is the destination head, which appends
the range. Equal endpoints denote an empty range.

The lists must be distinct. Both bounds must belong to the source and
the range must exclude its head. The insertion position must belong to
the destination. All checks precede mutation.

`(doubly-linked-splice! src start [end])` transfers the same range into
a fresh list and returns it. `(doubly-linked-concatenate! dst src)`
transfers the entire source into dst, leaving src empty. Transfer and
concatenation return void. Handles follow the moved nodes.

For example, with nodes A B C D in xs and X in ys:

```scheme
(doubly-linked-transfer! ys xs b d) ; xs = A D, ys = X B C
(def zs (doubly-linked-splice! ys b)) ; ys = X, zs = B C
(doubly-linked-concatenate! xs zs) ; xs = A D B C, zs is empty
```

The underlying [ring operations](doubly-linked.md) require a separate
import for direct predecessor exchange.

## Trusted operations

Checked membership walks the ring, taking O(n) worst-case time for
navigation, element access, unlinking, transfer and splice. Append,
prepend, head, first, last and whole-list concatenation take O(1).

`(unsafe-doubly-linked-transfer! dst-before src-start src-end)` takes
three nodes. For a nonempty range it swaps the predecessors of the two
bounds to isolate the range, then those of `src-start` and `dst-before`
to insert it. The caller must ensure the range excludes the source head
and the destination belongs to a different ring.

Trusted splice and concatenation take the same arguments as their
checked counterparts. All trusted mutations take O(1). Violating their
preconditions can corrupt lists.

For O(1) traversal, start at the first node and stop at the sentinel:

```scheme
(let loop ((node (DoublyLinked-first xs)))
  (unless (eq? node (DoublyLinked-head xs))
    (displayln (unsafe-doubly-linked-value node))
    (loop (unsafe-doubly-linked-next node))))
```

`unsafe-doubly-linked-previous` also accepts a live node or sentinel.
`unsafe-doubly-linked-value` and `unsafe-doubly-linked-unlink!` require
a live data node. These raw operations are for concrete lists controlled
by the caller. Use the collection interface on an ordered hash table so
that its index and entry representation remain encapsulated.

## Representation

The list itself is the sentinel. Both the list and its elements extend
`DoublyLinkedNode`, which holds only the two links. A `DoublyLinkedBox` adds
a value. Unlinking preserves the payload and leaves a one-node ring.
`(unsafe-doubly-linked-insert-before! position node)` inserts a detached
node immediately before a position in constant time. The caller must
maintain the enclosing collection's invariants, including any index.
Checked list mutations accept plain lists only.
