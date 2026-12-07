(import :std/error :std/test :std/struct/doubly-linked-list)
(export doubly-linked-list-test)

(def doubly-linked-list-test
  (test-suite "doubly linked lists"
    (test-case "unlink interior and end nodes by handle"
      (def xs (new-doubly-linked-list))
      (def other (new-doubly-linked-list))
      (def mid (doubly-linked-append! xs 'middle))
      (def end (doubly-linked-append! xs 'end))
      (def start (doubly-linked-prepend! xs 'start))
      (check (DoublyLinked-first xs) => start)
      (check (DoublyLinked-last xs) => end)
      (check (DoublyLinked-value xs mid) => 'middle)
      (check (DoublyLinked-unlink! other mid) =>! ContractViolation?)
      (DoublyLinked-unlink! xs mid)
      (check (DoublyLinked-next xs start) => end)
      (check (DoublyLinked-previous xs end) => start)
      (check (DoublyLinked-unlink! xs mid) =>! ContractViolation?)
      (DoublyLinked-unlink! xs end)
      (check (DoublyLinked-next xs start) => #f)
      (DoublyLinked-unlink! xs start)
      (check (DoublyLinked-first xs) => #f)
      (check (DoublyLinked-last xs) => #f))))
