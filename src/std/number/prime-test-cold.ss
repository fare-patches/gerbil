;;; © Gerbil contributors
;;; Run in a fresh gxi so earlier tests cannot populate the prime cache or sieve.
(import :std/number/prime
        :std/vector/extensible
        :std/test)
(export main)

(def (main)
  (check (ExtensibleVector->vector primes) => #(0 2 3 5 7 11 13))
  (check (vector-length (compute-prime-wheel '(17))) => 17)
  (check (largest-sieve-prime) => 13)
  (check (map next-prime-above '(1 2 3 5 12 13)) => '(2 3 5 7 13 17))
  ;; Exercise a one-slot miss, then a miss that reserves three slots at once.
  (check (nth-prime 7) => 17)
  (check (vector-length (compute-prime-wheel '(17))) => 17)
  (check (nth-prime 10) => 29)
  (check (next-prime-above 17) => 19)
  (erathostenes-sieve 24)
  (check (sieve-end) => 25)
  (check (sieve-prime? 24) => #f)
  (check-exception (sieve-prime? 25) true)
  (check (prime? 25) => #f)
  (check (erathostenes-sieve 32) => (void))
  (check (ExtensibleVector->vector primes) => #(0 2 3 5 7 11 13 17 19 23 29 31))
  (check (sieve-prime? 25) => #f)
  ;; Run before growing the cache: 121 survives the 2*3*5*7 wheel.
  (erathostenes-sieve 120)
  (check (largest-sieve-prime) => 113)
  (check (prime? 121) => #f)
  (check (next-prime-above 113) => 127)
  (check (nth-prime 31) => 127)
  (erathostenes-sieve 127)
  (check (sieve-end) => 129)
  (check (sieve-prime? 127) => #t)
  (check (sieve-prime? 128) => #f)
  (check-exception (sieve-prime? 129) true)
  (check (sieve-prime? 121) => #f)
  (check (next-prime-above 113) => 127)
  (check (nth-prime 32) => 131))
