# Miscellaneous Number Functions

`:std/number/misc` provides extrema that preserve exactness, counters,
integer range checks and conversions, binary search, and modular arithmetic.

```scheme
(import :std/number/misc)
```

Gerbil already provides the integer division procedures of [SRFI 141](https://srfi.schemers.org/srfi-141/)
and the bitwise operations of [SRFI 151](https://srfi.schemers.org/srfi-151/)
through Gambit. Its floating-point operations cover only part of
[SRFI 144](https://srfi.schemers.org/srfi-144/).

## Extended Real Number Line

The extended real line includes `-inf.0` and `+inf.0`. The procedures
`xmin` and `xmax` return the selected argument with its exactness intact.
For example, `(xmax -inf.0 (+ 1 (expt 2 54)))` returns the exact integer
`18014398509481985`, whereas `max` rounds it to `1.8014398509481984e16`.
Both procedures accept zero arguments.

### real->sign
```scheme
(real->sign x) -> -1, 0 or 1
```

Given an extended real number `x`, return an integer, `-1` if the number is negative,
`0` if it is zero, and `1` if it is positive.

::: tip Examples:
```scheme
> (real->sign 2.7)
1
> (real->sign 1e-100)
1
> (real->sign -42)
-1
> (real->sign -inf.0)
-1
> (real->sign 0.0)
0
> (real->sign 0)
0
```
:::

### xmin
```scheme
(xmin x ...) -> real
```

Return the minimum of the arguments, or `+inf.0` if there are none.

### xmin/list
```scheme
(xmin/list xs) -> real
```

Return the minimum of the elements of the list `xs`, or `+inf.0` for an empty list.

### xmin!
```scheme
(xmin! place x ...) -> void
```

Update `place` to the minimum of its current value and the supplied arguments.

### xmin/map
```scheme
(xmin/map f xs [base]) -> real
```

Return the minimum of `base` (default `+inf.0`) and the results of
applying `f` to each element of the list `xs`. Stop as soon as `f`
returns `-inf.0`, skipping any remaining calls and their side effects.

### xmax
```scheme
(xmax x ...) -> real
```

Return the maximum of the arguments, or `-inf.0` if there are none.

### xmax/list
```scheme
(xmax/list xs) -> real
```

Return the maximum of the elements of the list `xs`, or `-inf.0` for an empty list.

### xmax!
```scheme
(xmax! place x ...) -> void
```

Update `place` to the maximum of its current value and the supplied arguments.

### xmax/map
```scheme
(xmax/map f xs [base]) -> real
```

Return the maximum of `base` (default `-inf.0`) and the results of
applying `f` to each element of the list `xs`. Stop as soon as `f`
returns `+inf.0`, skipping any remaining calls and their side effects.

## Counters

### increment!, pre-increment!, post-increment!, decrement!, pre-decrement!, post-decrement!
```scheme
(increment! place) -> (void)
(increment! place increment ...) -> (void)
(pre-increment! place) -> number
(pre-increment! place increment ...) -> number
(post-increment! place) -> number
(post-increment! place increment ...) -> number
(decrement! place) -> (void)
(decrement! place decrement ...) -> (void)
(pre-decrement! place) -> number
(pre-decrement! place decrement ...) -> number
(post-decrement! place) -> number
(post-decrement! place decrement ...) -> number
```

These macros add or subtract the given amounts, defaulting to 1.
`increment!` and `decrement!` return `#!void`. The `pre-` forms return
the new value and the `post-` forms return the old value.
Use a place without side effects, as the expansion can evaluate it more than once.

### make-counter
```scheme
(make-counter) -> counter
(make-counter n) -> counter
```

Return a procedure with a private counter starting at `n` (default 0).
Each call returns the old value and advances the counter by the sum of
its arguments, or by 1 when called without arguments. Updates are not atomic.

```scheme
> (def next (make-counter 10))
> (next 3)
10
> (next)
13
```

## Rounding and alignment

### integer-part
```scheme
(integer-part x) -> integer
```

Truncate the finite real number `x` toward zero and return an exact integer.

### fractional-part
```scheme
(fractional-part x) -> real
```

Return `(- x (integer-part x))`. The fractional part of a negative
noninteger is negative.

```scheme
> (integer-part -7/3)
-2
> (fractional-part -7/3)
-1/3
```

### floor-align, ceiling-align
```scheme
(floor-align n alignment) -> integer
(ceiling-align n alignment) -> integer
```

For a positive integer `alignment`, round the integer `n` down or up,
respectively, to a multiple of `alignment`. A negative alignment reverses
the directions. The alignment must be nonzero.

::: tip Examples:
```scheme
> (floor-align 20 10)
20
> (floor-align 25 10)
20
> (floor-align 25 -10)
30
> (ceiling-align 20 10)
20
> (ceiling-align 25 10)
30
> (ceiling-align 25 -10)
20
```
:::

## Integer predicates and representations

### uint?
```scheme
(uint? x) -> Bool
```

Given any object `x`, return true if it is a non-negative exact integer.

### sint?
```scheme
(sint? x) -> Bool
```

Given any object `x`, return true if it is an exact integer.

### positive-integer?
```scheme
(positive-integer? x) -> Bool
```

Given any object `x`, return true if it is a positive exact integer.

### not-zero?
```scheme
(not-zero? x) -> Bool
```

Return `(not (zero? x))` for a number `x`.

### Fixed-width integer predicates
```scheme
(uint1? x)  -> Bool
(uint8? x)  -> Bool
(uint16? x) -> Bool
(uint32? x) -> Bool
(uint64? x) -> Bool
(sint8? x)  -> Bool
(sint16? x) -> Bool
(sint32? x) -> Bool
(sint64? x) -> Bool
```

Test whether `x` is an exact integer that fits in the indicated number
of bits. For width `w`, the unsigned range is `0 <= x < 2^w` and the
signed range is `-2^(w-1) <= x < 2^(w-1)`. In particular, `uint1?`
accepts only the exact integers 0 and 1.

```scheme
> (map uint8? '(-1 0 255 256 1.0))
(#f #t #t #f #f)
> (map sint8? '(-129 -128 127 128))
(#f #t #t #f)
```

### n-bits->n-u8
```scheme
(n-bits->n-u8 n) -> integer
```

Round a nonnegative bit count up to a whole number of bytes.

### uint-length-in-u8, sint-length-in-u8
```scheme
(uint-length-in-u8 n) -> integer
(sint-length-in-u8 n) -> integer
```

Return the minimum number of bytes needed to encode `n`. Use
`uint-length-in-u8` for nonnegative integers and `sint-length-in-u8`
for signed two's-complement integers. Both return 0 for zero.

```scheme
> (uint-length-in-u8 128)
1
> (map sint-length-in-u8 '(-129 -128 0 127 128))
(2 1 0 1 2)
```

### normalize-uint, normalize-sint
```scheme
(normalize-uint x width) -> integer
(normalize-sint x width) -> integer
```

Keep the low `width` bits of the exact integer `x` and interpret them
as unsigned or signed two's complement, respectively. Use a nonnegative
fixnum width for unsigned values and a positive fixnum width for signed values.

```scheme
> (normalize-uint -1 8)
255
> (normalize-sint 255 8)
-1
```

### uint-below?
```scheme
(uint-below? x end) -> Bool
```

Given any object `x`, return true if it is a non-negative exact integer less than `end` (not included).

### uint-of-length?
```scheme
(uint-of-length? x length-in-bits) -> Bool
```

Given any object `x`, return true if it is a non-negative exact integer
that can be stored in `length-in-bits` bits, as witnessed by
its `integer-length` being no greater than `length-in-bits` (included).

### sint-of-length?
```scheme
(sint-of-length? x length-in-bits) -> Bool
```

Given any object `x`, return true if it is a (negative, zero or positive)
exact integer that can be stored in `length-in-bits` bits (including sign bit),
as witnessed by its `integer-length` being strictly less
than `length-in-bits` (not included).

## Iteration

### for-each-integer
```scheme
(for-each-integer fun from below) -> void
```

Given `fun` a function of one argument, call `fun` with each successive increasing integer
starting with `from` up to and not including `below`.

## Binary Search (a.k.a. Dichotomy)

### half
```scheme
(half n) -> integer
```

Given an integer `n`, return half of `n` if it is even, or half of `n-1` if it is odd.

### least-integer
```scheme
(least-integer pred? start end) -> integer
```

Do a binary search in interval [`start`, `end`) to find the least integer for which `pred?` holds,
assuming `pred?` is “increasing”, i.e. if true for some integer in the interval,
it is true for all greater integers in the interval.
If no integer in the interval satisfies `pred?`, return `end`. If all do, return `start`.
An empty interval also returns `end`.

## Divisibility and modular arithmetic

These procedures do not run in constant time. Avoid using them with secret
operands in cryptographic code.

### divides?
```scheme
(divides? f n) -> Bool
```

For an integer `f` and a nonnegative integer `n`, test whether `n = f*g`
for some integer `g`. In particular, zero divides only zero.

### bezout
```scheme
(bezout a b) -> (values integer integer integer)
```

Return Bézout coefficients `x` and `y` followed by the greatest common
divisor `d`, satisfying `a*x + b*y = d`.

```scheme
> (values->list (bezout 250 100))
(1 -2 50)
```

### mult-mod
```scheme
(mult-mod a b n) -> integer
```

Return `(modulo (* a b) n)` for a nonzero modulus `n`.

### invert-mod
```scheme
(invert-mod a n) -> integer
```

Return an integer `x` such that `a*x` is congruent to 1 modulo `n`.
The modulus must be nonzero. An error is raised if `a` and `n` are
not coprime. Use `modulo` to reduce the result to a standard residue.

### div-mod
```scheme
(div-mod a b n) -> integer
```

Return a solution `x` of `b*x ≡ a (mod n)` for nonzero `n`.
A solution exists exactly when `gcd(b,n)` divides `a`. Otherwise the
procedure raises an error. The result is unique modulo `n/gcd(b,n)`.

For example, 6 has no inverse modulo 15, but 6 times 2 is 12.
All solutions differ by multiples of 5.

```scheme
> (modulo (div-mod 12 6 15) 5)
2
```

### mult-expt-mod, expt-mod
```scheme
(mult-expt-mod a x e n) -> integer
(expt-mod x e n) -> integer
```

Compute `a*x^e` or `x^e`, respectively, by repeated squaring modulo `n`.
For a nonzero modulus, negative exponents require an invertible base.
Exponent zero returns the original multiplier (`1` for `expt-mod`).
With modulus zero the procedures use ordinary exponentiation without
reduction. Use this mode only when the result is an integer.

```scheme
> (expt-mod 3 -1 7)
5
> (mult-expt-mod 2 3 4 7)
1
```

## Logarithms and powers

### integer-log
```scheme
(integer-log a b) -> integer
```

For a positive integer `a` and an integer base `b >= 2`, return the
largest integer `k` such that `b^k <= a`.

### integer-digit-count
```scheme
(integer-digit-count a b) -> integer
```

Count the digits of `(abs a)` in integer base `b >= 2`, excluding the
sign. Zero has one digit.

```scheme
> (integer-log 999 10)
2
> (integer-digit-count -1000 10)
4
```

### power-of-2?
```scheme
(power-of-2? n) -> Bool
```

Test whether the integer `n` equals 2 raised to a nonnegative integer
power. This includes 1 and excludes 0.

### factor-out-powers-of-2, factor-out-powers
```scheme
(factor-out-powers-of-2 a) -> (values integer integer)
(factor-out-powers a b) -> (values integer integer)
```

For a nonzero integer `a` and an integer base `b >= 2`, return `q` and
`k` such that `a = q*b^k` and `k` is as large as possible.
The first procedure specializes the operation to base 2, so `q` is odd.

```scheme
> (values->list (factor-out-powers-of-2 -40))
(-5 3)
> (values->list (factor-out-powers 1000 5))
(8 3)
```
