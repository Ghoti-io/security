# Design

Phase 0 is implemented (2026-09-26): the skeleton, the constant-time gate,
the vector corpus, constant-time compare, and the entropy and explicit-zero
calls. SHA-224, SHA-256, SHA-512, SHA-384, SHA-512/256, SHA-3, SHAKE, SHA-1, MD5, HMAC over the SHA
hashes other than SHA-512/256, and HKDF and PBKDF2 are implemented. MD5 does not provide collision
resistance; the declaration says so, and HMAC does not take it. HKDF is the high-entropy derivation and
PBKDF2 is the slow one; they are different functions. AES-128, AES-192, and
AES-256 encrypt and decrypt one block; the substitution is table-free. CTR
increments the counter big-endian, as NIST specifies, or little-endian, as
WinZip does. GCM is one shot. ChaCha20-Poly1305 is one shot, with a fixed
32-byte key, 12-byte nonce, and 16-byte tag. A tag that does not match wipes the plaintext.
Nonce reuse under one key destroys authentication, and both declarations say so.
X25519 is RFC 7748. The scalar is clamped inside the function, and the top
bit of the u-coordinate is ignored. A shared secret of all zeros is rejected
and wiped. Ed25519 is RFC 8032. Pure signing uses an empty domain
string. Ed25519ctx binds a context of at most 255 bytes. Ed25519ph signs
SHA-512 of the message. Signing is deterministic. Verification rejects a non-canonical point and an S that is
not strictly less than the group order. P-256 ECDH uses the complete
addition formula. A coordinate that is not strictly less than the prime,
a point that is not on the curve, and the point at infinity are rejected
and the output is wiped. A shared x of zero is a result, not a failure.
ECDSA P-256 hashes the message with SHA-256 and derives the nonce with
RFC 6979. Signing emits the low s. Verification accepts a high s. An r or
s of zero, or one that is not strictly less than the group order, does
not verify. RSA verification is the public exponent only. PKCS#1 v1.5
accepts the DER DigestInfo, including the NULL, and at least eight 0xff
bytes. PSS takes the salt length from the caller and encodes one bit
shorter than the modulus. MD5 and SHA-1 verify so an old certificate
can be checked and then rejected for the algorithm. Signing takes the
private exponent as well. The exponentiation does not branch on it, and
each signature is blinded with a value from the kernel generator. The
blinding does not change the signature bytes. The PSS salt is the
caller's. ML-KEM-512, ML-KEM-768 and ML-KEM-1024 are FIPS 203: key
generation, encapsulation and decapsulation, with the input checks of section 7
on every call and implicit rejection in constant time. The callers of the two
larger sets are TLS 1.3's X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 groups (RFC 10024); no group there uses ML-KEM-512, which
is for a protocol that asks for security category 1.
ML-DSA-44, -65 and -87 are FIPS 204: pure ML-DSA, hedged or deterministic,
with a context string. Its callers are X.509 certificates (RFC 9881) and TLS
1.3's mldsa44, mldsa65 and mldsa87 signature schemes (draft-ietf-tls-mldsa),
in the `certificate` and `tls` libraries. SLH-DSA is FIPS 205, all twelve
parameter sets: pure SLH-DSA and HashSLH-DSA, hedged or deterministic, with a
context string. Its callers are X.509 certificates (RFC 9909) and TLS 1.3's
slhdsa signature schemes (draft-reddy-tls-slhdsa, an individual draft).
A modulus past 4096 bits is rejected. The primitive
registry in `tools/oracle/primitives.txt` is the list of what may be
declared, and it now holds no `pending` row. The phases in section 7 are
the order this was built in, and every one of them is implemented; section
2 is the contract each call carries.

`security` is the suite's cryptographic primitives library. Certificates and
the encodings they travel in (DER, PEM, PKCS#8, PKCS#12, X.509, CRLs and
OCSP) were here until 2026-10-06 and are the `certificate` library's now;
it depends on this one, which is why the primitives that those encodings name
(DES, RC2, RC4, MD5, SHA-1) stay. A handshake and a trust store are other
libraries. The
name is broader than the scope, and the first paragraph of the README is
where that is said to a caller. The prefix is `GSEC_` / `gsec_`. The
package is `ghoti.io-security-0`, the include path
`<ghoti.io/security/...>`. It depends on `cutil` and on nothing else.

---

## 1. What has to be true of a call

| Property | How it is enforced |
| --- | --- |
| A wrong tag is a failure | `gsec_equal` returns `GSEC_ERR_MISMATCH`. Verification does not return a boolean. `GSEC_OK` is zero and is the only success. |
| Secret bytes are not compared with `memcmp` | `tools/check-secret.py` scans `src/`, including comments, and rejects `memcmp`, `bcmp`, `timingsafe_bcmp`, cutil's Mersenne Twister, a userspace device node, `RAND_bytes`, and the `printf` family. The scanner is run against a plant of its own, so a pattern that stops matching fails the build. |
| A branch on a secret is visible | `make check-ct` builds the library with `-DGSEC_CT_TEST` at the same `-O2` as the release objects. `tools/ct/clean` compares equal buffers and must be silent under memcheck. `tools/ct/leak` branches on a secret byte and must be reported. Both refuse to run unless memcheck is the caller. A clean leak, or a dirty `gsec_equal`, fails `make test`. |
| A mask is not turned back into a branch | A compiler that can see a mask is all ones or all zeros may compile the select as a choice. clang 19 did, twice, as a load from one of two addresses picked by a secret, in code GCC 16 compiled as written. A secret bit becomes a mask only through `src/core/mask.h`, which hides the value behind an empty asm; `check-secret` rejects one made anywhere else, and `make check-ct-clang` runs the constant-time gate over clang's code as `check-ct` does over the build's compiler. |
| A carry is not a comparison | `(uint64_t)(t > r[i])` is a flag on x86-64 and was a branch on a secret on 32-bit PowerPC, in the P-256, P-384 and Ed25519 scalar code. A borrow is bit 32 of a 64-bit difference, and `check-secret` rejects the comparison. The conditional branches GCC 14 emits for i686 and 32-bit PowerPC were counted per function against x86-64's, and each one left over there is a loop counter, read by source line. That was done once, by hand, on 2026-11-25; it is not a gate. |
| Entropy comes from the kernel | `gsec_random_bytes` calls `getrandom` without `GRND_NONBLOCK` on Linux, `getentropy` on macOS, and `BCryptGenRandom` on Windows. A short read is retried. Any other failure wipes the output and returns `GSEC_ERR_IO`. |
| The exploit mitigations are on | `check-harden` requires the probe to reject a flag that does not exist and to have accepted at least one that does. On Linux it finds out for itself which of the four flags this compiler and C library can act on, requires each of those to change the code of a probe function when it is turned off after the library's own flags, and requires the built library to have full RELRO, `BIND_NOW`, the stack protector's failure call and a checked copy. A control built with none of them must be found without them. Flags probed away silently are the failure this catches, and so is a probe that says yes to a flag the build then refuses, which it answers by asking with the library's own flags, `-Werror` among them, over a C library header. |
| A wiped buffer stays wiped | `gsec_wipe` writes through a `volatile` pointer. The compiler is not trusted to keep a `memset` of a dead buffer. |
| Nothing in the library prints a secret | `gsec_result_string` returns one of a fixed table of static strings. There is no `_dump` for a key, a scalar, or a derived secret. |
| A function that does not exist yet cannot be declared quietly | `check-foundation` reads the registry and the headers. `implemented` must have a declaration. `pending` and `excluded` must not. The check plants `gsec_x448` and requires that plant to be rejected, because `x448` is excluded. |
| An outside judge, once the function exists | An `implemented` row whose judge is not `self` requires a vector file hashed in `tests/data/vectors/MANIFEST`, and the oracle probe's coverage set must be exactly the rows whose judge is not `self` or `none`, so a primitive cannot land without a comparison. The container image is how that judge is run. See [oracles.md](oracles.md). |

`GSEC_Limits` began with one field, `max_random_bytes`, default 1 MiB,
because that was the only call phase 0 could be asked to run without a bound
the caller already paid for. A field nothing checks is not a promise, so
later primitives add their fields in the commit that enforces them:
`max_pbe_iterations` arrived with `gsec_pkcs8_decrypt` and
`gsec_pkcs12_open` taking a `GSEC_Limits`, because the iteration count is in
the file and the work it asks for was otherwise bounded only by a constant
no caller could see or change. It went to `GCERT_Limits` with those two
functions. The password hashes then took the same shape: their memory caps
were constants that refused settings RFC 9106 and common stores use, and
nothing bounded their time, while `gsec_argon2_phc_verify` takes its costs out
of a string. `max_password_memory`, `max_argon2_work`, `max_scrypt_work`,
`max_pbkdf2_iterations` and `max_bcrypt_cost` are those bounds, every password
function takes a `GSEC_Limits *`, and a cap is checked before anything is
allocated or derived.

A zero length is success and does not read the pointers. A null pointer
with a positive length is `GSEC_ERR_INVALID`, before any load.

No allocation in this library may depend on a secret: not its size, and not
whether it happens. memcheck will not report that. It is a rule for the
phases that allocate.

### The stack an embedder has to have

Everything but `scrypt`, `argon2`, ML-DSA and the RSA key objects works in automatic storage, so the
cost is stack rather than heap (ML-DSA's matrix and vectors, 112 KiB for an
ML-DSA-87 signature, come from the default allocator, and are
wiped before they are freed), and the RSA private path is the deep one.
Measured with `-fstack-usage` at `-O2`: `bn_modexp_ct` 10,352 bytes in one
frame, most of it the window table, `rsa_blinded` 5,328, `sign_pss` 2,944,
`crt_exp` 2,704, `gsec_rsa_private_pss_sign` 2,256. A private-key operation
or making a private key object then clears 24 KiB below its entry point,
deeper than anything it reached (about 22 KB at most), so each needs about
**26 KB**.

Each public ML-KEM call that handles a secret clears 10 KiB below its own
frame, past everything it did (about 9 KB at most: key generation holds 5,376
bytes in one frame with GCC 16 at `-O2`), so key generation, encapsulation and
decapsulation each need about **11 KB**. The public calls go to the
work of a section 6 function directly, so that one clear is all they pay for;
the section 6 functions clear the same distance after their own work.
ML-DSA's public calls clear 5 KiB below their own frames, and the internal
function each one calls clears 5 KiB below its own, further down, so key
generation, signing and `gsec_mldsa*_public` need about **7 KB**; its matrix is
not on the stack. For SLH-DSA, which allocates nothing, the frames under a
signature are `slhdsa_sign_internal` 3,280, `tree_hash` 2,944 and a hash of a
few hundred each, and each public call that handles a secret then clears 12 KiB
below its own frame, so signing, key generation and `gsec_slhdsa_public` need
about **13 KB**, and verification about 7.

These totals are the deepest either a call or one of its clears went, over GCC
and Clang on x86-64 and GCC on arm64 at `-O0` to `-O3`, `-Og` and `-Os`,
including a few hundred bytes of the measuring caller.
`make check-burn-depth` prints the figure for each call.

Some targets' frames are deeper, and their clears are larger. These are the
clears that differ by target, in KiB, apart from the curves', given below:

| Target | ML-KEM | ML-DSA | RSA private | SHA, MD5 | HMAC, HKDF, PBKDF2 | ChaCha20 | DES, RC2, RC4 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| x86-64, arm64, RISC-V, 32-bit PowerPC | 10 | 5 | 24 | 3 | 5 | 2.5 | 2 |
| 32-bit x86, 32-bit Arm, 32-bit Windows | 11 | 5 | 24 | 3 | 5 | 2.5 | 2 |
| 64-bit Windows | 11 | 5 | 24 | 3 | 5 | 2.5 | 2.25 |
| s390x | 10.25 | 5 | 24.25 | 3.5 | 5.75 | 2.5 | 3.25 |
| 64-bit PowerPC, big-endian | 11 | 5 | 25 | 3.25 | 5.25 | 2.5 | 3 |
| 64-bit PowerPC, little-endian | 10.5 | 5 | 24.75 | 3.25 | 5 | 2.5 | 2.75 |
| SPARC V9 | 10.5 | 5.25 | 24.75 | 4 | 6 | 3 | 3.5 |

A caller needs a kilobyte or two more than the clear. On SPARC V9 it needs
about 6 KB more still: every clear also zeroes the register windows, in 5,456
bytes of frames below its own, because a function that has returned leaves what
it held in its window until the window is written to the stack, which may be
anywhere. So no public call that handles a secret needs less than 8 KB there,
and a private-key call on the NIST curves needs about 17 KB.

For the elliptic curves each public private-key function, and the public key of
a private key, ends by clearing below itself: 10,752 bytes for P-256, P-384 and
P-521, 14,336 for the Brainpool curves, X448 and Ed448 (18,432 for the last
two on arm64, and more on the targets below), and 8,192 for X25519
and Ed25519 (8,448 on SPARC V9). That is more than a kilobyte over the
most a call reaches under either compiler at `-O0` to `-O3`, `-Og` and `-Os`, on
x86-64 and arm64; GCC at `-O0` on arm64 is by far the deepest. So a private-key
call needs about **11 KB** on the NIST curves and **9 KB** on X25519 and
Ed25519.

On s390x and PowerPC the NIST curves' frames are deeper, and their clears are
their own:

| Curve calls | Cleared, P-256 / P-384 / P-521 | A caller needs about |
| --- | --- | --- |
| s390x | 13 / 21 / 23 KiB | 15 / 23 / 25 KB |
| 64-bit PowerPC, big-endian | 10.5 / 10.5 / 18 KiB | 12 / 12 / 20 KB |
| 64-bit PowerPC, little-endian | 10.5 / 10.5 / 12 KiB | 12 / 12 / 13 KB |
| 32-bit PowerPC | 15 KiB | 17 KB |

A clear reaches only below the function that makes it. So a public function
that handles a secret keeps nothing secret in its own frame: it calls an
out-of-line body and then clears. Without that, GCC at `-Og` on arm64 left an
ECDH shared secret in the public function's frame.

`make check-burn-depth` holds the clears of the private-key calls of RSA, the
NIST curves, X25519, Ed25519, ML-KEM, ML-DSA and SLH-DSA to the code: it builds
the library so that each clear reports how far down it would write, makes each
call, succeeding and refusing, and fails when one went within 1,024 bytes of
that or past it, with GCC and Clang at each of those levels, and again for the
curves and RSA without a 128-bit product. It also holds each call to the number
of clears it makes. Where one function that clears calls another, the inner
clear reaches further down than the whole call, so the depth alone would not
notice the outer one going missing, with its function's own frame left behind.
A 32-bit x86 build is measured only where the compilers take `-m32` and a
32-bit cutil and gtest are installed; elsewhere the gate prints that it was
skipped.
A figure read from one compiler's `-fstack-usage` went stale without anything
saying so.

The stack residue scans ask the other question: whether a secret that can be
named is still there. Each private-key call runs on a stack the test painted,
and the key, the nonce, what is computed from them and the projective points
are looked for in what it left. `make check-stack-levels` runs them with GCC
and Clang at `-O0`, `-O1`, `-O3`, `-Og` and `-Os`, and `make test` at the
release level as well.

32-bit Arm frames are deeper on the curves too, and in Thumb-1 code (armv5te
or armv6 with `-mthumb`) GCC with optimization builds frames for P-384 and
P-521 signing that are the deepest of any target. So the clears there are
their own, and a caller needs more:

| Calls, on 32-bit Arm | Cleared | A caller needs about |
| --- | --- | --- |
| P-256, P-384, P-521 private-key calls | 14 KiB | 15 KB |
| P-384 in Thumb-1 code | 17 KiB | 18 KB |
| P-521 in Thumb-1 code | 35 KiB | 36 KB |
| ML-KEM | 11 KiB | 12 KB |
| Brainpool private-key calls | 16 KiB | 17 KB |
| X448, Ed448 | 19 KiB | 20 KB |
| Brainpool, X448 and Ed448 in Thumb-1 code | 35 KiB | 36 KB |

The Brainpool curves, X448 and Ed448 have deeper clears elsewhere too: 34 and
29 KiB on s390x, 35 and 26 KiB on SPARC V9, 18 KiB on big-endian 64-bit
PowerPC, and 18 and 21 KiB on 32-bit PowerPC (Brainpool first in each pair).

`make check-burn-depth-cross` holds every target's clears: for each target
`check-cross-build` builds, both MinGW targets among them, with GCC and Clang
at each of the six levels, with `-funroll-loops`, and with
`-fstack-protector-all` at `-O0` and `-O2`, it runs the depth test and every
stack residue scan under qemu or Wine (or natively), and SLH-DSA's test that a
call zeroes the stack below it. It then cuts each family of clear short on its
own and requires that family's depth test to fail (the buffering updates'
clear on 32-bit Arm, the only place it is used), and requires the
elliptic-curve and SLH-DSA stack tests to fail likewise. A run narrowed to
fewer targets, compilers, levels or tests reports itself as partial. It needs
cutil and gtest built for those targets, so it is not part of `make test`;
`tools/check-burn-depth-cross.py` says what to set. Before it, no depth
outside x86-64 and arm64 had been measured, and ECDSA signing on the NIST
curves went past its clear on 32-bit Arm, s390x and PowerPC, leaving part of a
nonce's inverse on the stack.

Clang emits no stack probes for 32-bit Arm, 32-bit PowerPC or SPARC V9, even
with `-fstack-clash-protection`. A frame larger than the guard page, as these
clears are, can there step past the guard of a stack that is too small for
it, so give a thread at least the figures above.

What it cannot see: a processor's own behavior under qemu or Wine where it was
not run natively; a C library other than glibc (and, on Windows, any but the
one Wine provides), whose routines run below these frames; macOS and MSVC; a
compiler or option not tried; and a signal frame written during a call, which
for a private-key operation is what the private stacks below are for.

The other calls that handle a secret (the hashes, HMAC, HKDF, PBKDF2,
scrypt, Argon2, bcrypt, AES in every mode, ChaCha20-Poly1305, DES, RC2, RC4)
and RSA encryption, whose message is the secret, each clear once, below the
public function's frame, after its body has returned, on success and on every
refusal (`src/core/stack_clear.h`):

| Calls | Cleared | A caller needs about |
| --- | --- | --- |
| SHA-1, SHA-2, MD5 | 3 KiB | 4 KB |
| HMAC, HKDF, PBKDF2 | 5 KiB | 6 KB |
| AES | 5 KiB | 6 KB |
| ChaCha20-Poly1305 | 2.5 KiB | 4 KB |
| DES, RC2, RC4 | 2 KiB | 3 KB |
| scrypt, Argon2 | 13 KiB | 14 KB |
| bcrypt | 7 KiB | 8 KB |
| RSA encryption | 12 KiB | 13 KB |

On 32-bit Arm, a hash or HMAC update whose bytes do not fill the block clears
1.5 KiB and not its family's depth: it only copies them into the context, and
the clear is most of what such a call costs there. Which clear is chosen from
the lengths alone, which are public. The block is compressed out of line so
that its schedule is not part of the frame of a call that does not compress;
the clear keeps the same 1,024 bytes past the deepest such call that every other
one does, so `check-burn-depth` fails a build in which one uses more than 512
bytes below the public function.
`check-burn-depth` also builds that choice on the host
(`-DGSEC_SHALLOW_UPDATE`) and requires a call that completes a block to clear
its family's depth.

A compiler leaves chaining values, message words, round keys and padded keys
where no name reaches them: a register saved across a call, a value spilled
for want of a register, at `-O0` every argument a helper was given. Before the
clear, as many as 111 of 180 such calls left something made from their secret
on the stack, up to a few hundred bytes of it and as far as 11 KB down.

`check-burn-depth` holds each of these to exactly one clear, reaching at least
1,024 bytes past everything the call used. So that it is one and not one for
each block or iteration, the code in the library that hashes, keys or encrypts
calls the bodies (`src/core/unwrapped.h`), which clear nothing; the public
function above all of them clears for all of them.

`tests/unit/test_symmetric_stack.cpp` finds what is left without being told
what to look for. It runs each call on a painted stack with one secret, with
another, and with the first again, and counts the bytes that are the same in
the runs with the same secret and differ in the other. There may be none.
`check-stack-levels` repeats it with each compiler at each level, and
`check-stack-clear` builds the library with the clears left out, at `-O0`, and
requires the scan to find something of each kind of call in the table above but
RSA encryption, whose secret is mixed with fresh random padding. A value that does not differ between the two secrets is
not seen, and neither is a copy of a random number made afresh in each run,
such as the padding of an RSA encryption; the depth gate covers the space
either would be in. `gsec_equal` compares in place and `gsec_random_bytes` has
the kernel write into the caller's buffer, so neither clears.

`gsec_selftest` needs the most: about **50 KB** with GCC at every level from
`-O0` to `-O3`, and about **60 KB** with Clang at `-O0`. It holds a 17 KB SLH-DSA signature above the calls that make and check
it. A small-stack program that runs the self-test first needs that much for it,
whatever it goes on to call.

A thread with a 16 KB stack cannot sign with RSA, and one with 8 KB cannot use
RSA, the curves, ML-KEM, SLH-DSA, scrypt or Argon2; ML-DSA's 7 KB leaves it very
little, and bcrypt's 8 KB nothing. That
is a real configuration - a small embedded RTOS task, or a deliberately small
pthread stack - so the number is recorded here rather than left to be
discovered. The build carries `-fstack-clash-protection` and
`-fstack-protector-strong` where the compiler has them
(`check-harden` asserts they survived the probe), so an overflow is a
crash rather than a silent corruption.

**Link a program that uses the static archive with immediate binding**
(`-Wl,-z,now`, or run it with `LD_BIND_NOW=1`). With lazy binding, the first
call of a process through a symbol runs the dynamic loader, which saves
registers, vector registers among them, on the caller's stack. When that
happens after secret values have passed through those registers, pieces of a
key or of an intermediate can stay there, below anything the library clears or
looks for. The shared library is linked with `-z now` (`check-harden` requires
it), so the calls it makes are bound when it is loaded. The library does not
clear this itself: how much the loader saves, and how deep, belongs to the C
library and the processor.

**The library is compiled without link-time optimization**, whatever `-flto`
the build is given: the Makefile adds `-fno-lto` after the caller's flags.
With it, GCC inlined field arithmetic into an elliptic-curve function's own
frame, above the frame that clears the stack, and left a nonce inverse and a
shared secret there; Clang inlined the RSA clear itself away. It also rewrites
code the constant-time gates judged one file at a time. An archive of plain
objects cannot be seen into by an application's own `-flto`, so a program
links what the gates ran, and `check-lto` holds that. A build of these sources
by another build system must leave link-time optimization off for them.

### The private stacks

A fixed clear reaches as far as the call itself went. A signal that arrives in
the middle of a call puts a frame, with a copy of every register, below
whatever the call was doing, and its handler goes on down from there, so no
depth chosen in advance is sure to cover it, and on an alternate signal stack
nothing clears it at all. Measured on an arm64 host, with one signal at a random
moment in each of 1,440 P-256 signatures and a handler on an alternate stack,
about one in fifteen left pieces of the secrets there (91 and 103 in two runs),
the private scalar and the nonce among them, after the clears and the register
clear. With the private stacks, none did.

So the private-key operations run on a stack of the library's own
(`src/core/private_stack.c`): ECDSA, Ed25519, ECDH and X25519, with their key
generation and public keys; RSA signing, decryption, key generation and the
private key object; ML-KEM key generation and decapsulation; ML-DSA and
SLH-DSA key generation, signing and public keys. Verification, encryption to a
public key, the hashes, the MACs, the key derivations and the ciphers run on
the caller's stack, with their clears.

Each thread has one stack of 128 KiB, a guard page below it, made by its first
such call (or `gsec_private_stack_prepare`) and freed when the thread ends.
A program that calls none of these links none of the private stacks, nor
cutil's fibers, from the static archive; one that only verifies with a curve or
with RSA still does, since verification is in the same object as signing.
The operation runs 2 KiB below the loop that waits at the top. When it
returns, the library blocks every signal, clears the registers, switches back,
and from the caller's stack zeroes the private one from the lowest word that
is not zero up to that loop, then clears the registers again and restores the
signal mask. The private stack is wiped from outside because switching away can
write to it: on 32-bit x86 the dynamic linker, asked for a thread-local
variable, saves registers in a frame some kilobytes deep. Since a stack is zero
between calls, the lowest nonzero word is the high-water mark, whatever wrote
it. The switch is cutil's fiber.

The 2 KiB are there for the wipe: the frames the fiber is suspended in while
the caller wipes it lie in the upper half, which is left alone, and everything
the operation wrote lies below them.

Signals:

- A handler with no alternate stack of its own runs on the private stack, and
  what it leaves is zeroed with the rest. It has what the operation has not
  used of 128 KiB.
- A thread with an alternate signal stack has the library's substituted for
  the call, at least as large as the program's and no smaller than 64 KiB,
  with the program's `SS_AUTODISARM` if it has it. The program's is put back as
  it was. The library's is zeroed if a signal was taken on it: the kernel
  starts at the top, so the library reads the top 16 KiB, and reads the rest,
  which is as large as the program's stack, only if they are not all zero. A
  signal during a call therefore costs, on top of its handler, the time to read
  a stack of that size.
- A call made while on the alternate stack stays on it: switching away would
  let the kernel start the next handler at the top of that stack, over the
  frames of the one that is running.
- A handler may call into the library. A call made while the thread's private
  stack is in use runs where it is, and is cleared with the outer one.
- A handler must not leave a call by `longjmp` or by throwing. If one does,
  the thread's later calls run on the caller's stack, its alternate signal
  stack is still the library's, and nothing is wiped.
- A handler should not call `pthread_exit` during a call either. When one does,
  the thread's destructor puts back the program's alternate stack and wipes and
  unmaps the library's stacks, and the small record cutil keeps for the fiber
  stays allocated. With a C library that runs destructors without unwinding
  first, as musl does, they run on the private stack, which then stays mapped
  and unwiped.

Cancellation is disabled for the length of a call, since unwinding cannot pass
the first frame of a private stack. A debugger or `backtrace` sees the frames
of the call and stops there. No call takes a callback, but a `malloc` of the
program's runs on the private stack if the library calls it there; it must not
unwind, and if it yields a cutil fiber to reach a scheduler of its own it is
resumed at once.

`gsec_private_stack_disable` turns the private stacks off for the rest of the
process, for a program that cannot have a library switch stacks under it. After
it, private-key calls run on the caller's stack with the fixed clears, and the
library makes none of the system calls above. A program needs it, or a build
with `GSEC_NO_PRIVATE_STACK`, when:

- a collector, a profiler or a crash reporter signals threads and expects each
  stack pointer to lie in the stack the thread was made with;
- a system call filter does not allow `sigaltstack`, `rt_sigprocmask`, `mmap`,
  `mprotect` or `munmap` in a thread that signs;
- a thread's first private-key call can be made in a signal handler, and the
  program cannot call `gsec_private_stack_prepare` on that thread beforehand.
  That first call allocates memory, maps a stack and registers a thread
  destructor, none of which is safe there.

Two smaller cases leave a thread's stack mapped, zero, until the process ends:
`dlclose` of the library while other threads that used it are alive, and a
thread destructor of the program's that makes its first private-key call, or
one after the library's destructor, in the last round of destructors.

A call that cannot get a stack runs on the caller's and clears as before. It
does not fail: what it leaves is what every call left before there were
private stacks, and a signing path that starts failing when memory is short is
worse for most programs. One for which it is not calls
`gsec_private_stack_prepare`, which reports `GSEC_ERR_OOM`.

After `fork` the child has the forking thread's stack and can use it. The
other threads' stacks are copied into the child as their ordinary stacks are,
and nothing in the child frees or reads them. The mappings are not marked to
be dropped from core dumps or zeroed by `fork`: the second would break a fork
from a signal handler during a call, and a dump of a process that is signing
holds its key regardless.

There are no private stacks on Windows or macOS, on a target for which cutil
has no fibers (32-bit Arm, RISC-V, little-endian 64-bit PowerPC among them),
or in a build with `GSEC_NO_PRIVATE_STACK`. There the clears above are all
there is, and a signal during a call can leave secrets below them;
`gsec_private_stack_prepare` reports `GSEC_ERR_UNSUPPORTED`. The stack
figures in the tables above still hold everywhere, because a call that falls
back runs on the caller's stack.

Cost. A call pays for two switches, the signal mask, the question whether
there is an alternate stack, reading 128 KiB to find how far it wrote, and,
where there is an alternate stack, reading the top 16 KiB of the library's.
Measured with GCC 16 as the fastest of repeated runs, that is about 3 us on an
x86-64 host and 13 us on an arm64 one: a P-256 signature goes from 59 to
62 us and from 216 to 229 us, an ML-KEM-768 decapsulation from 80 to 85 us and
from 306 to 318 us, and Ed25519, P-384, ML-DSA-44 signatures and X25519 by
about 1% or less. A thread's first call also maps its stack: 40 us more on the
x86-64 host and 65 us on the arm64 one. A 64 KiB stack would save a few
microseconds and leave a signal handler with no alternate stack less than half
the room.

Limits. The copy a debugger, a tracer or the kernel takes of a running call is
out of reach. A fiber switch does not move a CET shadow stack, so a process
that enforces one cannot use fibers, and an executable that links cutil's fiber
object statically, which one that signs with this library's static archive and
cutil's does, is left without the mark that asks for one. Under AddressSanitizer with
use-after-return detection, locals are not on the stack at all.

`make test` requires every private-key function to run on a private stack and
leave it zero, and a marker a handler left during a call to be gone, with the
same call on the caller's stack as the control. `make check-static-wipe`
links a program that only calls `gsec_wipe` with the archive and requires it to
hold no fiber. `make check-private-stack`
builds the library without the wipe, and without the substitute alternate
stack, and requires those tests to fail. The tests of the fixed clears run
with the private stacks switched off.

### The registers after a call

A function returns with whatever it last computed still in the registers it is
allowed to destroy, and there it stays until something else uses them. After a
P-256 signature the nonce was still in one, on x86-64 and on arm64; with the
signature, that is the private key. From a register a value reaches memory
without anyone asking: a signal frame, a context switch, a core dump, or the
dynamic loader saves the lot.

So every public function that handles a secret is one statement, with the body
out of line: `return registers_clear_then(stack_clear_X_then(body(...)));`
where the stack is cleared as the section above describes, and
`return registers_clear_then(body(...));` where the body's own file clears it
(the public-key calls) or there is nothing on it to clear. Success and every
refusal return through the body. With optimization the compiler makes the last
call a jump, after the function's own epilogue; without it (GCC at `-O0`, `-O1`
and `-Og`) the function calls, gives its frame back and returns. Either way
what is reloaded after the clear is only what the function saved on entry,
before it computed anything: its return address, registers that belong to the
caller, and, from GCC for 32-bit Arm at `-O1` and `-Og`, r3, from a slot pushed
to keep the stack aligned, which holds the fourth argument or whatever the
caller had there. The order matters: at `-Os` an epilogue pops stack words into
scratch registers. `tools/check-registers.py` refuses a public function that is
not of this shape. `gsec_registers_clear` is the clear alone, for code outside
the library that copies or encodes a secret. What is zeroed:

| Target | Zeroed |
| --- | --- |
| x86-64 | The general registers a callee may destroy, xmm, ymm and zmm 0 to 31, and the mask registers k0 to k7, as far as the processor has them. CPUID and XCR0 are asked, so nothing runs that the processor or the operating system lacks. |
| 32-bit x86 | The same, with the eight vector registers that mode has. |
| x86-64 Windows | The same, except that rsi, rdi and xmm6 to xmm15 belong to the caller and are restored by the ordinary epilogue; the bits of ymm and zmm 6 to 15 above the low 128 are zeroed. |
| AArch64 | x0 to x17, x18 on Linux, v0 to v7 and v16 to v31, and the upper halves of v8 to v15. The lower halves and x19 to x30 are the caller's. |
| 32-bit Arm, ELF | r1 to r3 and ip, with r0 carrying the result, and, on Linux where the processor has them, d0 to d7 and d16 to d31. d8 to d15 are the caller's. In Arm, Thumb-1 and Thumb-2 state. |
| RISC-V | t0 to t6 and a0 to a7 (to a5 and t2 in the embedded profile), ft0 to ft11 and fa0 to fa7 in a build with floating-point registers, and, on Linux where the processor has the vector extension, v0 to v31. |
| PowerPC | r0, r3 to r12, the count register, f0 to f13, and, on Linux where the processor has them, v0 to v19, the VSX registers over f0 to f13, and the second doubleword of those over f14 to f31. |
| s390x | r0 to r5, f0 to f7, and, on Linux where the processor has the vector facility, v0 to v7, v16 to v31 and the unpreserved half of v8 to v15. |
| SPARC V9 | g1 to g5, o1 to o5 and every floating-point register; o0 carries the result. g6 and g7 belong to the system. The register windows below the caller's are zeroed too. |
| Anything else, MSVC included | **Nothing.** |

The table is for GCC and Clang. Apart from the last row, each target's clear is
written out instruction by instruction: what
`__attribute__((zero_call_used_regs))` reaches depends on the compiler, and on
x86 it leaves zmm16 to zmm31, where the C library's copy routines work on a
processor with AVX-512.

x18 is left alone where it belongs to the platform: on Apple, Windows and
Android, and under a shadow call stack, which Clang reports. GCC does not, and
`-ffixed-x18` defines nothing, so the Makefile defines `GSEC_KEEP_X18` when its
flags hold either. A build made another way needs `-DGSEC_KEEP_X18`: without it
Clang refuses to compile the clear where x18 is reserved, but GCC compiles it,
and under a shadow call stack the program then crashes.

**What this does not cover.**

- A signal, a context switch, a debugger or a core dump **while the call is
  running** sees the registers as they are, and a signal writes them to the
  stack it runs on. A clear of that stack after the call reaches such a frame
  only when it falls within the clear's depth.
- x87 and MMX registers (the library does no floating point), SVE predicate
  registers, the APX registers r16 to r31, and whatever a later processor adds.
- Copies in memory. The stack is the business of the section above.
- What the caller does: the key it passed and the result it was handed are its
  own to wipe, and its own code may leave either in a register.
- A function of an embedder's that the library calls, an allocator for one,
  may save registers while a call is running.
- Built with `-fstack-protector-all` and little or no optimization (Clang at
  `-O0`; GCC at `-O0`, `-O1` and `-Og`), a public function's own epilogue uses
  one register to check the stack guard after the clear. It holds the guard,
  the guard's address or a copy of the result, and nothing of the call.

The register clear costs a few dozen instructions for each call that handles a
secret. On SPARC V9 it also takes thirty-one register windows in turn, so that
no window holds what a returned function left in it, and on a processor with
eight windows most of those are a trap to the operating system each way. The
stack clear does the same there, so a call pays for that twice. The larger cost on a small input is the stack clear. In 32-bit code on
an arm64 host, built by GCC 16.2.0 at `-O2`, a one-byte `gsec_sha256_update`
takes 237 ns, of which all but 57 is the stack clear, and a one-byte
HMAC-SHA-256 update 246 ns; with their families' 3 KiB and 5 KiB they took 393
and 612. An update that completes a block pays the family's depth. A caller
that feeds a hash a few bytes at a time pays the clear for each call, and can
avoid it by gathering its input first. A signal delivered during an update that
clears 1.5 KiB leaves less of its frame within the clear than during one that
clears more.

Three gates hold the table. `tests/unit/test_registers.cpp` fills every
register with a pattern, calls each such function from assembly and reads every
register the moment it returns: what may be destroyed must be zero, and what
must be preserved must be as it was. It runs on x86-64, 32-bit x86 and AArch64,
and skips, saying so, on other targets and under a sanitizer, whose own code
runs after the clear. Registers a processor lacks are not checked on it, and
the test prints which it read. `make check-registers` runs it with GCC and
Clang at `-O0` to `-O3`, `-Og` and `-Os`, holds the list of public functions to
it, and builds the library without the clear to see every test fail.

`make check-registers-asm` needs no other machine: it reads the assembly Clang
writes for every target in the table, and GCC for the host and each installed
cross compiler, and fails when the call to the clear is gone or a register in
the table is not written by the clear's own instructions. What a compiler
happens to write for itself does not count, so a missing instruction cannot
hide behind one. `make check-registers-cross` builds the clear for 32-bit x86,
32-bit Arm in each state, RISC-V, s390x, SPARC V9 and PowerPC with whichever
GCC cross compilers and Clang are installed, at each level and under coverage,
`-finstrument-functions` and `-fsanitize-coverage=trace-pc`, runs it under qemu
and reads the registers, the preserved ones too; it names the targets it could
not run. It tries the clear alone, not every function, which is why the shape
above is checked in the source. Both compile with the library's warning flags,
`-Werror` among them.

The clear is one part of the library, and each target compiles its own arm of
many others. `make check-cross-build` builds all of it, through the Makefile and
so with the flags the Makefile would give that compiler, for x86-64, 32-bit
x86, AArch64, 32-bit Arm (hard and soft float, armv5te to armv7, Arm and
Thumb), RISC-V, s390x, SPARC V9, PowerPC (32 and 64 bit, both byte orders) and
Windows with MinGW, with GCC and Clang, at each level and under the same
instrumentation, and links each ELF archive into a shared object. It fails for
a compiler it cannot find. That part builds and runs nothing; the target then
runs `make check-burn-depth-cross` over the same targets and compilers, because
a clear that is deep enough on the host can be too shallow elsewhere.

## 2. What is implemented

| Function | Contract |
| --- | --- |
| `gsec_equal` | Compare `n` bytes. `GSEC_OK` or `GSEC_ERR_MISMATCH`. The loop is volatile. Under `GSEC_CT_TEST` the accumulator is marked defined before the branch on it, so the branch memcheck sees is on a public result. |
| `gsec_wipe` | Overwrite `n` bytes. Returns a result so a null pointer with a positive length is `GSEC_ERR_INVALID` rather than a crash. |
| `gsec_registers_clear` | Zero every register a function may destroy, for a caller that has just handled a secret itself. It is the clear that ends the library's own calls (see "The registers after a call"). |
| `gsec_poison`, `gsec_unpoison` | Valgrind client requests when `GSEC_CT_TEST` is set, otherwise empty. They return void: marking is not a result the caller branches on. |
| `gsec_random_bytes` | Fill `out` with `n` bytes from the kernel, or leave it wiped and return an error. `n` above `max_random_bytes` is `GSEC_ERR_LIMIT` and does not write. |
| `gsec_random_open` | A `GCU_Random` over that call, with the default cap and no leftover kernel bytes. `NULL` if the handle cannot be allocated. A draw fails when the kernel call fails, and that draw's output is wiped. Release it with `gcu_random_free`. A key still uses `gsec_random_bytes`, which is the call that takes a `GSEC_Limits`. |
| `gsec_sha256_init`, `gsec_sha256_update`, `gsec_sha256_final`, `gsec_sha256` | FIPS 180-4 SHA-256. The message length is public. Message bytes are not a branch condition and not a table index. Final wipes the context. A bit length that does not fit in 64 bits wipes it and returns `GSEC_ERR_LIMIT`. |
| `gsec_selftest` | A known answer, or a round trip where the primitive has a writer, for each implemented primitive except the ones in `check_foundation.py`'s `SELFTEST_EXCLUDED` - RSA verification, whose answer is `rsa_pss.vec` and `rsa_pkcs1.vec`, and RSA key generation, which would add a variable part of a second to every start and whose answers are `rsa_keygen_acvp.vec`. That gate is what makes this sentence true: the claim used to be unenforced and had stopped being accurate, missing ECDSA P-384 signing, and the decrypt direction of both AEADs and of CBC. The DER and PEM known answers went to `gcert_selftest` with the code. Signing's known answer is a 512-bit key. The entropy call folds the output with XOR and then wipes it, and branches on whether any byte was written, which is public. |
| `gsec_sha224` | SHA-256's compression with the FIPS 180-4 section 5.3.2 initial value and a 28-byte digest, in the same file. Its context is SHA-256's under another mark, so neither hash takes the other's. |
| `gsec_sha512`, `gsec_sha384`, `gsec_sha1`, `gsec_md5` | The same shape as SHA-256. SHA-384 is SHA-512's compression with the FIPS 180-4 initial value. SHA-1 and MD5 do not provide collision resistance. MD5 is not a MAC. |
| `gsec_sha512_256` | The same shape again: SHA-512's compression with the initial value of FIPS 180-4 section 5.3.6.2 and a 32-byte digest, so not a cut-off SHA-512. Its caller is HTTP Digest authentication (RFC 7616), which names it and uses the plain hash. HMAC, HKDF, PBKDF2, RSA, and ECDSA do not take it, and SHA-512/224 is not here: neither has a caller. |
| `gsec_sha3_224`, `gsec_sha3_256`, `gsec_sha3_384`, `gsec_sha3_512` | FIPS 202, over the Keccak-f[1600] that ML-KEM, ML-DSA and SLH-DSA use. No length limit. Each function has its own context type and refuses another's. Final wipes the context. |
| `gsec_shake128`, `gsec_shake256` | FIPS 202. The caller chooses the output length. `squeeze` takes bytes and keeps the context, which then takes no more input; `final` takes bytes and wipes it. CMS uses 32 and 64 bytes (RFC 8702). |
| `gsec_hmac`, `gsec_hmac_verify` | HMAC over SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, or SHA3-224 to SHA3-512 (the block is then the sponge's rate); HKDF and PBKDF2 take the same nine. There is no HMAC over SHAKE, which none specifies. A key longer than the block is hashed first. Verify returns `GSEC_ERR_MISMATCH` when a tag of the digest length differs, and `GSEC_ERR_INVALID` when the length is wrong. |
| `gsec_hkdf` | HKDF: extract, then expand. A salt of length zero is HashLen zero bytes. An output longer than 255 digests is `GSEC_ERR_LIMIT`. |
| `gsec_x963kdf` | The ANSI X9.63 KDF (SEC 1 section 3.6.1) over SHA-1 or a SHA-2, which RFC 5753 names for the ECDH recipients of CMS. The shared secret is the ECDH output; the shared information is the caller's bytes. |
| `gsec_pbkdf2` | PBKDF2. Zero iterations are `GSEC_ERR_INVALID`. A different function from `gsec_hkdf`. |
| `gsec_aes_encrypt`, `gsec_aes_decrypt` | One AES block at 128, 192, or 256 bits. The schedule from encrypt init serves both directions. A key byte is not a table index. |
| `gsec_aes_kw_wrap`, `gsec_aes_kw_unwrap`, `gsec_aes_kwp_wrap`, `gsec_aes_kwp_unwrap` | AES key wrap (RFC 3394) and with padding (RFC 5649). The integrity value, and for KWP the length and the padding, are checked together with arithmetic and answered once, `GSEC_ERR_MISMATCH` with the output wiped. A wrapped length that no wrapped key has is the same answer. |
| `gsec_aes_ctr` | That block cipher in CTR. `GSEC_AES_CTR_BE` is the NIST counter. `GSEC_AES_CTR_LE` is the WinZip counter. |
| `gsec_aes_gcm_init`, `gsec_aes_gcm_seal`, `gsec_aes_gcm_open`, `gsec_aes_gcm_wipe` | AES-GCM under a prepared key, for more than one message. Opening computes the tag over the ciphertext and compares it before it decrypts; a mismatch wipes the plaintext buffer. Nonce reuse under one key destroys authentication. |
| `gsec_aes_gcm_encrypt`, `gsec_aes_gcm_decrypt` | The same, with the key expanded and wiped for one message. |
| `gsec_aes_cbc_encrypt`, `gsec_aes_cbc_decrypt` | AES-CBC. No padding, so the length is a multiple of the block, and the initialization vector is the caller's. The mode does not authenticate, and a repeated vector under one key leaks prefix equality. |
| `gsec_chacha20_poly1305_encrypt`, `gsec_chacha20_poly1305_decrypt` | AEAD_CHACHA20_POLY1305. The key is 32 bytes, the nonce 12, the tag 16. Decrypt compares the tag before it decrypts, and a mismatch wipes the plaintext buffer. |
| `gsec_des_encrypt`, `gsec_des_decrypt`, and the EDE2, EDE3, and CBC forms | DES, two-key Triple DES, and three-key Triple DES, with no padding. All are broken, and none is constant-time. They are here because an old archive, PKCS#12, and PBES1 name them. |
| `gsec_rc2_encrypt`, `gsec_rc2_decrypt`, `gsec_rc2_cbc_encrypt`, `gsec_rc2_cbc_decrypt` | RC2, RFC 2268, with the effective key length in bits as its own parameter. Broken, and not constant-time: the key expansion indexes a substitution table with key bytes. It is here because PKCS#12 and PBES1 name it. |
| `gsec_rc4` | RC4. One call either way, since the operation is its own inverse. `out` may be `in`, and a partial overlap is `GSEC_ERR_INVALID`. Broken, and not constant-time. |
| `gsec_x25519`, `gsec_x25519_public`, `gsec_x25519_keygen` | RFC 7748. The scalar is clamped inside the function. The all-zero shared secret is rejected and the output is wiped. |
| `gsec_ed25519_public`, `gsec_ed25519_keygen`, `gsec_ed25519_sign`, `gsec_ed25519_verify`, `gsec_ed25519_ctx_sign`, `gsec_ed25519_ctx_verify`, `gsec_ed25519_ph_sign`, `gsec_ed25519_ph_verify` | RFC 8032. Signing is pure with an empty domain string; the `ctx` pair binds a context of at most 255 bytes, and the `ph` pair signs SHA-512 of the message. Verification rejects a non-canonical point and an S that is not strictly less than the group order. |
| `gsec_ecdh_p256`, `gsec_ecdh_p256_public`, `gsec_ecdh_p256_keygen` | A 32-byte scalar and a 64-byte point, x then y. A scalar that is zero or not below the group order, a non-canonical coordinate, an off-curve point, and infinity are rejected and the output is wiped. A shared x of zero is a result. |
| `gsec_ecdh_p384`, `gsec_ecdh_p384_public`, `gsec_ecdh_p384_keygen` | The same contract on P-384: a 48-byte scalar and a 96-byte point. TLS 1.2 and TLS 1.3 both name this curve for key agreement. |
| `gsec_ecdh_p521`, `gsec_ecdh_p521_public`, `gsec_ecdh_p521_keygen` | The same contract on P-521: a 66-byte scalar and a 132-byte point. The field and the order are 521 bits, so the first byte of each number is 0 or 1. |
| `gsec_ecdsa_p256_public`, `gsec_ecdsa_p256_keygen`, `gsec_ecdsa_p256_sign`, `gsec_ecdsa_p256_verify` | SHA-256 of the message and an RFC 6979 nonce. The signature is 64 bytes, r then s. Signing emits the low s. Verification accepts a high s. An r or s of zero, or one that is not strictly less than the group order, is `GSEC_ERR_MISMATCH`. |
| `gsec_ecdsa_p256_sign_digest`, `gsec_ecdsa_p256_verify_digest`, and the P-384 and P-521 pairs | The same over a digest the caller made, because a certificate may name any of the curves with any hash: SHA-2 (224 to 512 bits) or SHA-3 for signing, whose nonce generator is HMAC with that hash, and any digest at all for verifying, SHAKE's included. A SHAKE digest of 32 or 64 bytes (RFC 8702) is signed by passing the SHA-256 or SHA-512 id, which only derives the nonce. A digest longer than the order is cut to its leftmost bits, and a shorter one is the smaller integer; on P-521 every digest is shorter. A 20-byte digest verifies, so an old SHA-1 signature can be identified, and is not signed. |
| `gsec_ecdsa_p384_public`, `gsec_ecdsa_p384_keygen`, `gsec_ecdsa_p384_sign`, `gsec_ecdsa_p384_verify` | The same contract on P-384: SHA-384 of the message, an RFC 6979 nonce, and a 96-byte signature, r then s. |
| `gsec_ecdsa_p521_public`, `gsec_ecdsa_p521_keygen`, `gsec_ecdsa_p521_sign`, `gsec_ecdsa_p521_verify` | The same contract on P-521: SHA-512 of the message, an RFC 6979 nonce, and a 132-byte signature, r then s. |
| `gsec_ed448_public`, `gsec_ed448_keygen`, `gsec_ed448_sign`, `gsec_ed448_verify`, `gsec_ed448_ctx_sign`, `gsec_ed448_ctx_verify`, `gsec_ed448_ph_sign`, `gsec_ed448_ph_verify` | RFC 8032 section 5.2. A 57-byte seed and public key and a 114-byte signature, with a context of at most 255 bytes, and Ed448ph over 64 bytes of SHAKE256. Verification refuses a non-canonical encoding and an S at or above the order, and checks the equation without the cofactor, as Ed25519's does. The field and the scalar field are `src/ec/mont.h`. The base point has a table of its multiples (90 windows of sixteen points, 158 KiB of read-only data), read in constant time, so signing and key generation do no doubling. |
| `gsec_x448`, `gsec_x448_public`, `gsec_x448_keygen` | RFC 7748 X448: 56-byte scalar and u-coordinate, clamped inside; the all-zero shared secret is refused, as X25519's is. A public key is made from edwards448's table and carried over by the 4-isogeny of RFC 7748 section 4.2; a shared secret is the ladder. |
| `gsec_ecdh_brainpoolp256r1`, `_public`, `_keygen`, and the brainpoolP384r1 and P512r1 sets | ECDH on the curves of RFC 5639: the P-256 contract with 32, 48 or 64-byte numbers. The arithmetic is done on the RFC's own twist with a = -3, to which points are moved on the way in and from which they are moved back, so the same complete addition formulas and the same constant-time table walk as P-256 serve, over the generic Montgomery arithmetic of `src/ec/mont.h`. A scalar, a point and a signature are those of the named (untwisted) curve. G has a table of its multiples, read as P-256's is (52, 77 and 103 windows of sixteen points: 52, 116 and 206 KiB of read-only data), so key generation and signing cost far less than an ECDH. |
| `gsec_ecdsa_brainpoolp256r1_public`, `_keygen`, `_sign`, `_sign_digest`, `_verify`, `_verify_digest`, and the P384r1 and P512r1 sets | ECDSA on the same curves, with the rules of the P-384 functions: SHA-256, SHA-384 or SHA-512 of the message, an RFC 6979 nonce, the low s emitted and a high s accepted. Verification uses no variable-time code. |
| `gsec_rsa_pkcs1_v15_verify`, `gsec_rsa_pss_verify` | The public exponent. PKCS#1 v1.5 accepts the DER DigestInfo, including the NULL, and at least eight 0xff bytes. PSS takes the salt length and encodes one bit shorter than the modulus. A modulus past 4096 bits is `GSEC_ERR_LIMIT`. |
| `gsec_rsa_private_pkcs1_v15_sign`, `gsec_rsa_private_pss_sign` | The same encodings, raised to the private exponent. The exponentiation does not branch on that exponent. The base is blinded with a value from the kernel generator, and the signature bytes are still the unblinded result. The PSS salt is the caller's. A failure wipes the signature. |
| The hashes of RSA | MD5 and SHA-1 (verify only), SHA-224 to SHA-512 and SHA3-224 to SHA3-512 for PKCS#1 v1.5, PSS and OAEP (RFC 9688), and SHAKE128 and SHAKE256 for PSS alone, in RFC 8702's form: 32 or 64 bytes of digest, the SHAKE itself as the mask, and the same id for both. FIPS 186-5 also allows a SHAKE beside MGF1 or beside another hash; those pairings are refused. |
| `gsec_rsa_*_sign_digest`, `gsec_rsa_*_verify_digest` | Every sign and verify call above, one-shot and with a key object, fixed or random salt, over a digest the caller made: for a document hashed in pieces, or a protocol that is handed the hash. The digest's length must be exactly that of the hash named, and any other is `GSEC_ERR_INVALID`. The result is the message form's, byte for byte where no randomness is drawn, and the refusals and protections are the same, the message form and the digest form being one function. MD5 and SHA-1 digests verify and are not signed. |
| `gsec_rsa_pkcs1_v15_encrypt`, `gsec_rsa_pkcs1_v15_decrypt` | RSAES-PKCS1-v1_5. Decrypt is the blinded private operation. The padding scan does not branch on the encoded message, and a bad padding is not an error: it gives a message derived from the key and the ciphertext, by the construction in the IRTF's RSA guidance draft, so the result cannot be used as a padding oracle. OpenSSL 3.5 derives the same bytes, and the oracle compares them. |
| `gsec_rsa_public_key_new`, `gsec_rsa_private_key_new`, and their operations | The functions above with a key made once: the public one keeps the modulus's Montgomery constants, the private one has the primes and uses the Chinese remainder theorem. Same results, same errors, byte for byte where no randomness is drawn. |
| `gsec_rsa_keygen` | FIPS 186-5 appendix A.1.3 key generation at 2048, 3072 or 4096 bits, with e of at least 65537 (65537 unless given), into a private key object. Its caller is a program that makes a certificate's key, to issue with the `certificate` library. See "How RSA keys are generated". |
| `gsec_rsa_private_key_export` | The eight numbers of RFC 8017's RSAPrivateKey out of a key object, generated or imported, into the caller's buffer: n, e, d, p, q, dP, dQ, qInv. It is how a generated key is stored or given to the functions that take numbers. |
| `gsec_rsa_pkcs1_v15_decrypt_fixed` | The TLS 1.2 RSA key-transport primitive. The caller supplies the length and the bytes to keep, and both outcomes are `GSEC_OK`. |
| `gsec_rsa_pkcs1_v15_decrypt_implicit` | Decryption of a message of a length the caller names, with implicit rejection: always that many bytes and `GSEC_OK`, the message when the padding and the length are both good, and otherwise a substitute: the guidance draft's key derivation key (from the hash of d and the ciphertext) expanded by its PRF to that many bytes under the label `fixed length`. Unpredictable without the key and the same every time. The PRF takes the output length, so substitutes at two lengths, and what `gsec_rsa_pkcs1_v15_decrypt` gives for the same ciphertext, are unrelated: a sender who chooses the length learns nothing by comparing them. It is for a key transported under RSA, as in CMS. The substitute is made and read whatever the padding is, and a mask chooses, so this is in the constant-time gate. The clear below the call would hide a missing wipe from the stack scans, so `make check-rsa-wipes` looks at the wipes themselves. |
| `gsec_rsa_oaep_encrypt`, `gsec_rsa_oaep_decrypt` | RSAES-OAEP. The hash is the label hash and MGF1. A bad label and bad padding are both `GSEC_ERR_MISMATCH`. |
| `gsec_scrypt` | RFC 7914. N is a power of two and at least 2; the working set is 128*r*(N+p+2) bytes, and more than `max_password_memory`, or N*r*p above `max_scrypt_work`, is `GSEC_ERR_LIMIT` and allocates nothing. ROMix reads memory at an index derived from the password, so this is not in the constant-time gate. |
| `gsec_bcrypt`, `gsec_bcrypt_2a`, `gsec_bcrypt_2x` | `$2b$`, which is also `$2y$`; the other two check a `$2a$` and a `$2x$` hash. The salt is the caller's 16 bytes and the cost is log2 of the round count. A password past 72 bytes is `GSEC_ERR_INVALID` rather than silently truncated. The output is the 24-byte ciphertext, not a modular-crypt string. The key schedule indexes from the password, so this is not in the gate. |
| `gsec_argon2`, `gsec_argon2_version`, `gsec_argon2_phc`, `gsec_argon2_phc_verify` | RFC 9106 at version 0x13, with Argon2id the type for a new store. `gsec_argon2_version` also takes 0x10 to check an old hash, and a PHC string with no version is read as that version. The salt is at least 8 bytes, and the cost parameters are public. Argon2d, and Argon2id after the first half of the first pass, index from the password, so none of the three is in the gate. |
| `gsec_mlkem768_keygen` | FIPS 203 ML-KEM-768 key generation, with d and z from the kernel generator. The encapsulation key is 1184 bytes and the decapsulation key 2400. Outputs that overlap are `GSEC_ERR_INVALID`; a generator failure is `GSEC_ERR_IO`. Both outputs are wiped on any failure. |
| `gsec_mlkem768_keygen_from_seed` | The key pair a 64-byte seed, d then z, stands for (FIPS 203 algorithm 16), for a private key kept as its seed (RFC 9935). Another length, a null or an overlap is `GSEC_ERR_INVALID`; a refusal wipes the outputs that do not overlap the seed. |
| `gsec_mlkem768_encaps` | Encapsulation to a peer's key, with m from the kernel generator: a 1088-byte ciphertext and a 32-byte shared secret. A key of the wrong length is `GSEC_ERR_INVALID`, and one with a coefficient not below q (the modulus check of section 7.2) is `GSEC_ERR_CORRUPT`. Neither output may overlap the key or the other output (`GSEC_ERR_INVALID`, and the key is left as it was); both are wiped on any other failure. The key is copied once, and the copy is what is checked and used. |
| `gsec_mlkem768_decaps` | Decapsulation. A key or ciphertext of the wrong length is `GSEC_ERR_INVALID`; a key whose stored hash is not the hash of its encapsulation key (section 7.3) is `GSEC_ERR_CORRUPT`. A ciphertext that does not re-encrypt is not an error: the result is the implicit-rejection key J(z ‖ c), chosen by a mask, so neither the return value nor the time says which. The output may not overlap either input (`GSEC_ERR_INVALID`, and the input is left as it was); it is wiped on any other failure. |
| `gsec_mlkem1024_keygen`, `_encaps`, `_decaps` | ML-KEM-1024, with the contract of the three rows above. The encapsulation key and the ciphertext are 1568 bytes each, the decapsulation key 3168, the shared secret 32. A key or ciphertext of the other set is a wrong length. |
| `gsec_mldsa44_keygen`, `_keygen_from_seed` (and `65`, `87`) | FIPS 204 key generation from a 32-byte seed, drawn from the kernel generator or given. `keygen` returns the seed, which is the form of the private key to store (RFC 9881 section 6). The public and private keys are 1312 and 2560 bytes (44), 1952 and 4032 (65), 2592 and 4896 (87). |
| `gsec_mldsa44_public` (and `65`, `87`) | Checks an expanded private key against itself (s1 and s2 in range, t0 and tr the ones the rest gives) and recovers its public key. A key that fails is `GSEC_ERR_CORRUPT`. Nothing in the key ties K to the rest, so no check sees a changed K. |
| `gsec_mldsa44_sign`, `_sign_deterministic` (and `65`, `87`) | FIPS 204 ML-DSA.Sign with a context of at most 255 bytes: hedged with 32 bytes from the kernel generator, or with none. The signature is 2420, 3309 or 4627 bytes. A coefficient of s1 or s2 out of range is `GSEC_ERR_CORRUPT`; t0 and tr are not checked here. No output may overlap an input; a failure wipes the signature. |
| `gsec_mldsa44_verify` (and `65`, `87`) | ML-DSA.Verify. A wrong length, or a context past 255 bytes, is `GSEC_ERR_INVALID`; a hint that is not the one encoding of a hint (algorithm 21) is `GSEC_ERR_CORRUPT`; a coefficient of z at or above gamma1 - beta, or a challenge that does not match, is `GSEC_ERR_MISMATCH`. |
| `gsec_slhdsa_keygen`, `_keygen_from_seed` | FIPS 205 key generation for one of twelve parameter sets, from 3n bytes drawn from the kernel generator or given (SK.seed, SK.prf, PK.seed). The public key is 2n bytes and the private key 4n, with n of 16, 24 or 32. |
| `gsec_slhdsa_public` | Computes PK.root again and compares it with the private key's. A key that fails is `GSEC_ERR_CORRUPT`. Nothing in the key ties SK.prf to the rest. |
| `gsec_slhdsa_sign`, `_sign_deterministic` | slh_sign with a context of at most 255 bytes: hedged with n bytes from the kernel generator, or with PK.seed in their place. The signature is 7856 to 49856 bytes. A key whose PK.root is not the one its seeds give is `GSEC_ERR_CORRUPT`. No output may overlap an input; a failure wipes the signature. |
| `gsec_slhdsa_verify` | slh_verify. A wrong length, an unknown set, or a context past 255 bytes is `GSEC_ERR_INVALID`; a signature that does not match is `GSEC_ERR_MISMATCH`. |
| `gsec_slhdsa_sign_prehash`, `_sign_prehash_deterministic`, `_verify_prehash` | HashSLH-DSA with SHA-256, SHA-512, SHAKE128 or SHAKE256. SHA-256 and SHAKE128 are refused with n of 24 or 32 (FIPS 205 section 10.2.2). |
| `gsec_slhdsa_public_key_len`, `_private_key_len`, `_seed_len`, `_signature_len` | The set's lengths, or 0 for an unknown id. |
| `gsec_allocator_default` | cutil's default allocator. |
| `gsec_limits_default` | Fills the default caps. NULL is ignored. |
| `gsec_result_string` | Static string, including for a value outside the enum. |
| `gsec_version_string`, `gsec_version_number` | The version the Makefile generated. Packed as `(major << 16) \| (minor << 8) \| patch`. |

The public umbrella is `security.h`.

### How RSA's private operation is built

A private key comes in two forms. The one-shot functions take n, e and d, and
raise to d modulo n: one exponentiation of the modulus width. A
`GSEC_RsaPrivateKey` holds p, q, dP, dQ and qInv as well and takes the Chinese
remainder theorem (RFC 8017 section 5.1.2), two exponentiations of half the
width recombined by Garner's formula. Both are checked with the public exponent
before anything is made of the result. That check is what makes the second form
safe to have: a fault in one half of it gives a result whose greatest common
divisor with n is a prime (D. Boneh, R. DeMillo, R. Lipton, "On the importance
of checking cryptographic protocols for faults", EUROCRYPT 1997). The key
itself is checked when it is made: n = p q, qInv q = 1 modulo p, e dP = 1
modulo p - 1, e dQ = 1 modulo q - 1, d = dP modulo p - 1 and dQ modulo q - 1,
and a private operation on 2 is undone by e. The four congruences on the
exponents are computed exactly, by a remainder that takes one bit at a time,
since p - 1 is even: a test on a value alone passes an exponent that is wrong
by a part of p - 1 the value's order divides. d is checked because the
substitute message of a bad PKCS#1 v1.5 padding is made from it, and a d that
can be guessed makes that message guessable. p and q are not tested for being
prime. Both primes are held at one limb count, the larger one, so that n is
below p R and q R and one Montgomery reduction takes a value modulo n to a
value modulo either prime, without a division.

Arithmetic is Montgomery's, on 64-bit limbs where the compiler has a 128-bit
integer: the interleaved form for products, and a squaring that computes each
cross product once (Koç, Acar and Kaliski, the paper named below). R^2 is
made by doubling and squaring when a modulus is set up, which a key object
does once and a one-shot call on every call. The secret exponentiation walks
the modulus width four bits at a time and reads its whole table of 16 through
masks for each window. The blinding factor is drawn below the modulus by
clearing the bits above it, and is inverted by the divsteps of D. J. Bernstein
and B.-Y. Yang ("Fast constant-time gcd computation and modular inversion",
TCHES 2019), a fixed number of them for the width. A limb is 32 bits where
there is no 128-bit integer, and `tests/unit/test_bn.cpp` also runs that form.

What a private operation or the key constructor computes from a secret is
wiped by name before it returns. That does not reach what the compiler keeps
for itself: at `-O0` on arm64 the 128-bit accumulator of the last
multiplication stayed in a dead frame, holding the top sixteen bytes of the
blinded result. That value is the answer times a random factor that is not
kept, so it says nothing about the key or a message without that factor, but
nothing wiped it. So each private call and the key constructor does its work in
a function of its own and then clears 24 KiB below its entry point, which is
more than any of them reaches.

`tests/unit/test_rsa_stack.cpp` runs each on a stack it painted first and looks
there for the key's numbers, what is made of them, and the message of a
decryption. It also requires every byte the call wrote below its entry point to
be zero afterwards, which fails wherever the clear is missing or too shallow,
whether or not that compiler left a secret there. `check-stack-levels` repeats
it with the library built by GCC and by Clang at `-O0`, `-O1`, `-O3`, `-Og` and
`-Os`, and `testCurve25519_stack` does the same for X25519 and Ed25519.
It looks for any eight bytes of a secret, since a compiler may leave half of a
spilled register pair.

A key object is allocated, is not changed after it is made, and is wiped when
it is freed.

### How RSA keys are generated

`gsec_rsa_keygen` is FIPS 186-5 appendix A.1.3, random probable primes, with
the parameter checks and the pairwise consistency test of NIST SP 800-56B
Rev. 2 section 6.3. It is not a validated module, and the standard's demand
for an approved random bit generator is met only as far as the operating
system's generator meets it: every candidate and every Miller-Rabin base comes
from `gsec_random_bytes`.

A candidate for p is a fresh draw of half the modulus's length with its low
bit set. It is refused unless it is at least the square root of two times
2^(bits/2 - 1), and, for q, further than 2^(bits/2 - 100) from p; then unless
no odd prime below 8192 divides it, p - 1 shares no factor with e, and every
round of Miller-Rabin passes, each with its own base drawn uniformly from
2 to p - 2 (appendix B.3.1). The rounds are table B.1's: 5 at 2048 bits and 4
at 3072 and 4096, for an error probability of at most 2^-112, 2^-128 and
2^-144. At 4096 bits that is less than the modulus's security strength, which
NIST SP 800-56B Rev. 2 table 2 puts at 152 bits. d is the inverse of e modulo
lcm(p - 1, q - 1); a d of at most 2^(bits/2) is refused and both primes are
drawn again. The finished key goes through the same check an imported one does: the congruences of the
private numbers, and a private operation that the public one undoes.

The standard fails the procedure after 5 nlen candidates for p or 10 nlen for
q. That is not a sign of a broken generator: an e with many small factors
leaves few primes p with p - 1 coprime to it, about 18 in 100 for the product
of the odd primes through 53, which is below 2^64 and so accepted, and then
about one run in 180 reaches the limit for p. The alternatives were to refuse
an e that FIPS 186-5 allows, or to report an internal error for it one time in
200. Instead the call runs the whole procedure again, which its caller would be
free to do, up to 32 runs; each run keeps the standard's limits, and all 32 of
them fail with a probability below 2^-200. A source that draws 512 times in a
row outside the range is broken, and ends the call at once with
`GSEC_ERR_INTERNAL`.

What the time and the addresses show. A refused candidate is thrown away and
nothing kept depends on it, so which test refused it is treated as public: the
search declassifies each of those answers and branches on it. Every one of
them is the same for the two primes that are kept, so they say nothing about
them, with one exception. A Miller-Rabin base outside 2 to p - 2 is drawn
again, as appendix B.3.1 requires, and whether it was is declassified too. For
a kept prime p of half the modulus's length that happens to a draw with
probability 1 - (p - 3) / 2^(bits/2), from nearly 0 to about 0.29, so the
number of redraws depends a little on how large p is. One generation gives an
observer the 4 or 5 bases of each prime to estimate a bound on its top bits
from, which narrows it very little.

Up to each answer, and in everything computed from p and q afterwards
(the greatest common divisor, the inversions, the divisions), the code has no
branch and no address that depends on a value: the gcd is a binary one with a
fixed number of steps, trial division multiplies by a reciprocal instead of
dividing, and Miller-Rabin's exponentiation runs the low 64 bits of its
exponent one at a time with a multiplication every time, so the number of
trailing zeros of p - 1 does not show either. A p - 1 divisible by 2^64,
which a random prime is with a probability of 2^-63, takes a second path
that does show it. n is public. `tools/ct/clean` runs a generation that
refuses a candidate at every step before keeping two, and then an export,
under memcheck with every drawn byte poisoned.

The candidates and everything derived from the primes are wiped by name, the
call clears its stack and registers as the other private-key calls do, and
`tests/unit/test_rsa_stack.cpp` looks on the stack afterwards for p, q,
p - 1, q - 1, lambda(n) and the private numbers.

`tests/data/vectors/rsa_keygen_acvp.vec` holds NIST's ACVP key generation
cases: keys to derive from given primes, and pairs of primes to keep or
refuse. `rsa_keygen.vec`, from `tools/gen-rsa-keygen-vectors.py`, holds a
candidate on each side of each condition, including a Carmichael number and
primes that give a d that is too small. The unit tests feed both to the
generator through an internal source of draws; no public function takes one.

How long it takes. The time is the search's, so it varies widely from one key
to the next. Measured one key of this library and one of OpenSSL 3.5.7 in
turn, `EVP_PKEY_generate` with e of 65537, GCC 16.2.0 at `-O2`, one core of an
an x86-64 laptop:

| Modulus | Keys | This library, mean / median / 90th percentile | OpenSSL |
| --- | --- | --- | --- |
| 2048 | 200 | 55 / 46 / 106 ms | 32 / 29 / 55 ms |
| 3072 | 100 | 201 / 171 / 385 ms | 107 / 95 / 195 ms |
| 4096 | 60 | 634 / 549 / 1242 ms | 362 / 316 / 758 ms |

The longest of the 4096-bit keys took 2.3 seconds here. `make bench` prints the
mean on the machine it runs on.

### How AES is built

Four blocks are sixty-four bytes, held as eight 64-bit words of bit planes, so
the S-box is a straight line of AND and XOR and neither a key byte nor a block
byte selects a branch or a table entry. `tools/gen-aes-sbox.py` derives that
straight line from FIPS 197's definition by writing GF(2^8) as a tower of
quadratic extensions, checks it on all 256 bytes, and `check-sbox` requires the
committed circuit to be what it writes. The first version raised every byte to
the 254th power one bit at a time, which was also free of tables and ran
AES-GCM at 1 MB/s. GHASH multiplies with the integer multiplier, keeping
carries out by spreading each operand over every fourth bit.

`tests/unit/test_aead_modes.cpp` holds a second AES and a second GHASH, written
one byte and one bit at a time, and compares every mode with them at every
length across the four-block boundary.

### The instruction paths

On x86-64, AES-NI with PCLMULQDQ and SSSE3; on little-endian Linux arm64, the
ARMv8 cryptographic extensions' AES and PMULL. Init asks the processor once,
through CPUID or the kernel's hardware capabilities, and records in the
context which implementation it chose, so a schedule is only ever read by the
code that wrote it. Every call on a context compares the implementation it
names with that one answer, and refuses one this processor cannot run with
`GSEC_ERR_INVALID`: a context copied from another process, or one whose memory
was overwritten, could otherwise execute an instruction the processor does not
have, and that ends the process. A processor with one half and not the other
(AES without the carry-less multiply) gets the portable code: one
implementation serves a whole context, cipher and GHASH alike. The portable
code stays, on every target, and is what the instruction paths are tested
against.

The OS-support half of the decision follows the encoding. The x86 path is
built with legacy SSE encodings, which need only CR4.OSFXSR, and an x86-64
process cannot run without it. A build that lets the compiler emit VEX
encodings (`-mavx` and above) also requires CPUID.OSXSAVE and XCR0 bits 1 and
2, as the Intel SDM's table 2-21 says. On arm64 the kernel's `HWCAP_AES` and
`HWCAP_PMULL` are the operating system's statement, and are all that is read.
macOS and Windows on arm64 build the portable code; their own detection is
planned, not done. 32-bit and big-endian targets build the portable code only,
big-endian arm64 included: the arm64 path takes its lane order from
little-endian loads and has been run only little-endian.

The key schedule is the portable one, expanded without tables, stored as FIPS
197's bytes; the decryption keys for the equivalent inverse cipher are its
InvMixColumns, computed in place. Every context has room for both, so a
context the portable code initialized carries an inverse schedule it never
fills or reads (240 zero bytes, wiped with the rest). No key-assist instruction is used. GHASH
works on the byte-reversed field element, so a carry-less product needs only a
one-bit shift before the reduction, and the hash takes four blocks per
reduction with H through H^4 kept in the GCM context. The cipher takes up to
eight blocks at once. Nothing selects a branch, an address or a loop count
from a key, a block or a counter. memcheck in `check-ct` sees around an
instruction, not inside one: what AESENC or AESE does with its operands is the
processor vendor's statement, and the gate runs every AES call once per
implementation the host can run, and says which it could not. Each case runs
at every key size and at lengths that reach the widest code: two groups of
eight blocks, CTR's eight-block run, CBC decryption over eighteen blocks and a
prepared GCM key over 300 bytes. On a processor whose kernel reports AES-NI,
PCLMULQDQ and SSSE3 (or AES and PMULL), the gate fails unless that path was
among the ones checked, a fact it reads from `/proc/cpuinfo`, not from the
library. Two planted defects inside the x86 path, a branch on an AESENC result
and a table index from a PCLMULQDQ result, are reported by it, which shows
memcheck carrying the poison through both instructions. On arm64 the gate has
not run on a processor with the extensions.

What a call leaves on the stack is wiped before it returns. The arrays the
code names - blocks, counter blocks, the portable code's bit planes - are
wiped where they are declared. What the compiler keeps without a name cannot
be: in an unoptimized build every helper keeps its arguments in its own frame,
and those arguments are round keys and powers of H, and an intrinsic's operands
are copied there too. So each public function overwrites the 5 KiB below its
own frame after its body returns, once, as the section on the stack above
says. Wiping the named locals alone was tried first and left round key 0,
the last round key and H on the stack at `-O0`. The stack test of AES runs
each one-shot call alone on a stack it painted and looks for the schedules as
stored, FIPS 197's round keys and their InvMixColumns, H in both byte orders,
and J0; `make test` runs it at `-O2` and `make test-debug` at `-O0`.

`tests/unit/test_aes_dispatch.cpp` holds the dispatcher to the processor read
a second way, with its own CPUID and XGETBV, so one that settles for the
portable code on a capable host fails, and checks the decision on facts no
host has: VEX without OSXSAVE, AES without PMULL. A build with VEX encodings
(`EXTRA_CFLAGS` and `EXTRA_CXXFLAGS` both `-mavx2`) is what exercises the XCR0
half on a real processor. It compares each path's schedule with FIPS 197's
appendix A, and every mode on every path with the portable code at every key
size and at lengths from empty to past the eight-block group and either side
of 128 blocks, unaligned, and in place for every mode in both directions. Each
AES test suite runs once per implementation, the committed vectors included
(CBC's has SP 800-38A's AES-192 case), and one the host cannot run is reported
as skipped, never passed. `make check-oracle-aes` holds each implementation
the host can run to OpenSSL and to all of Wycheproof's `aes_gcm_test.json`,
through the examples linked with a main that forces it, and `make
fuzz-replay-aes` replays the committed AES corpora once on each.
`GSEC_AES_PORTABLE_ONLY` at build time leaves the instruction paths out.

`make bench` prints the AES rows once per implementation the host can run.
These were measured with GCC 16.2.0 at `-O2` on a 32-thread x86-64 build host
with AES-NI, shared with other work (load average 2 to 6), in megabytes per
second, the median of three runs. The "prepared" rows seal under a key
initialized once, as TLS does; the one-shot rows include the key schedule, and
for GCM the powers of H, on every call, which is most of the cost at 64 bytes.
Every call also clears 5 KiB of stack, as described above, which is a few
percent of the 64-byte rows. CBC encryption is one block after another by
definition. CTR is slower than GCM's counter mode because its 128-bit counter
is stepped and XORed a byte at a time around the eight blocks the instructions
take at once.

```
                                64 B    1 KiB   16 KiB
aes-128-gcm prepared seal
  portable                        79      150      158
  x86-aesni                      371     1684     2105
aes-256-gcm prepared seal
  portable                        63      118      125
  x86-aesni                      324     1454     1798
aes-128-gcm one-shot seal
  portable                        37      131      157
  x86-aesni                       77      801     1944
aes-128-ctr one-shot
  portable                        67      172      191
  x86-aesni                       94      649     1001
aes-256-cbc encrypt one-shot
  portable                        27       38       39
  x86-aesni                       70      264      320
aes-256-cbc decrypt one-shot
  portable                        50      111      119
  x86-aesni                       83      842     1986
chacha20-poly1305 seal           145      275      292
```

### What Ed25519 verification accepts

Verification refuses an encoding that is not canonical: a y at or above the
field prime, an S at or above the group order, and the point with x = 0 and the
sign bit set. It accepts a public key or an R of small order, as RFC 8032
does, and it checks the equation without multiplying by the cofactor. That is
deliberate. RFC 8032 permits either equation, the unmultiplied one is the
stricter and is what most implementations check, and refusing a small-order key
would refuse signatures other libraries accept. A protocol that needs a
signature to bind one key - a key-ownership proof, say - hashes the key into the
message, which is what `k` already does here. Two verifiers that must agree on
every input, as a consensus protocol's must, have to be the same verifier.

### How ML-KEM is built

Each function is the algorithm of the same name in FIPS 203, written from its
pseudocode, and there is one of each for all three parameter sets: k, du, dv and
the three lengths of table 2 and table 3 come from a `MlkemParams`, the three
public headers are wrappers over it, and arrays are sized for k = 4. eta1 is
3 in ML-KEM-512 and 2 in the others, and eta2 is 2 in all, so one sampler
takes eta, which is public, and reads 64 eta bytes of its PRF. A coefficient is a
`uint16_t` held in [0, q) between operations. A product is reduced by one multiplication by floor(2^32 / q) and one masked
subtraction, and Compress divides the same way, so no coefficient chooses a
branch, a table entry or a division's running time. The matrix A is sampled
an entry at a time where it is used and never stored, which samples it as
often as storing it would and keeps 4.5 KiB off the stack. The SHA-3
functions and SHAKE128 and SHAKE256 are one Keccak-f[1600] in `src/sha3/`,
the public calls and the lattice code alike, and judged by NIST's ACVP sets. The
SHAKE128 set asks for at most 512 bits, less than one block, so it never
reaches a second permutation of the squeeze, which SampleNTT reads a block at
a time for as long as its loop runs; SHAKE256's goes to 4096 bits, but each in
one call. `shake_squeeze.vec` is the second source for
that: outputs of up to five blocks and three bytes from Python's hashlib,
written by `tools/shake_squeeze_vec.py` and pinned in the vector manifest,
compared both in one call and squeezed in pieces that straddle every block
edge.

Two things branch, and both on public data. SampleNTT's rejection loop runs as
many times as the bytes of the seed rho decide; rho is in the encapsulation
key, and A is public (section 3.3 of the standard says the same). The modulus
and hash checks return a result the caller branches on, and the inputs they
read are the encapsulation key and its hash, which are public; the hash check
compares through `gsec_equal`. Decapsulation's comparison of the ciphertext
with its re-encryption reads the whole ciphertext every time and becomes a mask
through `src/core/mask.h`, and the key is selected through that mask.

The constant-time gate runs all three through the deterministic forms of
section 6, with d, z and m marked secret, and decapsulation with the secret
parts of the key marked (the encryption key s and z), on a ciphertext that
re-encrypts and on one that does not. Key generation marks rho public at the
point it is derived, because it goes into the encapsulation key.

memcheck, which the gate runs, reports a conditional jump or a memory
address computed from a marked byte. It does not report a conditional move,
and at `-O2` both GCC and clang compile a short secret if/else to one: a
masked subtraction rewritten as `(r >> 31) ? r + Q : r`, a CBD coefficient
chosen by `x >= y`, and the key chosen by `if (same)` all pass `check-ct`.
That code is constant time on x86-64 as compiled, but the C does not promise
it elsewhere, so `check-ct-O0` runs the same cases over an unoptimized build,
where the branch the source wrote stays a branch, and each of those three is
reported there. A table indexed by a secret byte and an early exit from the
ciphertext comparison are reported at both levels. memcheck also says
nothing about a division, whose time depends on its operands on many
processors; `check-secret` refuses a division or remainder by either q anywhere
under `src/`, and ML-KEM and ML-DSA divide by multiplying.

`check-ct-Os` runs the cases over code both compilers optimized for size, which
rewrites loops the other levels leave alone. GCC counted the eight-block loop
of AES counter mode in the counter itself, which comes from a secret for some
nonce lengths, so those blocks' counters are now written out one by one.

The field arithmetic of P-256, P-384 and P-521 has a second arm, without a 128-bit
product, that a 64-bit build never compiles. `check-ct-portable` runs the same
cases with `-DGSEC_NO_INT128`, which also builds RSA on its 32-bit limbs.

The arm64 path that uses the processor's AES and PMULL instructions is **not**
checked for constant time. memcheck runs only on the machine it is checking, it
cannot run under an instruction emulator, and no arm64 host these gates have run
on has the AES extensions; `check-ct` prints that it skipped the path. The code
has no table lookup by a secret, which is read from the source and not tested.

The deterministic forms (`KeyGen_internal`, `Encaps_internal`) take d, z and m
from the caller. One use of them is public: section 3.3 lets a key be kept as
its seed (d, z) and expanded again, the private-key form of RFC 9935, and
`gsec_mlkem*_keygen_from_seed` does that. The internal forms are hidden in
the shared library and declared in no public header, and `make check-symbols`
fails when the shared library exports any symbol that is not a `gsec_`
function a header in `include/` declares with `GSEC_API` (the namespace
alone would not do: internal names carry it too). The unit tests, the
constant-time gate and the fuzz targets reach them through the static archive,
which is how the ACVP key-generation and encapsulation vectors run. NIST's
revised ML-KEM test set, which adds the seed form of the decapsulation key and
ciphertexts made to fail re-encryption by one coefficient, runs beside the
first; a seed-form case checks that the seed makes the expanded key it gives,
because decapsulation takes the expanded key.

`make check-oracle` holds each set to its four Wycheproof files and to
OpenSSL. In each set, Wycheproof's test file has 20 cases whose seed is not
64 bytes, for an interface that takes a seed; this library takes none, so
they are not asked, and the count is pinned at 20 so that a new file moving
more cases out of reach is seen. Every case asked must pass, and the gate
prints the cases, the ones asked and the ones passed for each file. Against
OpenSSL it runs three rounds each way: this library encapsulates to OpenSSL's
key and OpenSSL decapsulates, and the reverse, with OpenSSL reading this
library's keys as SubjectPublicKeyInfo and PKCS #8. Each round also changes
one bit of a ciphertext at six places (each end, the middle, and either side
of where v begins) under each key, and both implementations must decapsulate
it to the same implicit-rejection key and not to the honest one.

One difference from OpenSSL is deliberate. OpenSSL refuses, when it imports
a decapsulation key, one whose secret vector s or embedded encapsulation key
has a coefficient of q or more. FIPS 203 section 7.3 asks decapsulation to
check the key's length and that its stored hash is the hash of its
encapsulation key, and nothing more; section 7.2's modulus check is on the
encapsulation key given to encapsulation. This library checks exactly
those, and ByteDecode12 reads every coefficient modulo q, so a
decapsulation key whose s holds c + q in place of c decapsulates exactly as
the key with c does, and one whose embedded encapsulation key has a
coefficient of q or more, with that key's hash stored, is decapsulated
rather than refused (`DecapsulationKeyIsReadModuloQ`). The standard defines
the result, a key from this library's key generation never has one, and a
caller who imports keys and wants the stricter check can encapsulate to the
embedded encapsulation key, which section 7.2 refuses.

Every local that held a secret is wiped by name before a function returns,
and each public call, or section 6 function called on its own, then clears
10 KiB below its own frame, where the work and its helpers left what no name
reaches: spilled temporaries, and at `-O0` every
scalar a loop kept, products of secret coefficients among them.
`tests/unit/test_mlkem.cpp` runs each call, for every set, on a stack it
painted first and afterwards looks for d, z, sigma and its PRF outputs, s and e, m and
Decompress_1(m), r and its PRF outputs, y, e1, e2, K and the rejection
key, sixteen bytes at a time as each is held in memory; the public calls are
handed the test's d, z and m through the replaced generator, so what is looked
for is what they held. It also requires the kilobyte above the deepest 128
bytes the call reached (the clear's own call to `gsec_wipe`) to be zero,
which shows that the clear is there and reaches past the callees;
`check-burn-depth` is what sizes it. `make test` runs the scan on the
release build (`-O2`) and, through `check-stack-levels`, on builds by both
compilers at `-O0`, `-O1`, `-O3`, `-Og` and `-Os`. The work of each section 6
function is out of line, so that the clear reaches its frame too: at `-O1` GCC
has been seen to copy z into the decapsulation key through a spill slot there.

Both stack tests scan from the bottom of the buffer to the frame of the
function that makes the call, and no further (`tests/stack_scan.h`). Above
that frame the C library keeps the thread's descriptor and thread-local
storage, which hold values of the machine and not of the call. The
restartable-sequences area there records the number of the CPU the thread is
on, and on CPU 13 of an x86-64 host, under a kernel that leaves the area's
flags zero, those bytes are a chunk of `e1` that is all zeros but one
coefficient: the test failed there with nothing left on the stack, and passed
under a kernel that sets a flag. Each scan is first shown a call that does
leave a needle, and fails if it cannot see it.

`make bench` prints a row for each of the three calls of each set. Measured
with GCC 16.2.0 at `-O2` on one CPU of a 32-thread x86-64 build host that was
busy with other work (load average 32 to 40, so compare the rows with each
other rather than with another machine), operations per second, the median of
five runs; X25519 (one scalar multiplication, `gsec_x25519_public`) on the
same runs for scale. Key generation and encapsulation include the kernel
generator call, all three the clear below the frame, encapsulation the copy of
its key, and encapsulation and decapsulation the section 7 checks.

```
mlkem768 keygen        15378 /s     65.0 us
mlkem768 encaps        14111 /s     70.9 us
mlkem768 decaps        11275 /s     88.7 us
mlkem1024 keygen        9914 /s    100.9 us
mlkem1024 encaps        9455 /s    105.8 us
mlkem1024 decaps        7771 /s    128.7 us
x25519                  1752 /s    570.8 us
```

No output of the three calls may share a byte with an input or with the
other output. Until 2026-12-10 an output was allowed to overlap an input,
and that combined badly with the rule that a failed call wipes its outputs:
a shared secret placed over z inside the decapsulation key, given a
ciphertext of the wrong length, zeroed z, which made every later rejection
key J(0 || c) and so public (algorithm 18 makes z secret, and section 3.2
says why it must stay so); placed over the encryption key s it made every
later ciphertext fail silently; and encapsulation zeroed the caller's
encapsulation key on a refusal. Now an overlap is refused before anything is
written, and the refusal wipes only an output that overlaps no input, so no
failure writes to a byte the caller gave as input. A wrong length does not
hide an overlap: the input is taken to span the longer of the length given
and the length the parameter set fixes. Keeping any of the old permissions
would mean a failure that leaves an output unwiped, which is the other half
of the same contract, so none was kept.

Encapsulation copies the caller's key once, checks the copy, and encrypts to
the copy, so the key used is the key section 7.2 checked even if the
caller's memory changes during the call (the test changes it from inside the
draw of m, the one moment between check and use it can reach).

A key pair used once, as TLS uses one (SP 800-227 calls this an ephemeral
key), is wiped by its caller after that use. The combination of this shared
secret with X25519's or P-256's, or of P-384's with ML-KEM-1024's, is the TLS
library's, not this one's.

### How ML-DSA is built

Each step is the algorithm of the same name in FIPS 204, written from its
pseudocode. A coefficient is a `uint32_t` held in [0, q) between operations.
A product is reduced by Montgomery reduction, with one factor of a pointwise
product in Montgomery form; `Power2Round` shifts, and `Decompose` divides by
2*gamma2 by multiplying by its reciprocal, which the unit test compares with
the definition for every value below q. Nothing divides by q. SHAKE is the
library's own, the one ML-KEM uses.

The branches and addresses that depend on a secret are the ones the standard
has: rejection sampling of s1 and s2, which shows how many half bytes were
rejected and not which values were kept; the challenge sampled from c-tilde,
which is a hash of the message representative and the commitment; and whether
an attempt of the signing loop was rejected. Each is declared to the
constant-time gate where it is made, and everything else is held to it. The
number of attempts, and so the time of a signature, varies with the key and
the message, as the standard describes. Each of the loop's two branches takes
one bit, folded from all the checks before it, so a rejection does not say
which coefficient caused it.

A check that almost never decides an attempt on its own cannot be tested by
signing at random: the hint count and the bound on c t0 are each tested with a
message found by search, for which that check alone refuses an attempt.

Signing and key generation wipe their working memory before freeing it, wipe
their secret locals by name, and clear 4 KiB below their own frames.
`tests/unit/test_mldsa.cpp` runs key generation, a signature and public-key
recovery on a painted stack and looks for the seed, rho', K, rho'', the packed
s1 and s2, and the first polynomials of s1 and y.

Verification checks, in this order: the lengths, the encoding of the hint, the
bound on z, and the challenge. Every byte string of the right length is a
public key: the standard defines no check of one.

There is no HashML-DSA, the pre-hash variant of section 5.4. RFC 9881 section
8.3 forbids it in certificates and CRLs, and TLS 1.3 uses pure ML-DSA. There
is no public call for an external message representative (mu). Both exist
internally only as far as the test vectors need: the signing and verification
of mu.

The encodings around a key are not here. `certificate` owns the object
identifiers (2.16.840.1.101.3.4.3.17, .18 and .19, with no parameters), the
SubjectPublicKeyInfo, whose bit string is the raw public key, and the three
private-key forms of RFC 9881: `seed` goes to `_keygen_from_seed`,
`expandedKey` to `_public`, and `both` is consistent when the expanded key of
the seed is `gsec_equal` to the other, which section 6 says to check.

### How SLH-DSA is built

Each step follows the algorithm of the same name in FIPS 205, with one
difference in signing. The standard writes an authentication path as a call to
`xmss_node` or `fors_node` for each level. Signing here computes each tree once
from its leaves, which gives the same nodes, the root, and at the signing leaf
the WOTS+ signature or the revealed FORS value, so no tree is built twice.

One set of functions takes the parameter set as an argument, rather than a
function per set as ML-DSA has: twelve sets and eight operations would be a
hundred exported names.

Nearly all of the time is hashing. PRF, F and H are one call of a compression
function or of Keccak-f[1600]: a SHA2 set keeps the chaining value after
PK.seed's padded block, and a SHAKE set writes its short input straight into
the permutation's lanes. The SHA-2 compression is the library's own, given its
scratch space by the caller, so it is wiped once a call rather than once a
block. There is no use of the SHA instructions some processors have, and no
hashing of several inputs side by side; both would make signing several times
faster.

One core of a 16-thread x86-64 build host, in milliseconds:

| Set | SHA2 keygen | sign | verify | SHAKE keygen | sign | verify |
|---|---|---|---|---|---|---|
| 128s | 59 | 447 | 0.44 | 102 | 775 | 0.73 |
| 128f | 0.92 | 21 | 1.3 | 1.6 | 37 | 2.2 |
| 192s | 86 | 788 | 0.67 | 153 | 1,375 | 1.2 |
| 192f | 1.3 | 35 | 1.9 | 2.4 | 62 | 3.4 |
| 256s | 57 | 698 | 1.0 | 102 | 1,224 | 1.7 |
| 256f | 3.5 | 72 | 1.9 | 6.4 | 129 | 3.6 |

`bench slhdsa` prints them.

`SK.seed`, `SK.prf` and the values PRF makes from `SK.seed` are the secrets.
No branch or address depends on them. The branches and addresses of signing
follow from the digest of the message, which follows from the randomizer the
signature carries, and from the roots of the trees, which the signature
implies; the constant-time gate is told each of those is public where it is
made. Signing clears its state and 12 KiB below its own frame.

Signing ends by comparing the root of the top tree with `PK.root`. That turns
a damaged key into `GSEC_ERR_CORRUPT` instead of a signature that cannot
verify, and catches a fault that changes the top tree. It does not catch a
fault in a lower layer, which is the case the published fault attacks on
hash-based signatures use; hedged signing does not stop those either.

Verification checks the lengths and then recomputes the root. Every byte
string of the right length is a public key and, at the set's length, a
signature to be checked: neither has an encoding that can be invalid.

The encodings around a key are not here. `certificate` owns the object
identifiers (2.16.840.1.101.3.4.3.20 to .31 for SLH-DSA and .35 to .46 for
HashSLH-DSA, with no parameters), the SubjectPublicKeyInfo, whose bit string
is the raw public key, and PKCS#8, whose octet string is the raw private key
(RFC 9909). RFC 9909 pairs each HashSLH-DSA identifier with one pre-hash:
SHA-256 for SHA2-128, SHA-512 for SHA2-192 and -256, SHAKE128 for SHAKE-128
and SHAKE256 for SHAKE-192 and -256. The pre-hash is computed from the whole
message here; there is no call that takes a digest.

In TLS 1.3, draft-reddy-tls-slhdsa gives the twelve pure sets the signature
scheme values 0x0911 to 0x091C, in the order of the identifiers above, and
none to HashSLH-DSA. It is an individual draft, not adopted by the working
group, so those values may change.

### Where the representations come from

Every implementation in this library is its own. Three of them use a published
representation, and the files say so: the sixteen-limb form of the field modulo
2^255 - 19 is the one in TweetNaCl (Bernstein, van Gastel, Janssen, Lange,
Schwabe, Smetsers; public domain), Poly1305's five 26-bit limbs are those of
poly1305-donna (Moon; public domain), and P-256, P-384 and P-521 add and double points
by the complete formulas of Renes, Costello and Batina (EUROCRYPT 2016,
algorithms 4 to 6, for a = -3).
A secret scalar is multiplied by them in constant time: signed windows of
five bits, every table entry read for every digit, and for the base point a
table per window, so no doubling. The Brainpool curves do the same on their
twists, and edwards448 with its own complete addition. Verification has only public inputs and runs
in variable time instead: both scalars in non-adjacent form over one run of
doublings (Straus), on Jacobian coordinates whose exceptional cases are tested
for, and the result compared without an inversion. `check-secret` fails if
anything but verification names that code.
The fields and scalar fields of P-256 and P-384, and the scalar field of
P-521, are 64-bit limbs in the Montgomery form, multiplied and squared as Koç,
Acar and Kaliski describe ("Analyzing and comparing Montgomery multiplication
algorithms", IEEE Micro, 1996). The P-521 prime is 2^521 - 1, so its field
keeps the integers themselves in nine limbs and reduces a product by adding the
bits above 521 to the bits below. A 64-bit product is one `__int128` multiplication where the compiler has
it, and four 32-bit ones otherwise or under `-DGSEC_NO_INT128`.
The substitute message for a bad RSA padding is the IRTF's
draft-irtf-cfrg-rsa-guidance. The carry, selection, reduction and wiping code
around them, and every adaptation of them, is written here.

## 3. Entropy and wipe stay here

The kernel call and the explicit zero stay in this library. CUtil has the
seeded generators and the handle, and it does not call the kernel.
`gsec_random_open` is the adapter: a `GCU_Random` whose fill function is
`gsec_random_bytes` with the default cap. The handle does not keep unused
kernel bytes. A key is still drawn with `gsec_random_bytes`, which is the
call that takes a `GSEC_Limits`. `check-secret` rejects a use of the
Twister under `src/`.

The Windows branch calls `BCryptGenRandom` with
`BCRYPT_USE_SYSTEM_PREFERRED_RNG` and links `bcrypt`. It is cross-compiled for
win64 and run under wine, with a control whose `BCryptGenRandom` call must
fail. That covers the call, its `NTSTATUS`, the `ULONG` guard, the refusals
that precede it, and `gsec_selftest`. It is not a statement about a real Windows machine: under
wine, `bcrypt.dll` is wine's own. What remains unrun is this Makefile's
Windows branches and `GSEC_API`'s dllexport/dllimport switching, since the
cross build links archives and so takes the `GSEC_STATIC` arm; both are
marked in the Makefile.

## 4. The corpus and the oracle

Known-answer files under `tests/data/vectors/` are scored by the unit tests
with no container. `MANIFEST` is their SHA-256. The parser fails closed on
truncation, odd hex, uppercase digits, a boolean expectation, and a length
that does not match the bytes. Each implemented primitive with an outside
judge has a file, named on its registry row.

The container is OpenSSL 3.5.7 and Wycheproof at one commit, built here and
pinned by the base digest, the apt version, and that commit.
`make check-oracle` requires the image. What it compares, and which
Wycheproof file judges which primitive, is [oracles.md](oracles.md). A
difference fails the target.

The fuzz targets under `tests/fuzz/` are libFuzzer with ASan and UBSan,
one for each implemented algorithm, plus equal and wipe. `fuzz_wipe`
traps if a byte of the wiped region is not zero. `fuzz_sha256` traps if a
one-shot digest and a streaming digest of the same bytes differ. `make test`
does not run the fuzzers.

The six ML-KEM harnesses are the exception: `make test` replays their seeds,
each one whole, at every truncation length from empty to one byte short, and
with one bit flipped every 41 bytes, through the same function the fuzzer
calls, built without libFuzzer (`tests/unit/test_fuzz_mlkem.cpp`), and it
counts the runs. Each set has a decapsulation and a key harness, with one body
for both (`tests/fuzz/mlkem_decaps_harness.h` and `mlkem_ek_harness.h`).
The decapsulation harnesses (`fuzz_mlkem512_decaps` and so on) make a key pair and an
honest ciphertext from d, z and m in their input and read the rest as a
difference XORed into that ciphertext. Each traps unless the honest ciphertext
gives the encapsulated key, any other length gives `GSEC_ERR_INVALID` with the
output wiped, and a ciphertext of the set's length gives `GSEC_OK` with the
same key twice: the honest key when the difference is zero, and otherwise
never the honest key and always J(z || c). A changed ciphertext that was
itself the encryption of the message it decrypts to would give that message's
key, which is correct, and the harness would trap on it; a mutation reaches
one with negligible probability, and such a trap is told apart by
encapsulating the decrypted message. The key harnesses
(`fuzz_mlkem512_ek` and so on) read m and then an encapsulation key from their input,
answer encapsulation's draw with that m through a `getrandom` of their own
(the library's objects are linked into the program), decode the coefficients
themselves, and trap unless encapsulation refuses the key with
`GSEC_ERR_CORRUPT` exactly when a coefficient is at least q, refuses every
other length with `GSEC_ERR_INVALID`, wipes both outputs on either refusal,
and, for a key it accepts, gives exactly the ciphertext and shared secret the
deterministic encapsulation gives for that key and m. The decapsulation seeds
are an honest and a rejected ciphertext under the seeds of keyGen vector 26,
or 1 for ML-KEM-512 and 51 for ML-KEM-1024; the key seeds are a valid and an
over-modulus key from the ACVP encapsulation-key-check set, each after the m
of encapsulation vector 26, 1 or 51.

The ML-DSA harnesses are replayed the same way
(`tests/unit/test_fuzz_mldsa.cpp`), with one seed per parameter set each.
`fuzz_mldsa_verify` reads a public key, a signature, a context and a message,
decides the lengths, the hint encoding and the bound on z itself, and traps
unless verification refuses each with its code, and unless a signature that
verifies fails over the message with a byte added. `fuzz_mldsa_sk` reads a
private key, decides the range of s1 and s2 itself, and traps unless public-key
recovery and signing refuse a bad one, and unless a recovered public key
verifies what its private key signs.

The SLH-DSA harnesses are replayed too (`tests/unit/test_fuzz_slhdsa.cpp`).
`fuzz_slhdsa_verify` reads a set, a pre-hash, a public key, a signature, a
context and a message, decides the lengths and which pre-hash a set allows
itself, and traps unless verification refuses each with its code, and unless a
signature that verifies fails over the message with a byte added.
`fuzz_slhdsa_sk` reads a private key of one of the `f` sets and traps unless
public-key recovery and signing agree: both refuse it, or the signature
verifies under the recovered key.

Each ML-KEM harness has one hand-built seed, named `*.seed` and derived from the
vectors. `make fuzz-run-<name>` hands that
directory to libFuzzer as its corpus, so a campaign writes its own units
there too; `tests/fuzz/corpus/.gitignore` tracks the seeds and ignores
everything else.

## 5. Departures from the suite conventions

- No `GSEC_Stream`. A caller already holds the buffer. Streaming a hash is a design of that hash, not a hole in the skeleton.
- No `_dump` of a secret. The suite's error object can name an offset in a file the caller handed in. A key is not that kind of input, and a working dump would be a disclosure primitive.
- `GSEC_ERR_MISMATCH` is added to the result vocabulary. A tag that does not match is the answer a verifier exists to give. `GSEC_ERR_INVALID` remains "the caller passed a bad argument".

## 6. What this library does not grow

`excluded` in the registry. A declaration is a failed build.

| Id | Why it is absent |
| --- | --- |
| `dsa` | FIPS 186-5 withdraws it for new signatures, and no caller asks to verify an old one. |

## 7. Phases

Each phase's machinery is what the next one is tested with. Archive's set
is complete at phase 3. Certificates need phase 8. A TLS server that holds
an RSA key, and a client certificate whose key is RSA, need phase 9.

| Phase | What | Why it is here |
| --- | --- | --- |
| 0 | This tree | The gate exists before the thing it gates |
| 1 | SHA-256, SHA-512, SHA-384, SHA-1, and HMAC are implemented | The first algorithms, and they exercise the corpus, the oracle, and `gsec_equal` |
| 2 | HKDF and PBKDF2 are implemented | Small once HMAC exists. HKDF is the high-entropy derivation; PBKDF2 is the slow one, and calling one in place of the other is a different function |
| 3 | AES-128/192/256, CTR, and GCM are implemented | Completes the archive set |
| 4 | ChaCha20-Poly1305 is implemented | TLS 1.3. No bignum |
| 5 | X25519 is implemented | TLS 1.3 key agreement. The all-zero shared secret is rejected |
| 6 | Ed25519 is implemented | RFC 8032. Pure, a context, and the SHA-512 prehash. Verification rejects a non-canonical point and a non-canonical S |
| 7 | P-256 ECDH and ECDSA are implemented | ECDH rejects a non-canonical coordinate, an off-curve point, and infinity. ECDSA signs with RFC 6979, emits the low s, and accepts a high s |
| 8 | RSA-PSS and PKCS#1 v1.5 verification are implemented | Public exponent only. The DigestInfo is the DER encoding, including the NULL. A modulus past 4096 bits is rejected |
| 9 | RSA private signing is implemented | The exponentiation does not branch on the private exponent. The base is blinded. PKCS#1 v1.5 and PSS both sign. The PSS salt is the caller's. A modulus past 4096 bits is rejected |
| 10 | ECDSA P-384 is implemented | SHA-384 and RFC 6979. The signature is raw r then s. Signing emits the low s. Verification accepts a high s |
| 11 | AES-CBC is implemented | No padding. The initialization vector is the caller's. The mode does not authenticate. A repeated vector under one key leaks prefix equality |
| 12 | DES, RC2, and RC4 are implemented | All three are broken. Old formats still name them. RC2 and two-key Triple DES are here because PKCS#12 and PBES1 name them. None is constant-time |
| 13 | scrypt, bcrypt, and Argon2 are implemented | Password hashes for storage. Not PBKDF2. The salt is the caller's. The cost parameters are public. bcrypt is the $2b$ rule, which is also $2y$. $2a$ adds crypt_blowfish's collision tweak, and $2x$ is the sign-extending key schedule. `gsec_argon2` is version 0x13. `gsec_argon2_version` also accepts 0x10, which overwrites a block on later passes. A PHC string is `gsec_argon2_phc`. BLAKE2b stays inside Argon2 |
| 14 | Strict DER, PEM, unencrypted PKCS#8, and X.509 are implemented | A certificate is what phase 8 was for. The reader does not allocate and the parsed pointers address the caller's buffer. **Moved to the `certificate` library on 2026-10-06** |
| 15 | P-384 ECDH and RSA encryption are implemented | TLS 1.2 names both: the curve for key agreement, and RSA key transport for a peer that offers no ECDHE. RSAES-PKCS1-v1_5 and RSAES-OAEP. A new encryption is OAEP, and a new key agreement is X25519 or P-256 |
| 16 | Encrypted PKCS#8, PKCS#12, a CRL, a basic OCSP response, and certificate issuance are implemented | What a caller holding a key file and checking a chain needs. PBES2 with AES for a new key or bag; PBES1 and the PKCS#12 PBE schemes are opened so an old file can be read, which is why RC2 and two-key Triple DES are public. **Moved to the `certificate` library on 2026-10-06** |
| 17 | ML-KEM-512, -768 and -1024 are implemented | All three sets of FIPS 203: TLS 1.3's X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 groups use the two larger. FIPS 203 with the section 7 checks, implicit rejection in constant time, and SHA-3 and SHAKE inside the library |
| 18 | SHA-512/256 is implemented | HTTP Digest authentication (RFC 7616) names it. The plain hash only |
| 19 | ML-DSA-44, -65 and -87 are implemented | X.509 (RFC 9881) and TLS 1.3 signatures. FIPS 204 pure ML-DSA, hedged and deterministic, the signing and verification paths' secrets in constant time apart from the standard's rejection loop |
| 20 | SLH-DSA is implemented, all twelve parameter sets | X.509 (RFC 9909) and TLS 1.3 signatures that rest on a hash function alone. FIPS 205 pure and pre-hash, hedged and deterministic, secrets in constant time |
| 21 | P-521 ECDH and ECDSA are implemented | CNSA 1.0 and existing private PKIs name the curve. The same operations and rules as P-384, with SHA-512 for a message and 66-byte numbers |
| 22 | AES key wrap, with and without padding, and the X9.63 KDF are implemented | What CMS EnvelopedData needs beside what was here: the key encryption of its ECDH and pre-shared key recipients |
| 23 | Brainpool P256r1, P384r1 and P512r1 are implemented, ECDSA and ECDH | European profiles (BSI TR-03111, eIDAS, travel documents) name them for signatures and key agreement, so certificates, CMS and TLS peers carry them |
| 24 | Ed448 and X448 are implemented | The 224-bit level of RFC 8032 and RFC 7748, which certificates (RFC 8410), CMS (RFC 8419, RFC 8418) and TLS 1.3 name |

Nonces are the caller's. The GCM and ChaCha20-Poly1305 declarations say what a repeated nonce
does. ECDSA signing uses RFC 6979 so the nonce is a
function of the key and the message. Verification accepts the encodings the
world produces, including a high `s`; signing emits the strict form.

The phase table above is the order the set was built in, and its last column
is why each part is in it. Every phase has shipped.
