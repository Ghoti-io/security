# Ghoti.io Security

The cryptographic building blocks other programs are made from: hashes,
encryption, signatures, key agreement, password hashing and secure random
bytes. Each is a plain function call over buffers you own.

It is written in C17, works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite). For certificates, key files
and PEM, see [Ghoti.io Certificate](https://github.com/Ghoti-io/certificate).
For a secure connection, see [Ghoti.io TLS](https://github.com/Ghoti-io/tls).

> These are low-level tools. They compute the right answer, but it is up to you
> to pick the right one, keep keys secret and never repeat a nonce. Read
> [Good to know](#good-to-know) before you encrypt anything. The code has had no
> outside security audit, and it comes with no warranty.

**Contents:** [A first look](#a-first-look) · [Get it](#get-it) · [What's in the box](#whats-in-the-box) · [More examples](#more-examples) · [Good to know](#good-to-know) · [Learn more](#learn-more) · [Platforms](#platforms-and-status) · [Working on Security](#working-on-security)

## A first look

This program, `show.c`, prints the SHA-256 hash of some text:

```c
#include <ghoti.io/security/sha256.h>
#include <stdio.h>

int main(void) {
  unsigned char digest[GSEC_SHA256_DIGEST_LEN];

  GSEC_Result result = gsec_sha256("hello", 5, digest);
  if (result != GSEC_OK) {
    fprintf(stderr, "sha256: %s\n", gsec_result_string(result));
    return 1;
  }

  for (size_t i = 0; i < sizeof digest; i++) {
    printf("%02x", digest[i]);
  }
  printf("\n");
  return 0;
}
```

It prints:

```
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
```

## Get it

Security comes with the Ghoti.io suite. Follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to build and install
the libraries, then compile your program with:

```bash
cc -o show show.c $(pkg-config --cflags --libs ghoti.io-security-0)
```

The suite's "Use a library in your program" section covers the setup this
command needs.

## What's in the box

All headers live under `<ghoti.io/security/...>`, and `security.h` includes
every one of them.

### For new work

| I want to... | Header |
| --- | --- |
| Encrypt a message so that tampering is detected | [`aes_gcm.h`](include/ghoti.io/security/aes_gcm.h) or [`chacha20_poly1305.h`](include/ghoti.io/security/chacha20_poly1305.h) |
| Store a password | [`argon2.h`](include/ghoti.io/security/argon2.h), type `GSEC_ARGON2_ID` |
| Make a key, a salt or a nonce | [`random.h`](include/ghoti.io/security/random.h) |
| Hash data | [`sha224.h`](include/ghoti.io/security/sha224.h), [`sha256.h`](include/ghoti.io/security/sha256.h), [`sha384.h`](include/ghoti.io/security/sha384.h), [`sha512.h`](include/ghoti.io/security/sha512.h), [`sha512_256.h`](include/ghoti.io/security/sha512_256.h), [`sha3.h`](include/ghoti.io/security/sha3.h), [`shake.h`](include/ghoti.io/security/shake.h) |
| Prove a message came from someone who shares my key | [`hmac.h`](include/ghoti.io/security/hmac.h) |
| Turn one strong secret into several keys | [`hkdf.h`](include/ghoti.io/security/hkdf.h) |
| Wrap a key under another key (CMS, key stores) | [`aes_kw.h`](include/ghoti.io/security/aes_kw.h) |
| Derive a key from an ECDH secret where a format names ANSI X9.63 | [`x963kdf.h`](include/ghoti.io/security/x963kdf.h) |
| Turn a password into a key | [`pbkdf2.h`](include/ghoti.io/security/pbkdf2.h) |
| Sign a message, or check a signature | [`ed25519.h`](include/ghoti.io/security/ed25519.h), [`ed448.h`](include/ghoti.io/security/ed448.h), [`ecdsa_p256.h`](include/ghoti.io/security/ecdsa_p256.h), [`ecdsa_p384.h`](include/ghoti.io/security/ecdsa_p384.h), [`ecdsa_p521.h`](include/ghoti.io/security/ecdsa_p521.h), [`rsa.h`](include/ghoti.io/security/rsa.h) (PSS), [`ecdsa_brainpoolp256r1.h`](include/ghoti.io/security/ecdsa_brainpoolp256r1.h), [`ecdsa_brainpoolp384r1.h`](include/ghoti.io/security/ecdsa_brainpoolp384r1.h), [`ecdsa_brainpoolp512r1.h`](include/ghoti.io/security/ecdsa_brainpoolp512r1.h) |
| Sign or verify a digest made elsewhere | [`rsa.h`](include/ghoti.io/security/rsa.h) (`..._sign_digest`, `..._verify_digest`), the `..._digest` calls of the ECDSA headers |
| Agree on a secret with someone else | [`x25519.h`](include/ghoti.io/security/x25519.h), [`x448.h`](include/ghoti.io/security/x448.h), [`ecdh_p256.h`](include/ghoti.io/security/ecdh_p256.h), [`ecdh_p384.h`](include/ghoti.io/security/ecdh_p384.h), [`ecdh_p521.h`](include/ghoti.io/security/ecdh_p521.h), [`ecdh_brainpoolp256r1.h`](include/ghoti.io/security/ecdh_brainpoolp256r1.h), [`ecdh_brainpoolp384r1.h`](include/ghoti.io/security/ecdh_brainpoolp384r1.h), [`ecdh_brainpoolp512r1.h`](include/ghoti.io/security/ecdh_brainpoolp512r1.h) |
| Do that in a way meant to withstand quantum computers | [`mlkem512.h`](include/ghoti.io/security/mlkem512.h) (ML-KEM-512), [`mlkem768.h`](include/ghoti.io/security/mlkem768.h) (ML-KEM-768) or [`mlkem1024.h`](include/ghoti.io/security/mlkem1024.h) (ML-KEM-1024) to agree on a secret, [`mldsa.h`](include/ghoti.io/security/mldsa.h) (ML-DSA) or [`slhdsa.h`](include/ghoti.io/security/slhdsa.h) (SLH-DSA) to sign |
| Encrypt to an RSA key | [`rsa.h`](include/ghoti.io/security/rsa.h) (OAEP) |
| Open a key someone sent under RSA PKCS#1 v1.5, as CMS does | [`rsa.h`](include/ghoti.io/security/rsa.h) (`gsec_rsa_pkcs1_v15_decrypt_implicit`) |
| Make an RSA key pair | [`rsa.h`](include/ghoti.io/security/rsa.h) (`gsec_rsa_keygen`, 2048, 3072 or 4096 bits) |
| Compare secrets, or erase them from memory | [`secret.h`](include/ghoti.io/security/secret.h) |
| Check the library works on this machine at startup | [`selftest.h`](include/ghoti.io/security/selftest.h) |

### Pieces that need more around them

These encrypt but do not detect tampering. Unless a format or protocol you have
to match calls for one, use `aes_gcm.h` or `chacha20_poly1305.h` instead.

| Header | What it is |
| --- | --- |
| [`aes_ctr.h`](include/ghoti.io/security/aes_ctr.h) | AES in counter mode, with the standard counter or WinZip's |
| [`aes_cbc.h`](include/ghoti.io/security/aes_cbc.h) | AES in CBC mode, with no padding |
| [`aes.h`](include/ghoti.io/security/aes.h) | AES on a single 16-byte block |

### Only for reading old data

Do not use these for anything new. They are here because old files,
certificates and password databases still name them.

| Header | Use this instead |
| --- | --- |
| [`md5.h`](include/ghoti.io/security/md5.h), [`sha1.h`](include/ghoti.io/security/sha1.h) | SHA-256 |
| [`des.h`](include/ghoti.io/security/des.h) (with Triple DES), [`rc2.h`](include/ghoti.io/security/rc2.h), [`rc4.h`](include/ghoti.io/security/rc4.h) | AES-GCM or ChaCha20-Poly1305 |
| [`bcrypt.h`](include/ghoti.io/security/bcrypt.h), [`scrypt.h`](include/ghoti.io/security/scrypt.h) | Argon2id |
| [`rsa.h`](include/ghoti.io/security/rsa.h) (PKCS#1 v1.5) | PSS to sign, OAEP to encrypt |

## More examples

### Encrypt a message, then decrypt it

```c
#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <stdio.h>

int main(void) {
  const char message[] = "meet at noon";
  unsigned char key[32];    // Secret. 32 bytes selects AES-256.
  unsigned char nonce[12];  // Not secret, but never use one twice with a key.
  unsigned char sealed[sizeof message];
  unsigned char tag[16];    // Send the nonce and the tag along with the text.
  char opened[sizeof message];

  GSEC_Result result = gsec_random_bytes(key, sizeof key, NULL);
  if (result == GSEC_OK) {
    result = gsec_random_bytes(nonce, sizeof nonce, NULL);
  }
  if (result == GSEC_OK) {
    result = gsec_aes_gcm_encrypt(key, sizeof key, nonce, sizeof nonce, NULL, 0,
        message, sizeof message, sealed, tag, sizeof tag);
  }
  if (result == GSEC_OK) {
    result = gsec_aes_gcm_decrypt(key, sizeof key, nonce, sizeof nonce, NULL, 0,
        sealed, sizeof sealed, opened, tag, sizeof tag);
  }
  gsec_wipe(key, sizeof key);

  if (result != GSEC_OK) {  // GSEC_ERR_MISMATCH means it was tampered with.
    fprintf(stderr, "failed: %s\n", gsec_result_string(result));
    return 1;
  }
  printf("%s\n", opened);
  return 0;
}
```

It prints `meet at noon`. To encrypt many messages with one key, prepare the
key once with `gsec_aes_gcm_init()`.

### Store a password and check it later

```c
#include <ghoti.io/security/argon2.h>
#include <ghoti.io/security/random.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  const char * password = "correct horse";
  unsigned char salt[16];
  char stored[256];
  size_t length = 0;

  // 64 MiB of memory (65536 KiB), 3 passes, 4 lanes, a 32-byte hash.
  if (gsec_random_bytes(salt, sizeof salt, NULL) != GSEC_OK
      || gsec_argon2_phc(GSEC_ARGON2_VERSION_13, GSEC_ARGON2_ID, password,
             strlen(password), salt, sizeof salt, NULL, 0, NULL, 0, 65536, 3, 4,
             32, stored, sizeof stored, &length, NULL) != GSEC_OK) {
    fprintf(stderr, "could not hash the password\n");
    return 1;
  }

  // Save `stored`: it holds the settings, the salt and the hash.
  const char * guess = "wrong horse";
  GSEC_Result result = gsec_argon2_phc_verify(stored, length, guess,
      strlen(guess), NULL, 0, NULL, 0, NULL);
  if (result == GSEC_OK) {
    printf("welcome\n");
  }
  else if (result == GSEC_ERR_MISMATCH) {
    printf("wrong password\n");
  }
  else {
    fprintf(stderr, "could not check: %s\n", gsec_result_string(result));
  }
  return 0;
}
```

It prints `wrong password`.

There is a small program for each algorithm in [`examples/`](examples).

## Good to know

- **Compare with `GSEC_OK`, never with true.** `GSEC_OK` is zero and is the only
  success. A tag, signature or password that does not match is
  `GSEC_ERR_MISMATCH`. A malformed signature or key can give
  `GSEC_ERR_INVALID` instead, so treat everything except `GSEC_OK` as a
  refusal.
- **Never repeat a nonce with the same key.** With AES-GCM and
  ChaCha20-Poly1305, one repeat is enough to let someone forge messages. The
  library cannot notice it. The Ed25519 and ECDSA signing functions need no
  nonce from you.
- **Check random bytes before you use them.** If `gsec_random_bytes()` fails,
  the buffer is erased, not random. It reads only the operating system's
  generator, with no fallback, and returns at most 1 MiB per call by default.
- **You hold the keys, so you erase them.** Call `gsec_wipe()` when you are done:
  a plain `memset()` can be removed by the compiler. Compare secrets with
  `gsec_equal()`, because `memcmp()` can leak where they differ through timing. If your own
  code copies or encodes a key, end it with `gsec_registers_clear()`: the last
  bytes moved stay in the registers otherwise.
- **Password hashing has limits.** By default one Argon2 or scrypt call may use
  256 MiB. Settings above a limit give `GSEC_ERR_LIMIT`. To change one, start
  from `gsec_limits_default()` and pass your own `GSEC_Limits`. Lower them if
  the stored hashes come from someone you don't trust.
- **The length of an imported RSA key is your responsibility.** `gsec_rsa_keygen`
  makes 2048-, 3072- and 4096-bit keys only. For a key you bring, the largest
  size is 4096 bits and there is no smallest size: a 512-bit key, which is far
  too weak, is accepted. (The Certificate library refuses weak keys
  when it checks a certificate chain.) A program that
  uses one key many times should make a key object (`gsec_rsa_private_key_new`):
  given the primes, it signs and decrypts several times faster.
- **Private-key calls need stack, even ones that only refuse their arguments.**
  About 26 KB for RSA, 13 KB for SLH-DSA, 11 KB for ML-KEM, 11 KB for P-256,
  P-384 and P-521, 15 KB for the Brainpool curves, X448 and Ed448, 9 KB for
  X25519 and Ed25519, and 7 KB for ML-DSA. Of these,
  only ML-DSA fits a thread with an 8 KB stack, and only just. 32-bit Arm
  needs more: 15 KB for P-256, P-384 and P-521, 12 KB for ML-KEM, and in
  Thumb-1 code 18 KB for P-384 and 36 KB for P-521.
  The Brainpool curves, X448 and Ed448 also need more on some targets: 19 KB
  for X448 and Ed448 on arm64, 22 KB for them on 32-bit PowerPC, up to 37 KB
  on s390x and SPARC V9, 17 KB on 32-bit Arm and 36 KB in Thumb-1 code (the
  two Arm figures are set from the other curves and are not yet measured).
- **Private-key calls run on a stack of the library's own** on Linux and the
  other ELF systems where cutil has fibers (not 32-bit Arm, RISC-V or
  little-endian PowerPC), and on neither Windows nor macOS. Each thread gets one
  of 128 KiB, which is zeroed after every call, signal frames included.
  `gsec_private_stack_prepare()` makes it in advance, which you must do before
  signing in a signal handler. Do not `longjmp`, throw or `pthread_exit` out of
  a handler that interrupts a call. A call that cannot allocate one still works,
  on your stack, so keep the figures above.
  `gsec_private_stack_disable()` turns the stacks off for good, for a program
  that cannot have a library switch stacks: a signal-driven collector, a
  system call filter. `documentation/design.md` says which programs need it.
- **So do the others, though less.** Each call that handles a secret clears the
  stack it used before it returns: about 14 KB for scrypt and Argon2, 13 KB for
  RSA encryption, 8 KB for bcrypt, 6 KB for HMAC, HKDF, PBKDF2 and AES, 4 KB
  for the hashes, 4 KB for ChaCha20-Poly1305, and 3 KB for DES, RC2 and RC4.
- **Registers are cleared when a call that handles a secret returns,** by GCC
  and Clang builds for x86, Arm, RISC-V, PowerPC, s390x and 64-bit SPARC. MSVC
  builds and other targets clear none. A debugger or core dump while the call
  is running still sees them, and so does a signal, whose copy a private stack
  wipes afterwards;
  [the design document](documentation/design.md) says what else is not covered.
- **Linking the static archive? Bind at load time.** Use `-Wl,-z,now`, or run
  with `LD_BIND_NOW=1`. With lazy binding, the dynamic loader can copy
  registers that still hold pieces of a secret onto your stack, where the
  library does not clear them. The shared library is already linked this way.
- **Threads can call any function at once**, as long as they don't share a
  buffer or a context that is being changed. Several threads may share one
  prepared AES-GCM key (`GSEC_Aes_Gcm`).

### What is protected against timing attacks

Code that takes a different path depending on a secret can leak it through how
long it takes.

- **Checked by an automated test:** AES and its modes, ChaCha20-Poly1305, MD5, the
  SHA hashes, HMAC, HKDF, PBKDF2, X25519, Ed25519, ECDH, ECDSA, RSA with a private
  key, ML-KEM-512, -768 and -1024, ML-DSA key generation and signing (apart from the standard's
  rejection loop), SLH-DSA, and `gsec_equal()`. The test runs sample calls under Valgrind on
  Linux and fails if a branch or a memory address depends on a secret. That is
  not a proof, and it does not measure time or cover every compiler and
  processor. On arm64, the path that uses the processor's own AES instructions
  has not been through it.
- **Not constant-time:** Argon2id, Argon2d, scrypt, bcrypt, DES, Triple DES, RC2
  and RC4. The password hashes read memory in an order that depends on the
  password, by design. Argon2i does not, but the test does not cover it either.

## Learn more

- [Design](documentation/design.md): what each function promises, and how the
  algorithms are built
- [Oracles](documentation/oracles.md): the other implementations and published
  test files the results are compared with
- [Security policy](SECURITY.md): behavior that is deliberate, and how to report
  a problem

For the full reference, run `make docs` and open `docs/html/index.html`.

## Platforms and status

Security has not had its first release, so its API can still change. Everything
in the tables above is implemented.

Results are compared with published test values, OpenSSL and the Wycheproof
test files; [Oracles](documentation/oracles.md) says which algorithm is compared
with what.

| Platform | State |
| --- | --- |
| Linux | The main platform, tested with every change |
| Windows | Cross-built, and the random number call and self-test run under Wine; not tested on a real Windows machine |
| macOS | Has build support, but no confirmed test results |

## Working on Security

Security needs [CUtil](https://github.com/Ghoti-io/cutil) (memory allocation and
the random number interface), which the suite installs for you. The tests also
need [GoogleTest](https://github.com/google/googletest), Python 3 and Valgrind.

From the directory that holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/security test PREFIX="$PWD/.local"
```

| Command | What it does |
| --- | --- |
| `make test` | Runs the tests and the timing check |
| `make test-asan` | Runs the tests with memory and undefined-behavior checks |
| `make test-valgrind` | Runs the tests under Valgrind |
| `make check-oracle` | Compares results with OpenSSL and Wycheproof (needs a container; run `make oracle-build` first) |
| `make fuzz` | Builds and runs the fuzzers (needs Clang) |
| `make bench` | Prints how fast each algorithm is on your machine |
| `make help` | Lists everything else |

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.
