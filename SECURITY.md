# Reporting a vulnerability

Report it privately, through GitHub's private vulnerability reporting on this
repository (the Security tab, "Report a vulnerability"), rather than in a
public issue. A proof of concept, the commit you tested and the platform are
what make a report easiest to act on.

## No support and no warranty

This library has not been released, and no version of it is supported. Nothing
here promises a response, a fix, a timeline, an advisory or credit.

The library is distributed under the GNU Lesser General Public License version
3, WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. The disclaimer of warranty and the
limitation of liability are sections 15 and 16 of the GNU General Public
License (`COPYING`), which the Lesser General Public License incorporates.
Nothing in this file, or anywhere else in the documentation, changes them.

Please do report anything in the list below. A report is not wasted for being
one of these; they are listed because they are the ones most likely to be
mistaken for intended behaviour.

## Things that are deliberate

These are not vulnerabilities. All of them are in the headers as well; this
list is here so that the reason is found before the effort is spent.

- **MD5, SHA-1, DES, RC2 and RC4 exist.** Old formats name them: a ZIP file,
  an ICC profile identifier, PKCS#12, PBES1. They are reachable so that a file
  that uses them can be read, and each header says what to use instead. The
  certificate library's path validation refuses MD5 and SHA-1 in a chain, which
  is the place where the choice is a trust decision rather than a caller's.
- **DES, Triple DES, RC2 and RC4 are not constant-time.** They index tables by
  bytes of the key or values made from it, and are not in `make check-ct`. MD5
  and SHA-1 are in it: what is broken about those two is collision resistance,
  not their timing.
- **The password hashes are not constant-time.** scrypt, bcrypt, Argon2d and
  Argon2id index memory from the password by design, and are left out of
  `make check-ct` for that reason. Argon2i does not, but it is not in
  `make check-ct` either.
- **Nonces are the caller's**, except where the algorithm defines them. A
  repeated GCM or ChaCha20-Poly1305 nonce under one key destroys
  authentication, and both declarations say so.
- **There is no minimum RSA key size in the primitives.** `rsa.h` will verify
  with a 512-bit key, because a self-test and two fuzz harnesses sign with one
  deliberately. The certificate library's path validation enforces a minimum
  instead, which is where a weak key is a trust decision.

## Things that are not deliberate

Worth a report, and the shapes most likely to matter here:

- A data-dependent branch or memory access on a secret in anything
  `tools/ct/clean.c` poisons - or an argument that something it does not
  poison should be poisoned.
- Any read or write outside a buffer, including one only a sanitizer would
  see. `make test-asan`, `make test-valgrind` and `make fuzz` are the three
  that look for these; a case any of them misses is worth more than one they
  catch.
