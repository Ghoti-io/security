# Oracles

The algorithms this library implements are judged by something that is
not this library. `make check-oracle` first checks that the image still
produces the published SHA-256 of `abc` and the Wycheproof file the pin
names. It then judges every implemented primitive that has an outside
judge: the hashes, including MD5, HMAC, HKDF, PBKDF2, AES, AES-CTR, AES-CBC,
DES (including two-key EDE), RC2, RC4, scrypt, and Argon2 (versions
`0x10` and `0x13`), against OpenSSL in the image. The AEAD
algorithms, the curves, including P-384, ECDSA, RSA verification, and
RSAES-OAEP are judged against the pinned Wycheproof files. bcrypt is judged by
libxcrypt in the same image. RSA signing, and RSAES-PKCS1-v1_5, are judged
by a 2048-bit key the image generates. The encodings that sit on top of these
- a certificate, a PEM block, a PKCS#8 key, a PKCS#12 archive, a CRL, and an
OCSP response - are judged in the `certificate` library, against the same
OpenSSL. A difference fails the target. A comparison the probe skips is
a failure, and a primitive with an outside judge that the probe never
asks about is a failure.

`make test` does not run a container. A checkout with no container runtime
still builds and tests. The differential is a separate target, and that
target fails closed.

## The image

`localhost/ghoti-security-oracle-openssl:3.5.7`, built from
`tools/oracle/containers/openssl/Containerfile`.

```
make oracle-build
make check-oracle
```

The gate runs under a rootful engine or a rootless one. The reference writes
keys and ciphertexts into a scratch directory that the gate then reads and
rewrites, so `oracle_env.py` first has the container write one file and looks
at its owner: when it is not the caller, every later run is given `--user`
with the caller's ids.

`oracle-build` uses `docker build`. The tag is local. `oracle_env.py` does
not pull an image whose name starts with `localhost/`; a missing image is
an error that names `make oracle-build`.

The finished image has no digest to pin. Two builds of one Containerfile
are not two copies of one image. What is pinned is everything the build
reads, and the run-time check runs whether the probe is inside the
container or on the host (`GHOTI_ORACLE=host`).

| What | Pin |
| --- | --- |
| Base | `docker.io/library/debian:13-slim` at `sha256:7792b1f7702a86946cd518db72b6a407302c3e9bc1635634368b878189e8221c` |
| Archive | `snapshot.debian.org` at `20260918T000000Z`: `trixie`, `trixie-updates` and `trixie-security`. A snapshot does not move, so the package pins go on resolving. |
| Package | `openssl=3.5.7-1~deb13u2` and `libssl-dev` at the same version, `trixie-security` revisions. `libcrypt-dev=1:4.4.38-1` is libxcrypt, for bcrypt. `libc6-dev=2.41-12+deb13u4` and `gcc=4:14.2.0-1` compile the four helpers in the image. Main may still be on an older openssl, and an unpinned install would take it. |
| Reported version | `OpenSSL 3.5.7` followed by a space. `OpenSSL 3.5.70` does not match. |
| Wycheproof | C2SP commit `3fa63dd0344abb611f1fb1d77e119938603ea230` |
| Corpus | SHA-256 of `testvectors_v1/aes_gcm_test.json` at that commit, in `tools/oracle/containers/CORPUS` |

Raising a pin is deliberate, and moves the snapshot with it: an oracle that
moved on its own would change the meaning of a difference.

`tools/oracle/containers/IMAGES` is the registry `docs.sh` reads. The
version column is what the reference must report. For OpenSSL that is the
library version, because a disagreement with NIST's SHA-256(`abc`) is about
OpenSSL 3.5.7. For Wycheproof the version is the commit, because the
vectors are the data.

The container engine, not the gate, owns a running reference, so a gate that is
killed would leave it running. Each container therefore runs with `--init`,
its command under `timeout --signal=KILL`, and `tools/oracle/lifetime.py`
removes by name the ones a gate registered when it exits or gets SIGTERM or
SIGINT. `make test` checks without an engine that the two safeguards' plants
still apply; `make check-container-lifetime` kills a harness holding a
container, requires the container to go, and removes each safeguard in turn to
see that control fail.

## What `check-oracle` runs

`GHOTI_ORACLE_REQUIRED=1`, so a missing runtime, a missing image, or a
probe that exits non-zero is a failure. The probe is
`tools/oracle/openssl_kat.py`:

- SHA-256 of `abc` is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.
- `sha256sum` of each file named in `CORPUS` matches the digest on that line.

Those two checks judge the oracle. The messages after them judge
`gsec_sha256`: empty, `abc`, the RFC 6234 two-block string, the padding
lengths 55 through 65, a thousand `a` bytes, and the bytes 0 through 255.
Each is hashed in one call and in chunks of 1 and of 64. The helper is
`examples/sha256.c`, which `make check-oracle` builds and passes as
`GSEC_SHA256_BIN`. SHA-512, SHA-384, and SHA-512/256 use `examples/hash.c`
(`GSEC_HASH_BIN`) the same way, with chunks of 1 and of 128, with the
padding lengths 111 through 129, and with NIST's 112-byte two-block message.
SHA-1 uses the same helper, with the SHA-256 padding lengths and chunks of 1
and of 64. `tools/oracle/primitives.txt`
lists those rows as `implemented` with judge `openssl`. AES-GCM and
ChaCha20-Poly1305 are judged by the pinned Wycheproof files, because
`openssl enc` does not implement an AEAD. The ChaCha20-Poly1305 row's
committed vector is the RFC 8439 case; the oracle runs the rest.
X25519 is the same shape: the committed vector is RFC 7748, and the oracle
runs the pinned Wycheproof file. A `valid` case must match. An `acceptable`
case may be rejected, which is how the all-zero shared secret is handled,
or it must match. Ed25519 is the same shape: the committed vector is RFC 8032,
and the oracle runs the pinned Wycheproof file. A `valid` case must be
accepted. An `invalid` case, including a non-canonical S, must be rejected.
The context and prehash cases in `ed25519.vec` are asked of `ed25519-evp`
as well. That helper is the judge for the pure cases too, because
`openssl pkeyutl -rawin` refuses a zero-length message.
P-256 ECDH is judged by the pinned Wycheproof ecpoint file. The committed
vector is one of those cases. A `valid` case must match the shared x. An
`invalid` case, and a compressed point, must be rejected. ECDSA P-256 is
the same shape: the committed vector is RFC 6979, and the oracle runs the
pinned Wycheproof P1363 file. A `valid` case must be accepted. An
`invalid` case, including an r or s of zero, must be rejected. ECDSA
P-384 is the same shape against
`ecdsa_secp384r1_sha384_p1363_test.json`: a `valid` case must be accepted,
and an `invalid` case must be rejected. P-521
runs the pinned `ecdsa_secp521r1_sha512_p1363_test.json` and
`ecdh_secp521r1_ecpoint_test.json` the same way. OpenSSL and this library also
exchange fresh P-256, P-384 and P-521 keys for 24 rounds each: public keys,
shared secrets, and signatures made by each side and verified by the other.
The
Brainpool curves (P256r1, P384r1, P512r1) run the pinned Wycheproof
`ecdsa_brainpoolP*_p1363` and `ecdh_brainpoolP*` files, the latter for the
keys whose wrapping is the curve's own, and take part in the same 24 rounds
with OpenSSL. Their unit tests run without a container against RFC 7027,
a selection of the Wycheproof cases, and signatures made by a separate
implementation of RFC 6979. Ed448 and X448
are compared with OpenSSL for 16 rounds of fresh keys: public keys, the X448
shared secret, and Ed448 signatures, which are deterministic and so must be
equal. Their unit tests run RFC 8032 sections 7.4 and 7.5, RFC 7748 and
Wycheproof cases. The P-521 unit tests run without a container against RFC 6979 appendix A.2.7,
and against NIST's ACVP sets (`ecdsa_p521_acvp.vec`: key generation, key
validation, verification and deterministic signing; `ecdh_p521_acvp.vec`: the
KAS-ECC shared secret). RSA
verification is judged by the pinned Wycheproof files. A `valid` case must
be accepted. An `invalid` case must be rejected, and so must an
`acceptable` one: that is a BER DigestInfo or a missing NULL, and this
library does not take it. RSA signing generates a 2048-bit key in the
image, signs the ASCII bytes of `sample` with this library, and asks
OpenSSL to verify the PKCS#1 v1.5 signature and a PSS signature whose salt
is 32 bytes. The known answers in `rsa_private.vec` are the unblinded
private exponentiation, which blinding must not change. The key objects take
the Chinese remainder theorem, and are judged twice. `rsa_crt.vec` holds keys
with all their numbers and what they sign, computed with Python's integers by
`tools/gen-rsa-crt-vectors.py`, with primes of equal and unequal length, in
both orders, and at lengths that are not whole limbs. The oracle run then
generates 2048-, 3072- and 4096-bit keys with OpenSSL, reads all their numbers
back, and requires the PKCS#1 v1.5 signature to be OpenSSL's byte for byte,
OpenSSL to accept the PSS signature, and this library to decrypt what OpenSSL
encrypted with OAEP and with PKCS#1 v1.5. RSA key generation is judged the
other way round: `examples/rsa_keygen.c` (`GSEC_RSA_KEYGEN_BIN`) makes a
2048-, a 3072- and a 4096-bit key, at three public exponents, and
`openssl pkey -check` must accept each and refuse it with one number changed,
`openssl prime` must call p and q prime, d must be the inverse of e modulo
lcm(p - 1, q - 1), and OpenSSL and this library must sign the same bytes with
it. Under
SHA-224 and each SHA-3, OpenSSL also verifies this library's PKCS#1 v1.5 and
PSS signatures. It has no PSS with SHAKE: that is judged by the Wycheproof
files and by NIST's ACVP cases, which `tests/unit/test_rsa_sign.cpp` runs
from `rsa_hashes.vec`, beside OpenSSL's signatures and ciphertexts under the
other new hashes, and PSS with SHAKE signatures
that `tools/rsa_hash_vec.py` encodes itself from RFC 8017 and RFC 8702, which
this library's signer must reproduce byte for byte. HMAC is
compared the same way: `examples/hmac.c` (`GSEC_HMAC_BIN`) against
`openssl dgst -mac HMAC`, over every hash it takes, and against the
Wycheproof HMAC files; `tests/unit/test_hmac.cpp` also runs NIST's ACVP sets
for HMAC over SHA-224 and SHA-3 (`hmac_acvp.vec`). HKDF uses `examples/hkdf.c` (`GSEC_HKDF_BIN`)
against `openssl kdf HKDF`. The X9.63 KDF uses `examples/x963kdf.c`
(`GSEC_X963KDF_BIN`) against `openssl kdf X963KDF`, and AES key wrap uses
`examples/aes_kw.c` (`GSEC_AES_KW_BIN`) against the two Wycheproof files,
because the pinned command line does not run the wrap modes. PBKDF2 uses `examples/pbkdf2.c`
(`GSEC_PBKDF2_BIN`) against `openssl kdf PBKDF2`. Argon2 uses
`examples/argon2.c` against `openssl kdf ARGON2D`, `ARGON2I`, and
`ARGON2ID`, including the secret and the associated data from RFC 9106,
for version `0x13` and version `0x10`.
bcrypt uses `examples/bcrypt.c` against `crypt-bcrypt` in the image,
which calls libxcrypt's `crypt_r`. The comparison is the 23 bytes the
modular-crypt string stores. `$2a$`, `$2b$`, and `$2x$` each call their
function. `$2y$` is asked of libxcrypt and compared with `gsec_bcrypt`. P-384 ECDH runs
`ecdh_secp384r1_ecpoint_test.json`. RSAES-OAEP runs the pinned files
including those whose MGF1 hash differs from the label hash.
RSAES-PKCS1-v1_5 encrypts
a fresh message with `openssl pkeyutl` and decrypts it here. RC4's short
keys go through `rc4-evp`, because `openssl enc -rc4` zero-pads `-K`.
RC2's effective length goes through `rc2-evp`, because `openssl enc -rc2`
treats the key length as the effective length. DES two-key CBC is
`openssl enc -des-ede-cbc`. An OAEP group whose hash this
library does not name fails the probe.

ML-KEM-512, ML-KEM-768 and ML-KEM-1024 each run Wycheproof's four files for the set, each
hashed in `CORPUS`:
key generation from a seed, decapsulation (including ciphertexts of the wrong
length, and ciphertexts changed at one position so that a comparison which
skips it is caught), encapsulation with a given m (including keys that fail
the modulus check and keys of the wrong length), and decapsulation keys of the
wrong length or whose hash or embedded key was changed. Those cases give d, z
or m, so the helper is `examples/mlkem.c` linked with
`tools/oracle/mlkem_main.c`, which adds FIPS 203's deterministic forms from
the static archive. A wrong length must exit as `GSEC_ERR_INVALID` and a failed
check as `GSEC_ERR_CORRUPT`, by the public call as well as the helper. A seed
that is not 64 bytes is not asked, because the library takes no seed; those
cases are counted and printed and stay in the denominator. Then OpenSSL and
this library exchange keys both ways, three key pairs each: this library
encapsulates to a key OpenSSL generated and OpenSSL decapsulates, OpenSSL
encapsulates to its own key and this library decapsulates, and the same two
with a key this library generated, handed to OpenSSL as a SubjectPublicKeyInfo
and as a PKCS#8 key in its expanded form. OpenSSL reading the encapsulation key
inside that decapsulation key back as the one this library wrote is part of the
check.

ML-DSA runs Wycheproof's nine ML-DSA files (verify, sign from a seed, and sign
from an expanded key, for each parameter set), each hashed in `CORPUS`. The
helper is `examples/mldsa.c` linked with `tools/oracle/mldsa_main.c`, which
adds signing with given randomness and of a message representative. Every case
is asked and must pass, and a refusal must be the right one: a wrong length or
a context too long as `GSEC_ERR_INVALID`, a bad hint encoding or private key
as `GSEC_ERR_CORRUPT`, a z out of bounds as `GSEC_ERR_MISMATCH`. The DER
public keys and seed-form private keys in those files are compared with the
RFC 9881 framing the script builds. Then, for each set, three key pairs each
way with OpenSSL: from a seed OpenSSL drew, this library makes the same public
and private key, the same deterministic signature, and each verifies the
other's hedged one; and OpenSSL reads this library's key in the seed,
expandedKey and both forms, makes the same deterministic signature with each,
and accepts this library's hedged signature and not one over another message.

SLH-DSA has no Wycheproof files at the pinned commit, so its oracles are
NIST's ACVP sets and OpenSSL. The helper is `examples/slhdsa.c`. For each of
the twelve sets: from a key OpenSSL generated this library recovers the public
key and, from its seed, the same pair; each verifies the other's hedged
signature, and the deterministic ones are the same bytes; and OpenSSL reads
this library's key from the RFC 9909 PKCS#8 and SubjectPublicKeyInfo and does
the same. HashSLH-DSA is checked in both directions by giving OpenSSL the
message M' of FIPS 205 algorithm 23, built by the script, to sign or verify as
it stands. An `f` set takes every pre-hash it allows and an `s` set one of
them.

A host-mode run (`GHOTI_ORACLE=host`) uses the `openssl` on `PATH` and still
requires the version string. It is a way to run the probe without a
container. It is not a second pin: the container is the one `check-oracle`
builds against.

## The committed corpus

`tests/data/vectors/` holds known-answer files the unit tests score, with
no container. `tests/data/vectors/MANIFEST` is the SHA-256 of each file.
`check-foundation` recomputes those hashes. A vector file that is edited
without updating the manifest fails the build, which is the property a
hand-edited expected digest would not have.

The parser rejects a truncated hex string, an odd number of digits, an
uppercase digit, a boolean expectation, and a length that does not match
the bytes. `equal`, the hashes, `hmac`, `hkdf`, `pbkdf2`, `x963kdf`, `aes_kw`, `aes`,
`aes_ctr`, `aes_cbc`, `des`, `rc2`, `rc4`, `scrypt`, `bcrypt`, `argon2`, `aes_gcm`, `chacha20_poly1305`, `x25519`, `ed25519`,
`ecdh_p256`, `ecdh_p384`, `ecdh_p521`, `ecdsa_p256`, `ecdsa_p384`, `ecdsa_p521`, `ecdh_p521_acvp`, `ecdsa_p521_acvp`, `rsa_pkcs1`, `rsa_pss`, `rsa_private`,
`rsa_crt`, `rsa_oaep`, `rsa_keygen_acvp`, `rsaes_pkcs1`, `mlkem512`, `mlkem768`, `mlkem1024`, `mldsa44`, `mldsa65`, `mldsa87` and `slhdsa` each
have a file;
`mlkem512_tr1`, `mlkem768_tr1` and `mlkem1024_tr1` are NIST's revised ML-KEM sets, run beside
them. So do `sha3_224`,
`sha3_256`, `sha3_384`, `sha3_512`, `shake128`, and `shake256`, scored by
`tests/unit/test_sha3.cpp`.
They and the ML-KEM, ML-DSA and SLH-DSA files are NIST's ACVP sets, converted by
`tools/acvp_vec.py`, whose header in each file names the ACVP-Server commit
and the SHA-256 of each JSON file it read. `sha512_256_cavp.vec` is a second
file for SHA-512/256: NIST's CAVP short messages, 33 of its 128 long ones, and
its Monte Carlo chain, converted by `tools/cavp_sha_vec.py`, whose header names
the archive's SHA-256. `sha224_cavp.vec` is the same for SHA-224. The ACVP set for SHA-512/256 has no message shorter than
215 bytes, and the padding boundaries are below that. A
later primitive adds a file in the same commit as the function, and names
it on the registry row.

`slhdsa.vec` is a selection, because the whole of ACVP's SLH-DSA signatures
would be tens of megabytes: for each set three key pairs, the shortest signing
message of each interface and pre-hash (three of them for an `s` set), a valid
signature of each interface and one invalid one, the reason rotating over the
sets. Signatures to be generated are stored as their SHA3-256.
`tools/acvp_vec.py slhdsa_all` writes every case instead; to run it, put it at
`DIR/vectors/slhdsa.vec` and run `testSlhdsa` with `GSEC_TEST_DATA=DIR`. The
ACVP cases with a pre-hash this library does not have (SHA-224, SHA-384, the
SHA-512 truncations and SHA-3) are in neither, and each file's header counts
them.

