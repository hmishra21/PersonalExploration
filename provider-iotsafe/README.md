# iotsafeprov — OpenSSL Provider for an IoT-SAFE-style Secure Element

*Step 1 implementation: a working OpenSSL 3 provider whose lower boundary is
exactly the 12 applet commands, backed today by a software mock. Verified on
OpenSSL 3.0.2 — all 12 commands pass (`ALL TESTS PASSED`).*

```
 application (test_iotsafe, later: TLS apps)      generic EVP calls only
      │  EVP fetch "SE-ECDH" / "SE-ECDSA" / "SE-HKDF" / "SE-MLKEM768" / ...
 iotsafeprov.c            the provider: OSSL_FUNC_* -> applet commands
      │  iotsafe_core.h   THE BOUNDARY: 12 commands, no OpenSSL types
 iotsafe_core_mock.c      today: software simulation (libcrypto, provider=default)
 [ future: APDU transport over AT+CSIM / PC/SC to the real element ]
```

**To go to real hardware, replace `iotsafe_core_mock.c` only.** The provider
and every application above it stay byte-identical.

## Command → provider mapping

| # | Applet command | Provider surface | Exercised in test |
|---|---|---|---|
| 1 | Compute DH (priv label + peer pub → secret) | KEYEXCH `SE-ECDH`: `INIT/SET_PEER/DERIVE` | `EVP_PKEY_derive`, both directions, secrets match |
| 2 | Compute HKDF general / extract-PSK (key label or bytes, salt, hash) | KDF `SE-HKDF`: `DERIVE` + ctx params `mode`, `digest`, `key`/`key-label`, `salt`, `info` | 42-byte OKM from DH secret; extract with SE-resident PSK `psk-1` |
| 3 | Compute Pseudo Random | RAND `SE-PRAND` | `EVP_RAND_generate` |
| 4/5 | Compute Signature Init / Update | SIGNATURE `SE-ECDSA`: `DIGEST_SIGN_INIT/UPDATE/FINAL` (+ `DUPCTX`) | sign with 2 updates on element key |
| 6 | Read Public Key | KEYMGMT `GET_PARAMS` (`ENCODED_PUBLIC_KEY`), label-bind via `IMPORT` | read-out point verifies the signature |
| 7 | Compute Random | RAND `SE-TRNG` | `EVP_RAND_generate` |
| 8/9 | Verify Signature Init / Update | SIGNATURE: `DIGEST_VERIFY_INIT/UPDATE/FINAL` | verify ok + tampered message rejected |
| 10 | KEM Decaps Init / Update | KEM `SE-MLKEM768`: `DECAPSULATE_INIT/DECAPSULATE` (provider chunks the ct to the applet) | encaps/decaps secrets match (needs pqcprov for the mock's ML-KEM) |
| 11/12 | Put Private Key Init / Update | KEYMGMT `IMPORT` with `label`+`pub`+`priv` (provider streams priv in 32-byte chunks) | injected key signs; original pubkey verifies |

Keys are **labels** (handles): `EVP_PKEY` objects carry `{label, public
bytes}`; private material never crosses the boundary upward (`EXPORT`
refuses private selections).

## Files

```
iotsafe_core.h        the 12-command boundary (plain C, no OpenSSL types)
iotsafe_core_mock.c   software element: in-process label->key store;
                      fetches with "provider=default" so it never recurses
                      into iotsafeprov; ML-KEM-768 by name (pqcprov serves it);
                      PSK "psk-1" is factory-provisioned
iotsafeprov.c         the provider: KEYMGMT x2 (SE-EC, SE-MLKEM), KEYEXCH,
                      SIGNATURE, KEM, KDF, RAND x2 + plumbing
test_iotsafe.c        exercises all 12 commands through generic EVP calls
Makefile              provider .so + test (test links the same .so it loads,
                      so the encaps TEST helper shares the mock's store)
```

## Build and run

```sh
make
./test_iotsafe                      # 11/12 commands (KEM skipped)
OPENSSL_CONF=/home/shubham/Project/HSM/openssl-pqc-tls-provider/pqcprov.cnf \
  ./test_iotsafe                    # all 12 (mock gets ML-KEM from pqcprov)
```

## How applications use it

```c
/* generate on the element under a label */
ctx = EVP_PKEY_CTX_new_from_name(NULL, "SE-EC", "provider=iotsafeprov");
EVP_PKEY_keygen_init(ctx);
EVP_PKEY_CTX_set_params(ctx, (OSSL_PARAM[]){
    OSSL_PARAM_utf8_string("label", "dev-key", 0), OSSL_PARAM_END });
EVP_PKEY_generate(ctx, &pkey);

/* bind an EXISTING element key by label (fromdata with just the label) */
/* put a private key INTO the element (fromdata with label+pub+priv)    */
/* then: EVP_DigestSign*, EVP_PKEY_derive, EVP_PKEY_decapsulate,        */
/* EVP_KDF_derive("SE-HKDF"), EVP_RAND_generate("SE-TRNG"/"SE-PRAND")   */
```

## Lessons captured while building it

- **`SIGNATURE_DUPCTX` is mandatory in practice**: `EVP_DigestSignFinal`
  unconditionally duplicates the signature context (so update/final can
  continue). Without it, libcrypto jumps through a NULL pointer. The core
  boundary therefore has `se_sign_dup()` — on a real applet, implement it
  by cloning session state host-side or forbid the one-shot pattern.
- **The mock must never fetch its own provider**: every mock fetch pins
  `"provider=default"` (ML-KEM by its name, which only pqcprov serves).
  Forgetting this gives infinite recursion.
- **`KEYMGMT GET_PARAMS` must answer `MAX_SIZE`** (`EVP_PKEY_get_size`),
  or callers can't size signature/secret buffers.
- **Size-query convention**: every output function (`derive`, `decapsulate`,
  `digest_sign_final`) must handle the `out == NULL` call by reporting the
  required length and returning 1.

## Step 2 candidates (not in this step)

- TLS integration: let `SSL_CTX_use_PrivateKey` take an `SE-EC` key so TLS
  CertificateVerify signs on the element (works at EVP level already; needs
  an X.509-compatible key type or a tls-sigalg route for full handshakes).
- `OSSL_STORE` loader (`iotsafe:dev-key` URIs), certificate slots.
- Real APDU transport replacing the mock; per-command error mapping onto
  OpenSSL's error stack (`core_put_error` from the init `in` table).
```
