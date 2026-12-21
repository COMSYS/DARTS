/**
 * @file
 *
 * @brief
 *     wolfSSL-backed keys, signing and verification for DARTS profiles and
 *     anchor binding blobs.  ECDSA signatures are fixed-width raw r||s, not
 *     DER, because the record derives the signature length from its size.
 */

#ifndef DARTS_SIGN_H
#define DARTS_SIGN_H

#include <stddef.h>
#include <stdint.h>

#include "darts_wire.h"

/**
 * @brief
 *     Opaque handle for a keypair or a public key of one DARTS signature
 *     algorithm.
 */
typedef struct darts_key darts_key_t;

/**
 * @brief
 *     Allocate an empty key handle for a DARTS signature algorithm, with
 *     its own random number generator.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     The new handle, or NULL on an unknown algorithm or an initialization
 *     failure.
 */
darts_key_t *
darts_key_new (uint16_t sig_alg);

/**
 * @brief
 *     Release a key handle and everything it holds.  NULL is accepted.
 *
 * @param k
 *     Key handle to free.
 */
void
darts_key_free (darts_key_t *k);

/**
 * @brief
 *     Report the DARTS signature algorithm of a key handle.
 *
 * @param k
 *     Key handle.
 * @return
 *     The DARTS signature algorithm.
 */
uint16_t
darts_key_sig_alg (const darts_key_t *k);

/**
 * @brief
 *     Generate a fresh keypair for the handle's algorithm.
 *
 * @param k
 *     Key handle from darts_key_new.
 * @return
 *     0 on success, -1 with a message on stderr otherwise.
 */
int
darts_key_generate (darts_key_t *k);

/**
 * @brief
 *     Store a keypair in the harness's own container format: a 16-octet
 *     header ("DKEY", version, sig_alg, private and public lengths)
 *     followed by the private and public key.  The container records
 *     sig_alg, so loading an ML-DSA-65 key as ML-DSA-87 fails with an error
 *     and does not produce a wrong-length signature.
 *
 * @param k
 *     Key handle holding a keypair.
 * @param path
 *     File to write.
 * @return
 *     0 on success, -1 otherwise.
 */
int
darts_key_save (darts_key_t *k, const char *path);

/**
 * @brief
 *     Load a keypair written by darts_key_save.
 *
 * @param path
 *     File to read.
 * @return
 *     The key handle, or NULL with a message on stderr if the file cannot
 *     be read, is not a DARTS key file, is truncated or does not import.
 */
darts_key_t *
darts_key_load (const char *path);

/**
 * @brief
 *     Load a certificate private key from DER: ECDSA P-256 or P-384 (SEC1,
 *     as `openssl ec -outform DER` writes it) or ML-DSA-44/65/87 (PKCS#8).
 *     This is the certificate key that signs the anchor binding blob, and
 *     the only place the tooling touches it.  The algorithm is taken from
 *     the key: the function tries an ECC private key first (SEC1 DER, where
 *     the curve selects P-256 or P-384), then each ML-DSA parameter set in
 *     turn (PKCS#8 DER).  Only one decoder accepts a given file, so the
 *     order does not express a preference.
 *
 * @param path
 *     DER file to read.
 * @return
 *     The key handle, or NULL with a message on stderr.
 */
darts_key_t *
darts_key_load_cert_der (const char *path);

/**
 * @brief
 *     Former name of darts_key_load_cert_der, kept as an alias.
 *
 * @param path
 *     DER file to read.
 * @return
 *     The key handle, or NULL with a message on stderr.
 */
darts_key_t *
darts_key_load_ec_der (const char *path);

/**
 * @brief
 *     Export the SubjectPublicKeyInfo DER of the public key.
 *
 * @param k
 *     Key handle holding a key.
 * @param out
 *     Output buffer.
 * @param outlen
 *     Size of out in octets.
 * @param spkilen
 *     Receives the DER length in octets; may be NULL.
 * @return
 *     0 on success, -1 otherwise.
 */
int
darts_key_spki (darts_key_t *k, uint8_t *out, size_t outlen, size_t *spkilen);

/**
 * @brief
 *     Create a verify-only key handle from a SubjectPublicKeyInfo.  This is
 *     how the client learns the DARTS key: out of band, from the anchor
 *     binding blob, never from DNS.  The caller asserts sig_alg and the
 *     function checks it against the SPKI, so an anchor that names one
 *     algorithm and carries another is rejected here and not at
 *     verification time.  The result has no private key, and darts_sign()
 *     on it returns -1.
 *
 * @param sig_alg
 *     DARTS signature algorithm asserted by the caller.
 * @param spki
 *     SubjectPublicKeyInfo DER.
 * @param spkilen
 *     Length of spki in octets.
 * @return
 *     The key handle, or NULL if the SPKI does not decode as sig_alg.
 */
darts_key_t *
darts_key_from_spki (uint16_t sig_alg, const uint8_t *spki, size_t spkilen);

/**
 * @brief
 *     Create a verify-only key handle from the SubjectPublicKeyInfo of a
 *     certificate key, whose algorithm is whatever the PKI issued.  The
 *     function tries each algorithm DARTS defines and returns the first
 *     that decodes.  It is not used for the DARTS key itself, whose
 *     algorithm the anchor asserts.
 *
 * @param spki
 *     SubjectPublicKeyInfo DER.
 * @param spkilen
 *     Length of spki in octets.
 * @return
 *     The key handle, or NULL if no DARTS algorithm decodes the SPKI.
 */
darts_key_t *
darts_key_from_spki_any (const uint8_t *spki, size_t spkilen);

/**
 * @brief
 *     Sign msg.  The signature is exactly darts_sig_len(sig_alg) octets.
 *
 * @param k
 *     Key handle holding a private key.
 * @param msg
 *     Message to sign.
 * @param msglen
 *     Length of msg in octets.
 * @param sig
 *     Output buffer for the signature.
 * @param siglen
 *     Size of sig in octets.
 * @param outlen
 *     Receives the signature length in octets; may be NULL.
 * @return
 *     0 on success, -1 if the handle has no private key, sig is too small
 *     or signing fails.
 */
int
darts_sign (darts_key_t *k, const uint8_t *msg, size_t msglen, uint8_t *sig,
            size_t siglen, size_t *outlen);

/**
 * @brief
 *     Verify sig over msg.  A signature of the wrong length is a rejection
 *     (1).  Callers must distinguish 1 from -1, because treating an error as
 *     a rejection would make a broken build look like a passing
 *     rogue-resolver test.
 *
 * @param k
 *     Key handle holding a public key.
 * @param msg
 *     Signed message.
 * @param msglen
 *     Length of msg in octets.
 * @param sig
 *     Signature to check.
 * @param siglen
 *     Length of sig in octets.
 * @return
 *     0 if the signature is valid, 1 if it does not verify, and -1 on an
 *     error that is not a verdict (handle without a key, unusable
 *     algorithm or digest failure).
 */
int
darts_verify (darts_key_t *k, const uint8_t *msg, size_t msglen,
              const uint8_t *sig, size_t siglen);

#endif // DARTS_SIGN_H
