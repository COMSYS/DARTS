/**
 * @file
 *
 * @brief
 *     Loading and verifying the anchor, which binds an endpoint to its DARTS
 *     key under the operator's certificate key.
 */

#ifndef DARTS_ANCHOR_H
#define DARTS_ANCHOR_H

#include <stddef.h>
#include <stdint.h>

#include "darts_sign.h"
#include "darts_wire.h"

/**
 * @brief
 *     Maximum SPKI length in octets: an ML-DSA-87 public key (2592 octets)
 *     plus its ASN.1 wrapper.
 */
#define DARTS_SPKI_MAX 2800

/**
 * @brief
 *     Parsed anchor: the DARTS key of one endpoint and its validity window.
 */
typedef struct
{
  uint64_t not_before;          /**< Start of the validity window. */
  uint64_t not_after;           /**< End of the validity window. */
  uint16_t sig_alg;             /**< Signature algorithm of the DARTS key. */
  uint8_t spki[DARTS_SPKI_MAX]; /**< DARTS public key as SPKI DER. */
  size_t spki_len;              /**< Length of spki in octets. */
} darts_anchor_t;

/**
 * @brief
 *     Load an anchor file and verify its binding signature with the
 *     certificate public key.  The owner name is an input and is not read
 *     out of the file: the blob's copy is checked against it, because an
 *     anchor for one endpoint must not authorize another.  The function
 *     also rebuilds the blob from the parsed fields and requires it to match
 *     the stored bytes.  Callers must distinguish the return values 1 and -1
 *     for the same reason as with darts_verify().
 *
 * @param path
 *     Anchor container file: u32 bloblen, blob, u32 siglen, signature.
 * @param owner
 *     Owner name being looked up.
 * @param certkey
 *     Certificate public key that signed the blob.
 * @param out
 *     Receives the parsed anchor; zeroed unless the function returns 0.
 * @return
 *     0 if the anchor is valid for owner, 1 if it is well-formed but does
 *     not verify or is for a different name, and -1 on an error that is not
 *     a verdict (missing file, malformed container).
 */
int
darts_anchor_load (const char *path, const char *owner, darts_key_t *certkey,
                   darts_anchor_t *out);

/**
 * @brief
 *     Check whether the anchor is within its own validity window, allowing
 *     for clock skew at both ends.
 *
 * @param a
 *     Anchor from darts_anchor_load().
 * @param now
 *     Current time, in the same unit and epoch as the anchor's validity
 *     fields.
 * @param skew
 *     Tolerated clock skew in the same unit.
 * @return
 *     1 if the anchor is valid at now, 0 otherwise.
 */
int
darts_anchor_valid_now (const darts_anchor_t *a, uint64_t now, int skew);

/**
 * @brief
 *     Create a verify-only DARTS key handle from the anchor's public key.
 *
 * @param a
 *     Anchor from darts_anchor_load().
 * @return
 *     The key handle, or NULL on failure.
 */
darts_key_t *
darts_anchor_key (const darts_anchor_t *a);

/**
 * @brief
 *     Read a certificate public key from a SubjectPublicKeyInfo DER file, as
 *     pki/mkpki.sh writes it.  The key may be ECDSA P-256, ECDSA P-384 or
 *     ML-DSA.  At first contact the same SPKI comes from the peer
 *     certificate instead, via darts_tls_peer_spki().
 *
 * @param path
 *     SPKI DER file.
 * @return
 *     The key handle, or NULL on failure.
 */
darts_key_t *
darts_cert_key_load (const char *path);

#endif // DARTS_ANCHOR_H
