/**
 * @file
 *
 * @brief
 *     Canonical wire encoding of the DARTS secprofile SvcParam, shared by
 *     genzone, the client and the rogue responder so that all of them build
 *     byte-identical signed messages.
 */

#ifndef DARTS_WIRE_H
#define DARTS_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @brief
 *     Length of the fixed prefix of the secprofile SvcParamValue in octets:
 *     version(0) protocol(1-2) integrity(3) confidentiality(4) kex(5)
 *     cipher_suite(6-7) group(8-9) not_before(10-17) not_after(18-25)
 *     sig_alg(26-27), then the signature.
 */
#define DARTS_PREFIX_LEN 28

/**
 * @brief
 *     Values of the unpinned codepoint fields.  Zero is
 *     TLS_NULL_WITH_NULL_NULL, so the sentinel is 0xFFFF, which neither
 *     registry assigns a public meaning.
 */
#define DARTS_SUITE_ANY 0xFFFF /**< Any cipher suite. */
#define DARTS_GROUP_ANY 0xFFFF /**< Any named group. */

/**
 * @brief
 *     Format version carried in the record.
 */
#define DARTS_VERSION 1

/**
 * @brief
 *     Domain-separation contexts, signed with their trailing NUL.  They do
 *     not start with 64 0x20 octets, so a DARTS signature input never
 *     collides with a CertificateVerify input (RFC 8446 section 4.4.3).
 */
#define DARTS_CTX_PROFILE "DARTSv1-profile" /**< Profile signature. */
#define DARTS_CTX_ANCHOR "DARTSv1-anchor"   /**< Anchor binding blob. */

/**
 * @brief
 *     Longest validity window the generator issues, in seconds (7 days).
 */
#define DARTS_MAX_WINDOW (7 * 24 * 60 * 60)

/**
 * @brief
 *     Maximum length of a DNS name in wire form.
 */
#define DARTS_NAME_WIRE_MAX 255

/**
 * @brief
 *     Strength of the record layer's authentication.  It is one of the
 *     three ordered dimensions TLS 1.3 and DTLS 1.3 define for a profile,
 *     and a profile satisfies a policy when it meets or exceeds it in every
 *     dimension.
 */
enum darts_integrity
{
  DARTS_INTEG_NONE = 0,      /**< No authentication. */
  DARTS_INTEG_TRUNCATED = 1, /**< Tag shorter than the full width. */
  DARTS_INTEG_STANDARD = 2,  /**< 128-bit tag: GCM, CCM, Poly1305. */
  DARTS_INTEG_HIGH = 3       /**< Beyond 128 bits: TLS_SHA384_SHA384. */
};

/**
 * @brief
 *     Strength of the record layer's encryption.  It is a dimension separate
 *     from integrity because TLS_AES_128_CCM_8_SHA256 encrypts with a
 *     truncated tag and TLS_SHA256_SHA256 authenticates in full without
 *     encrypting, so no single ordered level ranks both.
 */
enum darts_confidentiality
{
  DARTS_CONF_NONE = 0, /**< Integrity-only suites. */
  DARTS_CONF_128 = 1,  /**< 128-bit key. */
  DARTS_CONF_256 = 2   /**< 256-bit key: AES-256, ChaCha20. */
};

/**
 * @brief
 *     Resistance of the key exchange to a quantum adversary.  It is a
 *     dimension of its own because recorded traffic can be decrypted later,
 *     and forging authentication requires an adversary at the handshake.
 */
enum darts_kex
{
  DARTS_KEX_NONE = 0,      /**< No key exchange; zero profile only. */
  DARTS_KEX_CLASSICAL = 1, /**< secp256r1 and similar groups. */
  DARTS_KEX_HYBRID = 2     /**< Classical combined with ML-KEM. */
};

/**
 * @brief
 *     Algorithm of the record's own signature.  The ML-DSA values differ
 *     from wolfSSL's levels (2/3/5), so darts_sign.c maps them with a table.
 *     The algorithm signs the advertisement and not the session, so it does
 *     not depend on the security protocol.  ECDSA P-384 is an additional
 *     option next to the P-256 default (NIST IR 8547 deprecates ECDSA after
 *     2030); its 96-octet signature keeps the record below the 1232-octet
 *     EDNS buffer.
 */
enum darts_sig_alg
{
  DARTS_SIG_ECDSA_P256 = 1, /**< ECDSA P-256, the default. */
  DARTS_SIG_MLDSA44 = 2,    /**< ML-DSA-44. */
  DARTS_SIG_MLDSA65 = 3,    /**< ML-DSA-65. */
  DARTS_SIG_MLDSA87 = 4,    /**< ML-DSA-87. */
  DARTS_SIG_ECDSA_P384 = 5  /**< ECDSA P-384. */
};

/**
 * @brief
 *     Security protocol the profile describes.  The record carries it
 *     because the `_tcp`/`_udp` label names only the transport and DARTS
 *     does not own the owner name (RFC 9460 section 2.3).  `cipher_suite`
 *     and `group` are codepoints in this protocol's registries.  An endpoint
 *     name has one protocol, because the per-record signature cannot detect
 *     a rogue resolver that drops one of several records.  Protocol 0
 *     requires an all-zero profile, so a generator that never set the
 *     protocol emits a contradiction that is refused.
 */
enum darts_proto
{
  DARTS_PROTO_NONE = 0,   /**< No security protocol; zero profile only. */
  DARTS_PROTO_TLS13 = 1,  /**< TLS 1.3. */
  DARTS_PROTO_DTLS13 = 2, /**< DTLS 1.3. */
  DARTS_PROTO_QUIC1 = 3   /**< QUIC version 1; reserved, not implemented. */
};

/**
 * @brief
 *     Bit of protocol p in the membership set darts_decide_cfg_t.protocols.
 */
#define DARTS_PROTO_BIT(p) (1u << (p))

/**
 * @brief
 *     Fixed prefix of the secprofile SvcParamValue in host byte order.
 */
typedef struct
{
  uint8_t version;         /**< Format version, DARTS_VERSION. */
  uint8_t integrity;       /**< Level from enum darts_integrity. */
  uint8_t confidentiality; /**< Level from enum darts_confidentiality. */
  uint8_t kex;             /**< Level from enum darts_kex. */
  uint16_t protocol;       /**< Value from enum darts_proto. */
  uint16_t cipher_suite;   /**< IANA cipher suite or DARTS_SUITE_ANY. */
  uint16_t group;          /**< IANA named group or DARTS_GROUP_ANY. */
  uint16_t sig_alg;        /**< Value from enum darts_sig_alg. */
  uint64_t not_before;     /**< Validity start, seconds since the epoch. */
  uint64_t not_after;      /**< Validity end, seconds since the epoch. */
} darts_prefix_t;

/**
 * @brief
 *     Encode a name in canonical DNS wire form (RFC 4034 6.2): lowercased,
 *     one length-prefixed label per dot-separated component, terminated by
 *     the root label.  A trailing dot is optional, and the empty string or
 *     "." encodes the root name as a single zero octet.
 *
 * @param name
 *     NUL-terminated presentation-form name.
 * @param out
 *     Output buffer for the wire form.
 * @param outlen
 *     Size of out in octets.
 * @param wirelen
 *     Receives the length of the wire form in octets; may be NULL.
 * @return
 *     0 on success, -1 on a malformed or oversized name or when out is too
 *     small.
 */
int
darts_name_to_wire (const char *name, uint8_t *out, size_t outlen,
                    size_t *wirelen);

/**
 * @brief
 *     Serialize the 28-octet fixed prefix in network byte order, in the
 *     field order given at DARTS_PREFIX_LEN.
 *
 * @param p
 *     Prefix to serialize.
 * @param out
 *     Output buffer of DARTS_PREFIX_LEN octets.
 */
void
darts_prefix_pack (const darts_prefix_t *p, uint8_t out[DARTS_PREFIX_LEN]);

/**
 * @brief
 *     Parse the 28-octet fixed prefix from network byte order.  Octets
 *     beyond the prefix are ignored.
 *
 * @param in
 *     Input buffer holding at least the fixed prefix.
 * @param inlen
 *     Size of in in octets.
 * @param p
 *     Receives the parsed prefix.
 * @return
 *     0 on success, -1 if inlen is shorter than DARTS_PREFIX_LEN.
 */
int
darts_prefix_unpack (const uint8_t *in, size_t inlen, darts_prefix_t *p);

/**
 * @brief
 *     Build the message signed by the profile signature:
 *     "DARTSv1-profile" || 0x00 || owner_name_wire || fixed_prefix.
 *
 * @param owner
 *     Owner name of the record in presentation form.
 * @param p
 *     Fixed prefix of the record.
 * @param out
 *     Output buffer for the message.
 * @param outlen
 *     Size of out in octets.
 * @param msglen
 *     Receives the message length in octets; may be NULL.
 * @return
 *     0 on success, -1 if out is too small or the name is malformed.
 */
int
darts_profile_msg (const char *owner, const darts_prefix_t *p, uint8_t *out,
                   size_t outlen, size_t *msglen);

/**
 * @brief
 *     Build the message signed by the anchor binding blob signature:
 *     "DARTSv1-anchor" || 0x00 || owner_name_wire || not_before ||
 *     not_after || sig_alg(u16) || spki_len(u16) || spki.
 *
 * @param owner
 *     Owner name of the record in presentation form.
 * @param not_before
 *     Start of the validity window in seconds since the epoch.
 * @param not_after
 *     End of the validity window in seconds since the epoch.
 * @param sig_alg
 *     DARTS signature algorithm of the bound key.
 * @param spki
 *     SubjectPublicKeyInfo DER of the bound DARTS key.
 * @param spki_len
 *     Length of spki in octets; at most 0xFFFF.
 * @param out
 *     Output buffer for the message.
 * @param outlen
 *     Size of out in octets.
 * @param msglen
 *     Receives the message length in octets; may be NULL.
 * @return
 *     0 on success, -1 if out is too small, spki_len exceeds 0xFFFF or the
 *     name is malformed.
 */
int
darts_anchor_msg (const char *owner, uint64_t not_before, uint64_t not_after,
                  uint16_t sig_alg, const uint8_t *spki, size_t spki_len,
                  uint8_t *out, size_t outlen, size_t *msglen);

/**
 * @brief
 *     Report the fixed signature length of a DARTS signature algorithm.
 *     ECDSA signatures are raw r||s.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     Signature length in octets, or 0 for an unknown algorithm.
 */
size_t
darts_sig_len (uint16_t sig_alg);

/**
 * @brief
 *     Report the human-readable name of a DARTS signature algorithm.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     Static name string, or "unknown".
 */
const char *
darts_sig_name (uint16_t sig_alg);

/**
 * @brief
 *     Report the human-readable name of a security protocol.
 *
 * @param protocol
 *     DARTS protocol value.
 * @return
 *     Static name string, or "unknown".
 */
const char *
darts_proto_name (uint16_t protocol);

/**
 * @brief
 *     Report whether this build can speak a security protocol.  Only
 *     TLS 1.3 and DTLS 1.3 qualify.
 *
 *     `cipher_suite` and `group` are codepoints in the protocol's own
 *     registries.  There is no dispatch behind this predicate yet because
 *     TLS 1.3 and DTLS 1.3 share IANA's cipher-suite and supported-group
 *     registries, so both implemented protocols read their codepoints from
 *     the same tables.  A protocol with registries of its own, such as
 *     QUIC's transport parameters, would add a switch here.
 *
 *     The function lives here and not in darts_suite.h because it is a
 *     statement about the record's registry and not about wolfSSL, and the
 *     unit tests call it without linking a TLS library.
 *
 * @param protocol
 *     DARTS protocol value.
 * @return
 *     true if the protocol is TLS 1.3 or DTLS 1.3, false otherwise.
 */
bool
darts_proto_supported (uint16_t protocol);

#endif // DARTS_WIRE_H
