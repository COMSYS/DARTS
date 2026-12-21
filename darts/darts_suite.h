/**
 * @file
 *
 * @brief
 *     Mapping of a profile's IANA cipher-suite and group codepoints to
 *     wolfSSL settings, with one table shared by the client and the server.
 */

#ifndef DARTS_SUITE_H
#define DARTS_SUITE_H

#include <stdbool.h>
#include <stdint.h>

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include "darts_wire.h"

/**
 * @brief
 *     Look up the wolfSSL cipher-list string for an IANA TLS 1.3 cipher
 *     suite value.
 *
 * @param cipher_suite
 *     IANA cipher suite value.
 * @return
 *     Static string, or NULL if this build cannot offer the suite.
 */
const char *
darts_suite_name (uint16_t cipher_suite);

/**
 * @brief
 *     Look up the IANA name of a cipher suite, for reports.
 *
 * @param cipher_suite
 *     IANA cipher suite value.
 * @return
 *     Static string, never NULL; "unknown" for an unmapped value.
 */
const char *
darts_suite_iana (uint16_t cipher_suite);

/**
 * @brief
 *     Look up the wolfSSL group number for an IANA named-group codepoint.
 *
 * @param group
 *     IANA named-group codepoint.
 * @return
 *     The wolfSSL group number, or -1 if this build cannot offer the group.
 */
int
darts_group_id (uint16_t group);

/**
 * @brief
 *     Look up the IANA name of a named group, for reports.
 *
 * @param group
 *     IANA named-group codepoint.
 * @return
 *     Static string, never NULL; "unknown" for an unmapped value.
 */
const char *
darts_group_iana (uint16_t group);

/**
 * @brief
 *     Report the dimension levels a cipher suite delivers.  A suite
 *     determines its levels, but levels name a set of suites, so only
 *     this direction is a function.  That asymmetry is why the record
 *     carries both and why only this check is possible.
 *
 * @param cipher_suite
 *     IANA cipher suite value.
 * @param integrity
 *     Receives the integrity level; may be NULL.
 * @param confidentiality
 *     Receives the confidentiality level; may be NULL.
 * @return
 *     0 on success, -1 for an unknown codepoint.
 */
int
darts_suite_levels (uint16_t cipher_suite, uint8_t *integrity,
                    uint8_t *confidentiality);

/**
 * @brief
 *     Report the key-exchange level a named group delivers.
 *
 * @param group
 *     IANA named-group codepoint.
 * @param kex
 *     Receives the key-exchange level; may be NULL.
 * @return
 *     0 on success, -1 for an unknown codepoint.
 */
int
darts_group_kex (uint16_t group, uint8_t *kex);

/**
 * @brief
 *     Build the wolfSSL cipher-list string naming every suite in this
 *     build that meets the given floors, in table order.  Used when the
 *     profile pins no suite.  Suites this build does not have are skipped,
 *     because wolfSSL rejects the whole list if it contains a name it does
 *     not know, and a missing suite should only remove one option.
 *
 * @param min_integrity
 *     Integrity floor.
 * @param min_confidentiality
 *     Confidentiality floor.
 * @return
 *     Static string, overwritten by the next call, or NULL if no suite
 *     meets the floors.
 */
const char *
darts_suite_list_for (uint8_t min_integrity, uint8_t min_confidentiality);

/**
 * @brief
 *     Restrict ctx to the profile's suite and group.  An unpinned suite
 *     becomes the list of every suite that meets the floors.  An unpinned
 *     group leaves wolfSSL's own group preference alone, except under a
 *     hybrid floor, where it becomes SecP256r1MLKEM768.  Both wolfSSL
 *     returns are checked, because an unchecked failure would give a
 *     connection that negotiates something else and reports success.
 *
 * @param ctx
 *     wolfSSL context to configure.
 * @param protocol
 *     DARTS protocol value; must be one darts_proto_supported() accepts.
 * @param cipher_suite
 *     IANA cipher suite value, or DARTS_SUITE_ANY.
 * @param group
 *     IANA named-group codepoint, or DARTS_GROUP_ANY.
 * @param integrity
 *     Integrity floor.
 * @param confidentiality
 *     Confidentiality floor.
 * @param kex
 *     Key-exchange floor.
 * @return
 *     0 on success, -1 with a message on stderr otherwise.
 */
int
darts_suite_apply (WOLFSSL_CTX *ctx, uint16_t protocol, uint16_t cipher_suite,
                   uint16_t group, uint8_t integrity, uint8_t confidentiality,
                   uint8_t kex);

/**
 * @brief
 *     Apply the profile's suite and group to one connection, as
 *     darts_suite_apply does for a context.  The server needs this because
 *     the floor it enforces depends on the SNI, which is known only after
 *     the ClientHello has arrived and the WOLFSSL object already exists.
 *
 * @param ssl
 *     wolfSSL connection to configure.
 * @param protocol
 *     DARTS protocol value; must be one darts_proto_supported() accepts.
 * @param cipher_suite
 *     IANA cipher suite value, or DARTS_SUITE_ANY.
 * @param group
 *     IANA named-group codepoint, or DARTS_GROUP_ANY.
 * @param integrity
 *     Integrity floor.
 * @param confidentiality
 *     Confidentiality floor.
 * @param kex
 *     Key-exchange floor.
 * @return
 *     0 on success, -1 with a message on stderr otherwise.
 */
int
darts_suite_apply_ssl (WOLFSSL *ssl, uint16_t protocol, uint16_t cipher_suite,
                       uint16_t group, uint8_t integrity,
                       uint8_t confidentiality, uint8_t kex);

/**
 * @brief
 *     Read back the negotiated cipher suite and compare it with the
 *     profile.  A pinned profile requires exactly its suite; an unpinned
 *     profile requires a suite whose levels meet the floors.  This check
 *     ensures that a measurement row measures what its label says, and
 *     rogue-table row 10 tests it.  The negotiated group is not checked here.
 *
 * @param ssl
 *     wolfSSL connection after the handshake.
 * @param cipher_suite
 *     IANA cipher suite value of the profile, or DARTS_SUITE_ANY.
 * @param min_integrity
 *     Integrity floor.
 * @param min_confidentiality
 *     Confidentiality floor.
 * @param got
 *     Receives the negotiated suite; may be NULL.
 * @return
 *     0 if the connection matches the profile, -1 with a message on stderr
 *     otherwise.
 */
int
darts_suite_check (WOLFSSL *ssl, uint16_t cipher_suite, uint8_t min_integrity,
                   uint8_t min_confidentiality, uint16_t *got);

#endif // DARTS_SUITE_H
