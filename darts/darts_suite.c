/**
 * @file
 *
 * @brief
 *     Tables of TLS 1.3 cipher suites and named groups with their wolfSSL
 *     names and profile levels, and the functions that apply them.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/ssl.h>

#include <stdio.h>

#include "darts_suite.h"

/**
 * @brief
 *     Every TLS 1.3 cipher suite, including the two RFC 9150 integrity-only
 *     ones, with the levels each delivers.  The set is complete so that
 *     suites that differ in only one dimension are all present.  `wolf` is
 *     NULL for a suite missing from this build, so darts_suite_apply refuses
 *     a profile naming it and does not negotiate something else.
 */
static const struct
{
  uint16_t value;          /**< IANA cipher suite value. */
  const char *wolf;        /**< wolfSSL name, NULL if not in this build. */
  const char *iana;        /**< IANA name. */
  uint8_t integrity;       /**< Integrity level the suite delivers. */
  uint8_t confidentiality; /**< Confidentiality level the suite delivers. */
} suites[] = {
  // The zero vector, graded so that a record may name it.  TLS 1.3 never
  // negotiates it and wolfSSL has no name for it, so it is never offered.
  { 0x0000, NULL, "TLS_NULL_WITH_NULL_NULL", DARTS_INTEG_NONE,
    DARTS_CONF_NONE },
  { 0x1301, "TLS13-AES128-GCM-SHA256", "TLS_AES_128_GCM_SHA256",
    DARTS_INTEG_STANDARD, DARTS_CONF_128 },
  { 0x1302, "TLS13-AES256-GCM-SHA384", "TLS_AES_256_GCM_SHA384",
    DARTS_INTEG_STANDARD, DARTS_CONF_256 },
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
  { 0x1303, "TLS13-CHACHA20-POLY1305-SHA256", "TLS_CHACHA20_POLY1305_SHA256",
    DARTS_INTEG_STANDARD, DARTS_CONF_256 },
#else
  { 0x1303, NULL, "TLS_CHACHA20_POLY1305_SHA256", DARTS_INTEG_STANDARD,
    DARTS_CONF_256 },
#endif
#ifdef HAVE_AESCCM
  { 0x1304, "TLS13-AES128-CCM-SHA256", "TLS_AES_128_CCM_SHA256",
    DARTS_INTEG_STANDARD, DARTS_CONF_128 },
  // 0x1304 with the tag truncated to 8 octets
  { 0x1305, "TLS13-AES128-CCM-8-SHA256", "TLS_AES_128_CCM_8_SHA256",
    DARTS_INTEG_TRUNCATED, DARTS_CONF_128 },
#else
  { 0x1304, NULL, "TLS_AES_128_CCM_SHA256", DARTS_INTEG_STANDARD,
    DARTS_CONF_128 },
  { 0x1305, NULL, "TLS_AES_128_CCM_8_SHA256", DARTS_INTEG_TRUNCATED,
    DARTS_CONF_128 },
#endif
#ifdef HAVE_NULL_CIPHER
  // RFC 9150; wolfSSL spells the name differently from IANA
  { 0xC0B4, "TLS13-SHA256-SHA256", "TLS_SHA256_SHA256", DARTS_INTEG_STANDARD,
    DARTS_CONF_NONE },
#else
  { 0xC0B4, NULL, "TLS_SHA256_SHA256", DARTS_INTEG_STANDARD, DARTS_CONF_NONE },
#endif
#if defined(HAVE_NULL_CIPHER) && defined(WOLFSSL_SHA384)
  { 0xC0B5, "TLS13-SHA384-SHA384", "TLS_SHA384_SHA384", DARTS_INTEG_HIGH,
    DARTS_CONF_NONE },
#else
  { 0xC0B5, NULL, "TLS_SHA384_SHA384", DARTS_INTEG_HIGH, DARTS_CONF_NONE },
#endif
};

/**
 * @brief
 *     Named groups with the key-exchange level each delivers.  0x11EB
 *     (SecP256r1MLKEM768) and 0x11EC (X25519MLKEM768) differ only in the
 *     classical half and are listed by number, so a mix-up shows in the
 *     source.  This build has no curve25519, so 0x11EC resolves to -1.
 */
static const struct
{
  uint16_t value;   /**< IANA named-group codepoint. */
  int wolf;         /**< wolfSSL group number, -1 if not in this build. */
  const char *iana; /**< IANA name. */
  uint8_t kex;      /**< Key-exchange level the group delivers. */
} groups[] = {
  { 0x0017, WOLFSSL_ECC_SECP256R1, "secp256r1", DARTS_KEX_CLASSICAL },
  { 0x11EB, WOLFSSL_SECP256R1MLKEM768, "SecP256r1MLKEM768", DARTS_KEX_HYBRID },
  // P-384 groups, graded like their P-256 counterparts because the level
  // states classical or hybrid and not the curve.
  { 0x0018, WOLFSSL_ECC_SECP384R1, "secp384r1", DARTS_KEX_CLASSICAL },
  { 0x11ED, WOLFSSL_SECP384R1MLKEM1024, "SecP384r1MLKEM1024",
    DARTS_KEX_HYBRID },
#ifdef HAVE_CURVE25519
  { 0x11EC, WOLFSSL_X25519MLKEM768, "X25519MLKEM768", DARTS_KEX_HYBRID },
#else
  { 0x11EC, -1, "X25519MLKEM768", DARTS_KEX_HYBRID },
#endif
};

/**
 * @brief
 *     Refuse a profile whose protocol this build cannot speak, before it
 *     reaches wolfSSL.  Its codepoints belong to another protocol's
 *     registries, and applying them as TLS codepoints is the confusion the
 *     protocol field exists to prevent.  Protocol 0 (no security protocol)
 *     is refused as well, because such a profile has no TLS settings to
 *     apply and at this point it more likely comes from a generator bug.
 *
 * @param protocol
 *     DARTS protocol value.
 * @return
 *     0 if the protocol is supported, -1 with a message on stderr
 *     otherwise.
 */
static int
proto_ok (uint16_t protocol);

/**
 * @brief
 *     Resolve a profile's codepoints into the two values wolfSSL takes: a
 *     cipher-list string and a group number.  An unpinned suite becomes
 *     the list of every suite that meets the floors, which is what makes
 *     the codepoint optional.  An unpinned group gives -1, meaning wolfSSL
 *     keeps its own group preference, because at kex 1 the classical
 *     groups are already the default.  Under a hybrid floor an unpinned
 *     group gives SecP256r1MLKEM768 instead.
 *
 * @param cipher_suite
 *     IANA cipher suite value, or DARTS_SUITE_ANY.
 * @param group
 *     IANA named-group codepoint, or DARTS_GROUP_ANY.
 * @param min_integrity
 *     Integrity floor.
 * @param min_confidentiality
 *     Confidentiality floor.
 * @param min_kex
 *     Key-exchange floor.
 * @param name
 *     Receives the static cipher-list string.
 * @param g
 *     Receives the wolfSSL group number, or -1 for no group restriction.
 * @return
 *     0 on success, -1 with a message on stderr if this build lacks the
 *     suite or group.
 */
static int
resolve (uint16_t cipher_suite, uint16_t group, uint8_t min_integrity,
         uint8_t min_confidentiality, uint8_t min_kex, const char **name,
         int *g);

const char *
darts_suite_name (uint16_t cipher_suite)
{
  for (size_t i = 0; i < sizeof (suites) / sizeof (suites[0]); i++)
    {
      if (suites[i].value == cipher_suite)
        {
          return suites[i].wolf;
        }
    }
  return NULL;
}

int
darts_suite_levels (uint16_t cipher_suite, uint8_t *integrity,
                    uint8_t *confidentiality)
{
  for (size_t i = 0; i < sizeof (suites) / sizeof (suites[0]); i++)
    {
      if (suites[i].value == cipher_suite)
        {
          if (integrity != NULL)
            {
              *integrity = suites[i].integrity;
            }
          if (confidentiality != NULL)
            {
              *confidentiality = suites[i].confidentiality;
            }
          return 0;
        }
    }
  return -1;
}

int
darts_group_kex (uint16_t group, uint8_t *kex)
{
  for (size_t i = 0; i < sizeof (groups) / sizeof (groups[0]); i++)
    {
      if (groups[i].value == group)
        {
          if (kex != NULL)
            {
              *kex = groups[i].kex;
            }
          return 0;
        }
    }
  return -1;
}

const char *
darts_suite_list_for (uint8_t min_integrity, uint8_t min_confidentiality)
{
  static char list[256];
  size_t used = 0;

  list[0] = '\0';
  for (size_t i = 0; i < sizeof (suites) / sizeof (suites[0]); i++)
    {
      if (suites[i].wolf == NULL || suites[i].integrity < min_integrity
          || suites[i].confidentiality < min_confidentiality)
        {
          continue;
        }
      int n = snprintf (list + used, sizeof (list) - used, "%s%s",
                        used > 0 ? ":" : "", suites[i].wolf);
      if (n < 0 || (size_t)n >= sizeof (list) - used)
        {
          break;
        }
      used += (size_t)n;
    }
  return used > 0 ? list : NULL;
}

const char *
darts_suite_iana (uint16_t cipher_suite)
{
  for (size_t i = 0; i < sizeof (suites) / sizeof (suites[0]); i++)
    {
      if (suites[i].value == cipher_suite)
        {
          return suites[i].iana;
        }
    }
  return "unknown";
}

int
darts_group_id (uint16_t group)
{
  for (size_t i = 0; i < sizeof (groups) / sizeof (groups[0]); i++)
    {
      if (groups[i].value == group)
        {
          return groups[i].wolf;
        }
    }
  return -1;
}

const char *
darts_group_iana (uint16_t group)
{
  for (size_t i = 0; i < sizeof (groups) / sizeof (groups[0]); i++)
    {
      if (groups[i].value == group)
        {
          return groups[i].iana;
        }
    }
  return "unknown";
}

static int
proto_ok (uint16_t protocol)
{
  if (!darts_proto_supported (protocol))
    {
      fprintf (stderr,
               "darts: profile names security protocol %s "
               "(%u), which this build does not speak\n",
               darts_proto_name (protocol), protocol);
      return -1;
    }
  return 0;
}

static int
resolve (uint16_t cipher_suite, uint16_t group, uint8_t min_integrity,
         uint8_t min_confidentiality, uint8_t min_kex, const char **name,
         int *g)
{
  if (cipher_suite == DARTS_SUITE_ANY)
    {
      *name = darts_suite_list_for (min_integrity, min_confidentiality);
      if (*name == NULL)
        {
          fprintf (stderr,
                   "darts: no suite in this build meets "
                   "integrity=%u confidentiality=%u\n",
                   min_integrity, min_confidentiality);
          return -1;
        }
    }
  else
    {
      *name = darts_suite_name (cipher_suite);
      if (*name == NULL)
        {
          fprintf (stderr,
                   "darts: cipher suite 0x%04x (%s) is not in "
                   "this wolfSSL build\n",
                   cipher_suite, darts_suite_iana (cipher_suite));
          return -1;
        }
    }

  if (group == DARTS_GROUP_ANY)
    {
      *g = -1;
      if (min_kex >= DARTS_KEX_HYBRID)
        {
          // The library default need not be post-quantum, so we use the
          // hybrid group this build always has.
          *g = darts_group_id (0x11EB);
          if (*g < 0)
            {
              fprintf (stderr, "darts: profile requires a hybrid key "
                               "exchange and this build has none\n");
              return -1;
            }
        }
      return 0;
    }

  *g = darts_group_id (group);
  if (*g < 0)
    {
      fprintf (stderr,
               "darts: named group 0x%04x (%s) is not in this "
               "wolfSSL build\n",
               group, darts_group_iana (group));
      return -1;
    }
  return 0;
}

int
darts_suite_apply (WOLFSSL_CTX *ctx, uint16_t protocol, uint16_t cipher_suite,
                   uint16_t group, uint8_t integrity, uint8_t confidentiality,
                   uint8_t kex)
{
  const char *name;
  int g;

  if (proto_ok (protocol) != 0)
    {
      return -1;
    }
  if (resolve (cipher_suite, group, integrity, confidentiality, kex, &name, &g)
      != 0)
    {
      return -1;
    }

  if (wolfSSL_CTX_set_cipher_list (ctx, name) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: wolfSSL rejected the cipher list %s\n", name);
      return -1;
    }
  if (g >= 0 && wolfSSL_CTX_set_groups (ctx, &g, 1) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: wolfSSL rejected the group %s\n",
               darts_group_iana (group));
      return -1;
    }
  return 0;
}

int
darts_suite_apply_ssl (WOLFSSL *ssl, uint16_t protocol, uint16_t cipher_suite,
                       uint16_t group, uint8_t integrity,
                       uint8_t confidentiality, uint8_t kex)
{
  const char *name;
  int g;

  if (proto_ok (protocol) != 0)
    {
      return -1;
    }
  if (resolve (cipher_suite, group, integrity, confidentiality, kex, &name, &g)
      != 0)
    {
      return -1;
    }

  if (wolfSSL_set_cipher_list (ssl, name) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: wolfSSL rejected the cipher list %s\n", name);
      return -1;
    }
  if (g >= 0 && wolfSSL_set_groups (ssl, &g, 1) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: wolfSSL rejected the group %s\n",
               darts_group_iana (group));
      return -1;
    }
  return 0;
}

int
darts_suite_check (WOLFSSL *ssl, uint16_t cipher_suite, uint8_t min_integrity,
                   uint8_t min_confidentiality, uint16_t *got)
{
  int negotiated = wolfSSL_get_current_cipher_suite (ssl);
  uint8_t i = 0, c = 0;

  if (got != NULL)
    {
      *got = (uint16_t)negotiated;
    }

  // Both cases check the negotiated suite, not the offered list.
  if (cipher_suite != DARTS_SUITE_ANY)
    {
      if ((uint16_t)negotiated != cipher_suite)
        {
          fprintf (stderr,
                   "darts: negotiated 0x%04x but the profile "
                   "requires 0x%04x (%s)\n",
                   (uint16_t)negotiated, cipher_suite,
                   darts_suite_iana (cipher_suite));
          return -1;
        }
      return 0;
    }

  if (darts_suite_levels ((uint16_t)negotiated, &i, &c) != 0)
    {
      fprintf (stderr,
               "darts: negotiated 0x%04x, whose levels this build "
               "cannot determine\n",
               (uint16_t)negotiated);
      return -1;
    }
  if (i < min_integrity || c < min_confidentiality)
    {
      fprintf (stderr,
               "darts: negotiated 0x%04x (%s) gives integrity=%u "
               "confidentiality=%u, below the profile's %u/%u\n",
               (uint16_t)negotiated, darts_suite_iana ((uint16_t)negotiated), i,
               c, min_integrity, min_confidentiality);
      return -1;
    }
  return 0;
}
