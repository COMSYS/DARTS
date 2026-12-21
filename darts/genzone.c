/**
 * @file
 *
 * @brief
 *     DARTS zone and anchor generator: signs one secprofile record per
 *     endpoint and emits a BIND zone file, anchor blobs and rogue-resolver
 *     variants.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/wolfcrypt/coding.h>

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "darts_sign.h"
#include "darts_wire.h"

/**
 * @brief
 *     Maximum number of profile rows, enough for the zone-scaling
 *     configurations of up to 1000 endpoints.
 */
#define MAX_ROWS 4096

/**
 * @brief
 *     Size of a DNS name buffer.
 */
#define MAX_NAME 256

/**
 * @brief
 *     Adversarial zone variants.  The number in each value comment is the row
 *     of the rogue-resolver table in rogue.sh that uses the variant.
 */
enum attack
{
  ATT_NONE = 0,         /**< Regular zone, no attack. */
  ATT_DOWNGRADE,        /**< 2: level rewritten after signing. */
  ATT_FORGE,            /**< 3: signature bytes corrupted. */
  ATT_EXPIRED,          /**< 4: not_after in the past, correctly signed. */
  ATT_FUTURE,           /**< 5: not_before in the future, correctly signed. */
  ATT_REPLAY_ENDPOINT,  /**< 6: valid record from another port. */
  ATT_REPLAY_TRANSPORT, /**< 7: valid record for the other transport. */
  ATT_BADVERSION,       /**< 8: unknown version, otherwise well-formed. */
  ATT_ABSENT,           /**< 9: SvcParam omitted entirely. */
  ATT_BADPROTO,         /**< 13: a protocol this client does not speak. */
  ATT_CROSSPROTO,       /**< 14: the other implemented protocol. */
  ATT_LIEDLEVEL,        /**< 15: claimed levels exceed the suite. */
  ATT_UNPINNED,         /**< 16: no codepoint pinned, levels only. */
  ATT_PROTONONE,        /**< 17, 18: no security protocol, zero profile. */
  ATT_ZEROVEC           /**< 19: zero profile under a real protocol. */
};

/**
 * @brief
 *     Attack cases accepted by --attack, with the description usage() prints.
 */
static const struct
{
  const char *name; /**< Case name given to --attack. */
  enum attack val;  /**< Variant the case selects. */
  const char *desc; /**< One-line description for usage(). */
} attacks[] = {
  { "downgrade", ATT_DOWNGRADE, "level rewritten after signing" },
  { "forge", ATT_FORGE, "signature bytes corrupted" },
  { "expired", ATT_EXPIRED, "not_after in the past, validly signed" },
  { "future", ATT_FUTURE, "not_before in the future, validly signed" },
  { "replay-endpoint", ATT_REPLAY_ENDPOINT,
    "record validly signed for another port" },
  { "replay-transport", ATT_REPLAY_TRANSPORT,
    "validly signed _tcp record served at _udp" },
  { "badversion", ATT_BADVERSION, "unknown version, well-formed" },
  { "absent", ATT_ABSENT, "secprofile omitted" },
  { "badproto", ATT_BADPROTO,
    "validly signed, for a security protocol we do not speak" },
  { "crossproto", ATT_CROSSPROTO,
    "validly signed, but for the other transport's protocol" },
  { "liedlevel", ATT_LIEDLEVEL,
    "validly signed, claiming a strength its cipher suite does not give" },
  { "unpinned", ATT_UNPINNED,
    "validly signed with no codepoint pinned: levels only" },
  { "protonone", ATT_PROTONONE,
    "validly signed plaintext: no security protocol, zero profile" },
  { "zerovec", ATT_ZEROVEC,
    "validly signed zero profile under a real protocol, unpinned" },
};

/**
 * @brief
 *     One profile table row: an endpoint and its security profile.  The cert
 *     label "" selects the --cert-key key, a label L selects server-L.key.der
 *     next to it (pki/mkpki.sh: p384, mldsa87).
 */
typedef struct
{
  int port;              /**< Port of the endpoint. */
  char proto[8];         /**< Transport name, such as "tcp". */
  unsigned protocol;     /**< DARTS security protocol codepoint. */
  int integrity;         /**< Integrity level. */
  int confidentiality;   /**< Confidentiality level. */
  int kex;               /**< Key exchange level. */
  unsigned cipher_suite; /**< Cipher suite codepoint. */
  unsigned group;        /**< TLS supported-group codepoint. */
  int sig_alg;           /**< DARTS signature algorithm. */
  char alpn[32];         /**< ALPN list, or "" for none. */
  char target[MAX_NAME]; /**< SVCB TargetName, or "" for the origin. */
  char cert[16];         /**< Certificate label that signs the anchor blob. */
} row_t;

/**
 * @brief
 *     Set by --dump-msg: hexdump every signed message to stderr.
 */
static bool dump_msg = false;

/**
 * @brief
 *     Print a labeled hexdump of a buffer to stderr, 16 octets per line, with
 *     an offset column and a printable-ASCII column.  Used by --dump-msg.
 *
 * @param label
 *     Heading printed above the dump, followed by the length in octets.
 * @param p
 *     Buffer to dump.
 * @param len
 *     Number of octets in p.
 */
static void
hexdump (const char *label, const uint8_t *p, size_t len);

/**
 * @brief
 *     Base64-encode a buffer without line breaks, using wolfSSL's encoder.
 *
 * @param in
 *     Octets to encode.
 * @param inlen
 *     Number of octets in in.
 * @return
 *     A NUL-terminated string allocated with malloc, which the caller frees,
 *     or NULL on allocation or encoding failure.
 */
static char *
b64 (const uint8_t *in, size_t inlen);

/**
 * @brief
 *     Check whether a transport name may appear in a `_<port>._<proto>`
 *     label, by looking it up in the transports whitelist.
 *
 * @param proto
 *     Transport name from the profile table, such as "tcp".
 * @return
 *     true if the transport is known, false otherwise.
 */
static bool
known_transport (const char *proto);

/**
 * @brief
 *     Parse one comma-separated profile table row into r and validate it.
 *     The columns are port, transport, security protocol, integrity,
 *     confidentiality, kex, cipher suite, group, sig_alg, ALPN, and the
 *     optional target and certificate label.  The row is rejected if the
 *     port, transport, protocol, certificate label or sig_alg is invalid, or
 *     if a row without a security protocol carries a non-zero level or
 *     codepoint.  Errors are reported on stderr.
 *
 * @param line
 *     The row; modified in place, since commas are replaced by NULs.
 * @param r
 *     Receives the parsed row.
 * @return
 *     0 on success, -1 if the row is malformed or invalid.
 */
static int
parse_row (char *line, row_t *r);

/**
 * @brief
 *     Load the profile table at path into rows, skipping the header line and
 *     empty lines.  Errors are reported on stderr.
 *
 * @param path
 *     Path of the profile table.
 * @param rows
 *     Array that receives the parsed rows.
 * @param max
 *     Capacity of rows.
 * @return
 *     The number of rows loaded, or -1 if the file cannot be opened, holds
 *     more than max rows, or contains a malformed row.
 */
static int
load_profiles (const char *path, row_t *rows, int max);

/**
 * @brief
 *     Format the owner name `_<port>._<proto>.<origin>` of a row.
 *
 * @param buf
 *     Destination buffer.
 * @param buflen
 *     Size of buf in bytes; the result is truncated to fit.
 * @param r
 *     Row that supplies port and transport.
 * @param origin
 *     Zone origin, without a trailing dot.
 */
static void
owner_name (char *buf, size_t buflen, const row_t *r, const char *origin);

/**
 * @brief
 *     Build the anchor binding blob for one endpoint, sign it with the
 *     certificate key, and write it to <dir>/<owner>.anchor.  The file holds
 *     the blob and then the signature, each preceded by a 4-octet big-endian
 *     length.
 *
 * @param dir
 *     Directory that receives the anchor file.
 * @param owner
 *     Owner name of the endpoint, bound into the blob.
 * @param dartskey
 *     DARTS signing key whose SPKI the blob carries.
 * @param certkey
 *     Certificate key that signs the blob.
 * @param nb
 *     Start of the validity window, in seconds since the epoch.
 * @param na
 *     End of the validity window, in seconds since the epoch.
 * @param sig_alg
 *     DARTS signature algorithm of dartskey.
 * @return
 *     0 on success, -1 on failure (reported on stderr).
 */
static int
write_anchor (const char *dir, const char *owner, darts_key_t *dartskey,
              darts_key_t *certkey, uint64_t nb, uint64_t na, uint16_t sig_alg);

/**
 * @brief
 *     Return the certificate key that signs the anchor blob of an endpoint.
 *     An empty label selects the default key.  Any other label selects
 *     server-<label>.key.der in the directory of the default key file; it is
 *     loaded on first use and kept in cert_cache afterwards.
 *
 * @param label
 *     Certificate label from the profile row, or "" for the default key.
 * @param dflt
 *     The default certificate key loaded from --cert-key.
 * @param dfltpath
 *     Path of the default key file, used to locate labeled keys.
 * @return
 *     The key, or NULL if it cannot be loaded, the cache is full, or no
 *     default key path was given.  The key is owned by the cache or by main,
 *     and the caller must not free it.
 */
static darts_key_t *
cert_key_for (const char *label, darts_key_t *dflt, const char *dfltpath);

/**
 * @brief
 *     Free every key held in cert_cache and clear the cache.
 */
static void
cert_cache_free (void);

/**
 * @brief
 *     Generate one DARTS signing key per supported algorithm (ECDSA P-256,
 *     ML-DSA-44, ML-DSA-65, ML-DSA-87, ECDSA P-384) and save each to
 *     <keydir>/darts-<sig_alg>.key.
 *
 * @param keydir
 *     Directory that receives the key files.
 * @return
 *     0 on success, -1 if a key cannot be generated or written.
 */
static int
do_keygen (const char *keydir);

/**
 * @brief
 *     Map an --attack case name to its enum attack value.
 *
 * @param s
 *     Case name, such as "downgrade".
 * @return
 *     The matching variant, or ATT_NONE if the name is unknown.
 */
static enum attack
parse_attack (const char *s);

/**
 * @brief
 *     Print the usage text and the list of attack cases to stderr.
 */
static void
usage (void);

static void
hexdump (const char *label, const uint8_t *p, size_t len)
{
  fprintf (stderr, "%s (%zu octets)\n", label, len);
  for (size_t i = 0; i < len; i += 16)
    {
      fprintf (stderr, "  %04zx  ", i);
      for (size_t j = 0; j < 16; j++)
        {
          if (i + j < len)
            {
              fprintf (stderr, "%02x", p[i + j]);
            }
          else
            {
              fputs ("  ", stderr);
            }
          if (j % 2 == 1)
            {
              fputc (' ', stderr);
            }
        }
      fputc (' ', stderr);
      for (size_t j = 0; j < 16 && i + j < len; j++)
        {
          uint8_t c = p[i + j];
          fputc ((c >= 0x20 && c < 0x7f) ? c : '.', stderr);
        }
      fputc ('\n', stderr);
    }
}

static char *
b64 (const uint8_t *in, size_t inlen)
{
  // 4/3 expansion plus padding and the NUL wolfSSL does not write.
  word32 outlen = (word32)(((inlen + 2) / 3) * 4 + 4);
  char *out = malloc (outlen + 1);

  if (out == NULL)
    {
      return NULL;
    }
  if (Base64_Encode_NoNl (in, (word32)inlen, (byte *)out, &outlen) != 0)
    {
      free (out);
      return NULL;
    }
  out[outlen] = '\0';
  return out;
}

/**
 * @brief
 *     Transports a `_<port>._<proto>` label may name.  The record names the
 *     security protocol, so SCTP and DCCP endpoints are allowed as well.
 */
static const char *const transports[] = { "tcp", "udp", "sctp", "dccp" };

static bool
known_transport (const char *proto)
{
  for (size_t i = 0; i < sizeof (transports) / sizeof (transports[0]); i++)
    {
      if (strcmp (proto, transports[i]) == 0)
        {
          return true;
        }
    }
  return false;
}

static int
parse_row (char *line, row_t *r)
{
  char *field[12];
  int n = 0;
  char *p = line, *comma;

  while (n < 12)
    {
      comma = strchr (p, ',');
      field[n++] = p;
      if (comma == NULL)
        {
          break;
        }
      *comma = '\0';
      p = comma + 1;
    }
  if (n < 10)
    {
      return -1;
    }

  memset (r, 0, sizeof (*r));
  r->port = atoi (field[0]);
  snprintf (r->proto, sizeof (r->proto), "%s", field[1]);
  r->protocol = (unsigned)strtoul (field[2], NULL, 0);
  r->integrity = atoi (field[3]);
  r->confidentiality = atoi (field[4]);
  r->kex = atoi (field[5]);
  r->cipher_suite = (unsigned)strtoul (field[6], NULL, 0);
  r->group = (unsigned)strtoul (field[7], NULL, 0);
  r->sig_alg = atoi (field[8]);
  snprintf (r->alpn, sizeof (r->alpn), "%s", field[9]);
  snprintf (r->target, sizeof (r->target), "%s",
            (n >= 11 && field[10][0] != '\0') ? field[10] : "");
  snprintf (r->cert, sizeof (r->cert), "%s",
            (n >= 12 && field[11][0] != '\0') ? field[11] : "");
  // strip a trailing newline left on the last field
  r->cert[strcspn (r->cert, "\r\n")] = '\0';
  for (const char *c = r->cert; *c != '\0'; c++)
    {
      if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9')))
        {
          fprintf (stderr, "genzone: bad cert label '%s'\n", r->cert);
          return -1;
        }
    }

  if (r->port <= 0 || r->port > 65535)
    {
      fprintf (stderr, "genzone: bad port %d\n", r->port);
      return -1;
    }
  if (!known_transport (r->proto))
    {
      fprintf (stderr, "genzone: unknown transport '%s'\n", r->proto);
      return -1;
    }
  // Refuse an unknown protocol, because deriving it from the transport would
  // reintroduce the inference that the protocol field removes.
  if (strcmp (darts_proto_name ((uint16_t)r->protocol), "unknown") == 0)
    {
      fprintf (stderr,
               "genzone: unknown security protocol %u for "
               "_%d._%s (0=none, 1=TLS1.3, 2=DTLS1.3)\n",
               r->protocol, r->port, r->proto);
      return -1;
    }
  // Protocol 0 (none) requires an all-zero profile, so a stale table with real
  // levels and protocol 0 publishes no plaintext profile by accident.  A zero
  // profile under TLS is allowed: it grades as TLS_NULL_WITH_NULL_NULL.
  {
    bool bare = r->integrity == 0 && r->confidentiality == 0 && r->kex == 0
                && r->cipher_suite == 0 && r->group == 0;

    if (r->protocol == DARTS_PROTO_NONE && !bare)
      {
        fprintf (stderr,
                 "genzone: _%d._%s declares no security protocol but "
                 "some level or codepoint is not zero\n",
                 r->port, r->proto);
        return -1;
      }
  }
  if (darts_sig_len ((uint16_t)r->sig_alg) == 0)
    {
      fprintf (stderr, "genzone: unknown sig_alg %d\n", r->sig_alg);
      return -1;
    }
  return 0;
}

static int
load_profiles (const char *path, row_t *rows, int max)
{
  FILE *f = fopen (path, "r");
  char line[512];
  int n = 0, lineno = 0;

  if (f == NULL)
    {
      fprintf (stderr, "genzone: cannot open %s: %s\n", path, strerror (errno));
      return -1;
    }
  while (fgets (line, sizeof (line), f) != NULL)
    {
      char *nl = strpbrk (line, "\r\n");

      lineno++;
      if (nl != NULL)
        {
          *nl = '\0';
        }
      if (lineno == 1 || line[0] == '\0')
        {
          continue;
        }
      if (n >= max)
        {
          fprintf (stderr, "genzone: too many rows (max %d)\n", max);
          fclose (f);
          return -1;
        }
      if (parse_row (line, &rows[n]) != 0)
        {
          fprintf (stderr, "genzone: %s:%d: malformed row\n", path, lineno);
          fclose (f);
          return -1;
        }
      n++;
    }
  fclose (f);
  return n;
}

static void
owner_name (char *buf, size_t buflen, const row_t *r, const char *origin)
{
  snprintf (buf, buflen, "_%d._%s.%s", r->port, r->proto, origin);
}

static int
write_anchor (const char *dir, const char *owner, darts_key_t *dartskey,
              darts_key_t *certkey, uint64_t nb, uint64_t na, uint16_t sig_alg)
{
  uint8_t spki[2800], blob[4096], sig[8192];
  size_t spkilen = 0, bloblen = 0, siglen = 0;
  char path[512];
  FILE *f;
  uint8_t hdr[4];

  if (darts_key_spki (dartskey, spki, sizeof (spki), &spkilen) != 0)
    {
      return -1;
    }
  if (darts_anchor_msg (owner, nb, na, sig_alg, spki, spkilen, blob,
                        sizeof (blob), &bloblen)
      != 0)
    {
      fprintf (stderr, "genzone: anchor blob too large for %s\n", owner);
      return -1;
    }
  if (dump_msg)
    {
      hexdump ("anchor binding blob", blob, bloblen);
    }
  // The only use of the certificate key; records are never signed with it.
  if (darts_sign (certkey, blob, bloblen, sig, sizeof (sig), &siglen) != 0)
    {
      fprintf (stderr, "genzone: anchor signing failed for %s\n", owner);
      return -1;
    }

  snprintf (path, sizeof (path), "%s/%s.anchor", dir, owner);
  f = fopen (path, "wb");
  if (f == NULL)
    {
      fprintf (stderr, "genzone: cannot write %s: %s\n", path,
               strerror (errno));
      return -1;
    }
  hdr[0] = (uint8_t)(bloblen >> 24);
  hdr[1] = (uint8_t)(bloblen >> 16);
  hdr[2] = (uint8_t)(bloblen >> 8);
  hdr[3] = (uint8_t)(bloblen);
  fwrite (hdr, 1, 4, f);
  fwrite (blob, 1, bloblen, f);
  hdr[0] = (uint8_t)(siglen >> 24);
  hdr[1] = (uint8_t)(siglen >> 16);
  hdr[2] = (uint8_t)(siglen >> 8);
  hdr[3] = (uint8_t)(siglen);
  fwrite (hdr, 1, 4, f);
  fwrite (sig, 1, siglen, f);
  fclose (f);

  fprintf (stderr, "genzone: anchor %s (%zu-octet blob, %zu-octet binding)\n",
           path, bloblen, siglen);
  return 0;
}

/**
 * @brief
 *     Capacity of cert_cache.
 */
#define MAX_CERTS 8

/**
 * @brief
 *     Labeled certificate keys, each loaded once by cert_key_for() from
 *     server-<label>.key.der next to the default key.
 */
static struct
{
  char label[16];   /**< Certificate label. */
  darts_key_t *key; /**< Loaded key, or NULL for a free slot. */
} cert_cache[MAX_CERTS];

static darts_key_t *
cert_key_for (const char *label, darts_key_t *dflt, const char *dfltpath)
{
  char dir[512], path[600];
  const char *slash;
  int i;

  if (label[0] == '\0')
    {
      return dflt;
    }
  for (i = 0; i < MAX_CERTS && cert_cache[i].key != NULL; i++)
    {
      if (strcmp (cert_cache[i].label, label) == 0)
        {
          return cert_cache[i].key;
        }
    }
  if (i == MAX_CERTS || dfltpath == NULL)
    {
      return NULL;
    }
  slash = strrchr (dfltpath, '/');
  snprintf (dir, sizeof (dir), "%.*s",
            slash != NULL ? (int)(slash - dfltpath) : 1,
            slash != NULL ? dfltpath : ".");
  snprintf (path, sizeof (path), "%s/server-%s.key.der", dir, label);
  cert_cache[i].key = darts_key_load_cert_der (path);
  if (cert_cache[i].key == NULL)
    {
      return NULL;
    }
  snprintf (cert_cache[i].label, sizeof (cert_cache[i].label), "%s", label);
  fprintf (stderr, "genzone: certificate key '%s' (%s) from %s\n", label,
           darts_sig_name (darts_key_sig_alg (cert_cache[i].key)), path);
  return cert_cache[i].key;
}

static void
cert_cache_free (void)
{
  for (int i = 0; i < MAX_CERTS; i++)
    {
      darts_key_free (cert_cache[i].key);
      cert_cache[i].key = NULL;
    }
}

static int
do_keygen (const char *keydir)
{
  static const uint16_t algs[]
      = { DARTS_SIG_ECDSA_P256, DARTS_SIG_MLDSA44, DARTS_SIG_MLDSA65,
          DARTS_SIG_MLDSA87, DARTS_SIG_ECDSA_P384 };

  for (size_t i = 0; i < sizeof (algs) / sizeof (algs[0]); i++)
    {
      darts_key_t *k = darts_key_new (algs[i]);
      char path[512];

      if (k == NULL)
        {
          return -1;
        }
      if (darts_key_generate (k) != 0)
        {
          darts_key_free (k);
          return -1;
        }
      snprintf (path, sizeof (path), "%s/darts-%u.key", keydir,
                (unsigned)algs[i]);
      if (darts_key_save (k, path) != 0)
        {
          fprintf (stderr, "genzone: cannot write %s\n", path);
          darts_key_free (k);
          return -1;
        }
      fprintf (stderr, "genzone: %s -> %s\n", darts_sig_name (algs[i]), path);
      darts_key_free (k);
    }
  return 0;
}

static enum attack
parse_attack (const char *s)
{
  for (size_t i = 0; i < sizeof (attacks) / sizeof (attacks[0]); i++)
    {
      if (strcmp (attacks[i].name, s) == 0)
        {
          return attacks[i].val;
        }
    }
  return ATT_NONE;
}

static void
usage (void)
{
  fprintf (stderr,
           "usage:\n"
           "  genzone --keygen --keydir DIR\n"
           "  genzone --profiles FILE --keydir DIR --origin NAME "
           "[options]\n"
           "\n"
           "options:\n"
           "  --out FILE          zone file (default stdout)\n"
           "  --anchor-dir DIR    write anchor binding blobs here\n"
           "  --cert-key FILE     certificate key, DER "
           "(openssl ec -outform DER)\n"
           "  --ttl N             record TTL (default 300)\n"
           "  --count N           replicate the first profile row into N\n"
           "                      endpoints on consecutive ports\n"
           "  --service-address A apex A record: where clients connect\n"
           "                      (default 127.0.0.1)\n"
           "  --ns-address A      ns A record: the authoritative server\n"
           "                      (default 127.0.0.1)\n"
           "  --window N          validity window in seconds "
           "(default 604800)\n"
           "  --attack CASE       emit a rogue-resolver variant zone\n"
           "  --dump-msg          hexdump every signed message to stderr\n"
           "\n"
           "attack cases:\n");
  for (size_t i = 0; i < sizeof (attacks) / sizeof (attacks[0]); i++)
    {
      fprintf (stderr, "  %-18s %s\n", attacks[i].name, attacks[i].desc);
    }
}

/**
 * @brief
 *     Generate DARTS signing keys, or generate a signed zone and its anchor
 *     binding blobs.  With --keygen, one key per algorithm is written to
 *     --keydir.  Otherwise the profile table is read, one SVCB record with a
 *     signed secprofile is emitted per endpoint, each record is verified
 *     against its key before it is emitted, and with --anchor-dir one anchor
 *     file per endpoint is written (not for attack variants).
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --keygen; --profiles FILE; --keydir DIR (default ".");
 *     --origin NAME; --out FILE (default stdout); --anchor-dir DIR;
 *     --cert-key FILE (DER certificate key, required with --anchor-dir);
 *     --ttl N (default 300); --count N (replicate the first row into N
 *     endpoints on consecutive ports); --service-address A and --ns-address
 *     A (apex and ns A records, default 127.0.0.1); --window N (validity
 *     window in seconds, at most DARTS_MAX_WINDOW); --attack CASE (emit a
 *     rogue-resolver variant zone); --dump-msg (hexdump every signed message).
 * @return
 *     0 on success, 1 on a usage error or any failure.
 */
int
main (int argc, char **argv)
{
  const char *profiles = NULL, *keydir = ".", *origin = NULL;
  const char *outpath = NULL, *anchordir = NULL, *certkeypath = NULL;
  const char *attackname = NULL;
  const char *svcaddr = "127.0.0.1", *nsaddr = "127.0.0.1";
  bool keygen = false;
  long ttl = 300, window = DARTS_MAX_WINDOW;
  enum attack att = ATT_NONE;
  row_t *rows = NULL;
  int nrows;
  long count = 0;
  FILE *out = stdout;
  darts_key_t *certkey = NULL;
  uint64_t now, nb, na;
  int rc = 1;

  for (int i = 1; i < argc; i++)
    {
      /**
       * @brief
       *     Store the value of option name in var and go to the next
       *     argument.
       */
#define ARG(name, var)                                                         \
  if (strcmp (argv[i], name) == 0 && i + 1 < argc)                             \
    {                                                                          \
      var = argv[++i];                                                         \
      continue;                                                                \
    }
      if (strcmp (argv[i], "--keygen") == 0)
        {
          keygen = true;
          continue;
        }
      if (strcmp (argv[i], "--dump-msg") == 0)
        {
          dump_msg = true;
          continue;
        }
      if (strcmp (argv[i], "--ttl") == 0 && i + 1 < argc)
        {
          ttl = atol (argv[++i]);
          continue;
        }
      if (strcmp (argv[i], "--window") == 0 && i + 1 < argc)
        {
          window = atol (argv[++i]);
          continue;
        }
      if (strcmp (argv[i], "--count") == 0 && i + 1 < argc)
        {
          count = atol (argv[++i]);
          continue;
        }
      ARG ("--profiles", profiles)
      ARG ("--keydir", keydir)
      ARG ("--origin", origin)
      ARG ("--out", outpath)
      ARG ("--anchor-dir", anchordir)
      ARG ("--cert-key", certkeypath)
      ARG ("--attack", attackname)
      ARG ("--service-address", svcaddr)
      ARG ("--ns-address", nsaddr)
      usage ();
      return 1;
#undef ARG
    }

  if (keygen)
    {
      return do_keygen (keydir) == 0 ? 0 : 1;
    }
  if (profiles == NULL || origin == NULL)
    {
      usage ();
      return 1;
    }
  if (attackname != NULL)
    {
      att = parse_attack (attackname);
      if (att == ATT_NONE)
        {
          fprintf (stderr, "genzone: unknown attack '%s'\n", attackname);
          usage ();
          return 1;
        }
    }

  // The window bounds how long a rogue resolver can replay an old, validly
  // signed low-security profile; a valid signature does not imply freshness.
  if (window <= 0 || window > DARTS_MAX_WINDOW)
    {
      fprintf (stderr,
               "genzone: refusing a %ld second validity window; "
               "the maximum is %d (7 days)\n",
               window, DARTS_MAX_WINDOW);
      return 1;
    }

  // on the heap: MAX_ROWS rows take about 1.4 MB
  rows = calloc (MAX_ROWS, sizeof (*rows));
  if (rows == NULL)
    {
      fprintf (stderr, "genzone: out of memory\n");
      return 1;
    }

  nrows = load_profiles (profiles, rows, MAX_ROWS);
  if (nrows <= 0)
    {
      goto done;
    }

  // Zone scaling: replicate the first row on consecutive ports, so the zone
  // grows only in the number of signed profiles.  One row per zone keeps
  // bytes per endpoint from averaging over several algorithms.
  if (count > 0)
    {
      row_t template;

      if (count > MAX_ROWS)
        {
          fprintf (stderr,
                   "genzone: --count %ld exceeds the %d row "
                   "maximum\n",
                   count, MAX_ROWS);
          goto done;
        }
      if (nrows > 1)
        {
          fprintf (stderr,
                   "genzone: --count uses the first profile row; "
                   "ignoring the other %d\n",
                   nrows - 1);
        }
      template = rows[0];
      if (template.port + count - 1 > 65535)
        {
          fprintf (stderr, "genzone: --count runs past port "
                           "65535\n");
          goto done;
        }
      for (long i = 0; i < count; i++)
        {
          rows[i] = template;
          rows[i].port = template.port + (int)i;
        }
      nrows = (int)count;
    }

  if (certkeypath != NULL)
    {
      certkey = darts_key_load_cert_der (certkeypath);
      if (certkey == NULL)
        {
          goto done;
        }
    }
  else if (anchordir != NULL)
    {
      fprintf (stderr, "genzone: --anchor-dir needs --cert-key "
                       "(the blob is signed with the certificate key)\n");
      goto done;
    }

  if (outpath != NULL)
    {
      out = fopen (outpath, "w");
      if (out == NULL)
        {
          fprintf (stderr, "genzone: cannot write %s: %s\n", outpath,
                   strerror (errno));
          goto done;
        }
    }

  now = (uint64_t)time (NULL);
  nb = now - 300;             // small backdate for client clock skew
  na = nb + (uint64_t)window; // the span never exceeds DARTS_MAX_WINDOW

  fprintf (out, "$ORIGIN %s.\n", origin);
  fprintf (out, "$TTL %ld\n", ttl);
  fprintf (out,
           "@              IN  SOA   ns.%s. hostmaster.%s. (\n"
           "                         %lu 3600 900 604800 300 )\n",
           origin, origin, (unsigned long)now);
  fprintf (out, "               IN  NS    ns.%s.\n", origin);
  // SVCB TargetNames default to the origin, so clients and first contact need
  // this apex address.  It is separate from ns because the service and the
  // authoritative server may run on different hosts.
  fprintf (out, "               IN  A     %s\n", svcaddr);
  fprintf (out, "ns             IN  A     %s\n", nsaddr);
  if (att != ATT_NONE)
    {
      fprintf (out, "; rogue-resolver variant: %s\n", attackname);
    }

  for (int i = 0; i < nrows; i++)
    {
      row_t *r = &rows[i];
      char owner[MAX_NAME], signed_owner[MAX_NAME], label[MAX_NAME];
      char keypath[512];
      darts_key_t *dk;
      darts_prefix_t p;
      uint8_t msg[1024], value[8192], *sig;
      size_t msglen = 0, siglen = 0;
      size_t want = darts_sig_len ((uint16_t)r->sig_alg);
      char *enc;

      owner_name (owner, sizeof (owner), r, origin);
      snprintf (label, sizeof (label), "_%d._%s", r->port, r->proto);

      // Owner name in the signed message.  The replay cases sign for another
      // endpoint, so the signature is valid but bound to a different name.
      snprintf (signed_owner, sizeof (signed_owner), "%s", owner);
      if (att == ATT_REPLAY_ENDPOINT)
        {
          snprintf (signed_owner, sizeof (signed_owner), "_%d._%s.%s",
                    r->port + 1000, r->proto, origin);
        }
      else if (att == ATT_REPLAY_TRANSPORT)
        {
          snprintf (signed_owner, sizeof (signed_owner), "_%d._%s.%s", r->port,
                    strcmp (r->proto, "tcp") == 0 ? "udp" : "tcp", origin);
        }

      if (att == ATT_ABSENT)
        {
          // well-formed SVCB without secprofile: safe degradation
          fprintf (out, "%-14s %ld IN  SVCB  1 %s.", label, ttl,
                   r->target[0] != '\0' ? r->target : origin);
          if (r->alpn[0] != '\0')
            {
              fprintf (out, " alpn=\"%s\"", r->alpn);
            }
          fputc ('\n', out);
          continue;
        }

      snprintf (keypath, sizeof (keypath), "%s/darts-%d.key", keydir,
                r->sig_alg);
      dk = darts_key_load (keypath);
      if (dk == NULL)
        {
          fprintf (stderr, "genzone: no key for %s; run --keygen first\n",
                   darts_sig_name ((uint16_t)r->sig_alg));
          goto done;
        }

      memset (&p, 0, sizeof (p));
      p.version = (att == ATT_BADVERSION) ? 2 : DARTS_VERSION;
      p.integrity = (uint8_t)r->integrity;
      p.confidentiality = (uint8_t)r->confidentiality;
      p.kex = (uint8_t)r->kex;
      // Row defaults first, so that each attack case below only states what
      // it changes.
      p.protocol = (uint16_t)r->protocol;
      p.cipher_suite = (uint16_t)r->cipher_suite;
      p.group = (uint16_t)r->group;

      // The protocol is signed like every other field, so a resolver that
      // rewrites it to steer the client onto another stack fails verification.
      if (att == ATT_LIEDLEVEL)
        {
          // CCM_8 has an 8-octet tag (integrity=1), so claiming 2 overstates
          // the suite under a valid signature.  The floor and readback checks
          // both pass, so the client must reject the claim itself.
          p.cipher_suite = 0x1305;
          p.integrity = DARTS_INTEG_STANDARD;
          p.confidentiality = DARTS_CONF_128;
        }
      else if (att == ATT_UNPINNED)
        {
          // A floor with the suite left to the client: the sentinel path
          // still enforces the floor.
          p.cipher_suite = DARTS_SUITE_ANY;
          p.group = DARTS_GROUP_ANY;
        }
      else if (att == ATT_PROTONONE)
        {
          // A well-formed plaintext declaration: the client refuses it as
          // outside the speakable set, not as a malformed record.
          p.protocol = DARTS_PROTO_NONE;
          p.integrity = DARTS_INTEG_NONE;
          p.confidentiality = DARTS_CONF_NONE;
          p.kex = DARTS_KEX_NONE;
          p.cipher_suite = 0;
          p.group = 0;
        }
      else if (att == ATT_ZEROVEC)
        {
          // TLS_NULL_WITH_NULL_NULL grades as the zero vector, so the record
          // is well formed.  It is unpinned, so the floor check refuses it.
          p.integrity = DARTS_INTEG_NONE;
          p.confidentiality = DARTS_CONF_NONE;
          p.kex = DARTS_KEX_NONE;
          p.cipher_suite = DARTS_SUITE_ANY;
          p.group = DARTS_GROUP_ANY;
        }
      else if (att == ATT_BADPROTO)
        {
          p.protocol = DARTS_PROTO_QUIC1;
        }
      else if (att == ATT_CROSSPROTO)
        {
          // A protocol the build speaks, but not over this endpoint's
          // transport: the speakable set depends on the transport.
          p.protocol = ((uint16_t)r->protocol == DARTS_PROTO_TLS13)
                           ? DARTS_PROTO_DTLS13
                           : DARTS_PROTO_TLS13;
        }
      p.sig_alg = (uint16_t)r->sig_alg;
      p.not_before = nb;
      p.not_after = na;

      if (att == ATT_EXPIRED)
        {
          p.not_before = now - 2 * (uint64_t)window;
          p.not_after = now - (uint64_t)window;
        }
      else if (att == ATT_FUTURE)
        {
          p.not_before = now + (uint64_t)window;
          p.not_after = now + 2 * (uint64_t)window;
        }

      if (darts_profile_msg (signed_owner, &p, msg, sizeof (msg), &msglen) != 0)
        {
          fprintf (stderr, "genzone: cannot build message for %s\n", owner);
          darts_key_free (dk);
          goto done;
        }
      if (dump_msg)
        {
          char t[MAX_NAME + 64];
          snprintf (t, sizeof (t), "signed message for %s", signed_owner);
          hexdump (t, msg, msglen);
        }

      sig = malloc (want);
      if (sig == NULL || darts_sign (dk, msg, msglen, sig, want, &siglen) != 0)
        {
          fprintf (stderr, "genzone: signing failed for %s\n", owner);
          free (sig);
          darts_key_free (dk);
          goto done;
        }

      // A record that fails against the key that just signed it means the tool
      // is broken, which would otherwise show only as clients rejecting it.
      if (darts_verify (dk, msg, msglen, sig, siglen) != 0)
        {
          fprintf (stderr,
                   "genzone: self-check failed for %s -- refusing "
                   "to emit\n",
                   owner);
          free (sig);
          darts_key_free (dk);
          goto done;
        }

      if (att == ATT_FORGE)
        {
          sig[siglen / 2] ^= 0x40;
        }

      // SvcParamValue: prefix, then signature
      darts_prefix_pack (&p, value);
      if (att == ATT_DOWNGRADE)
        {
          // Rewritten after signing, so the signature is stale.  Zeroing
          // every dimension is the strongest downgrade.
          value[3] = DARTS_INTEG_NONE;
          value[4] = DARTS_CONF_NONE;
          value[5] = DARTS_KEX_NONE;
        }
      memcpy (value + DARTS_PREFIX_LEN, sig, siglen);

      enc = b64 (value, DARTS_PREFIX_LEN + siglen);
      if (enc == NULL)
        {
          fprintf (stderr, "genzone: base64 failed for %s\n", owner);
          free (sig);
          darts_key_free (dk);
          goto done;
        }

      fprintf (out, "%-14s %ld IN  SVCB  1 %s.", label, ttl,
               r->target[0] != '\0' ? r->target : origin);
      if (r->alpn[0] != '\0')
        {
          fprintf (out, " alpn=\"%s\"", r->alpn);
        }
      fprintf (out, " secprofile=%s\n", enc);

      fprintf (stderr,
               "genzone: %-28s %-10s i=%d c=%d k=%d value=%zu "
               "octets\n",
               owner, darts_sig_name ((uint16_t)r->sig_alg), r->integrity,
               r->confidentiality, r->kex, DARTS_PREFIX_LEN + siglen);

      if (anchordir != NULL && att == ATT_NONE)
        {
          darts_key_t *ck = cert_key_for (r->cert, certkey, certkeypath);

          if (ck == NULL
              || write_anchor (anchordir, owner, dk, ck, nb, na,
                               (uint16_t)r->sig_alg)
                     != 0)
            {
              free (enc);
              free (sig);
              darts_key_free (dk);
              goto done;
            }
        }

      free (enc);
      free (sig);
      darts_key_free (dk);
    }

  rc = 0;

done:
  if (out != stdout && out != NULL)
    {
      fclose (out);
    }
  darts_key_free (certkey);
  cert_cache_free ();
  free (rows);
  return rc;
}
