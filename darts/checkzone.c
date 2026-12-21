/**
 * @file
 *
 * @brief
 *     Independent verifier that reports, for every secprofile record in a
 *     generated zone file, whether the signature and the validity window hold.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/wolfcrypt/coding.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "darts_sign.h"
#include "darts_wire.h"

/**
 * @brief
 *     Clock skew allowance in seconds, matching the client's DARTS_SKEW.
 */
#define SKEW 300

/**
 * @brief
 *     Counts of records checked, accepted and rejected, for the summary line.
 */
static int records = 0, accepted = 0, rejected = 0;

/**
 * @brief
 *     Check one secprofile value and print a line with the owner name, the
 *     parsed prefix and the verdict.  The checks are, in order: prefix
 *     parsing, version, signature length, availability of the DARTS key for
 *     the algorithm, signature verification and the validity window.  The
 *     record, accepted and rejected counters are updated; an unknown version
 *     and errors count as rejected.
 *
 * @param owner
 *     Fully qualified owner name of the record.
 * @param value
 *     Decoded secprofile value: prefix followed by the signature.
 * @param valuelen
 *     Length of value in octets.
 * @param keydir
 *     Directory holding darts-<alg>.key for each signature algorithm.
 * @param now
 *     Current time in seconds since the epoch.
 */
static void
check_record (const char *owner, const uint8_t *value, size_t valuelen,
              const char *keydir, uint64_t now);

static void
check_record (const char *owner, const uint8_t *value, size_t valuelen,
              const char *keydir, uint64_t now)
{
  darts_prefix_t p;
  darts_key_t *k;
  char keypath[512];
  uint8_t msg[1024];
  size_t msglen = 0;
  size_t want;
  int v;
  const char *verdict = NULL;

  records++;
  printf ("%-28s ", owner);

  if (valuelen < DARTS_PREFIX_LEN
      || darts_prefix_unpack (value, valuelen, &p) != 0)
    {
      printf ("REJECT  malformed (%zu octets)\n", valuelen);
      rejected++;
      return;
    }

  printf ("v%-2u %-10s %-7s i=%u c=%u k=%u ", p.version,
          darts_sig_name (p.sig_alg), darts_proto_name (p.protocol),
          p.integrity, p.confidentiality, p.kex);

  // the client ignores an unknown version and falls back to full TLS
  if (p.version != DARTS_VERSION)
    {
      printf ("IGNORE  unknown version -> full TLS fallback\n");
      rejected++;
      return;
    }

  want = darts_sig_len (p.sig_alg);
  if (want == 0 || valuelen != DARTS_PREFIX_LEN + want)
    {
      printf ("REJECT  signature length %zu, expected %zu\n",
              valuelen - DARTS_PREFIX_LEN, want);
      rejected++;
      return;
    }

  snprintf (keypath, sizeof (keypath), "%s/darts-%u.key", keydir, p.sig_alg);
  k = darts_key_load (keypath);
  if (k == NULL)
    {
      printf ("ERROR   no key %s\n", keypath);
      rejected++;
      return;
    }

  if (darts_profile_msg (owner, &p, msg, sizeof (msg), &msglen) != 0)
    {
      printf ("ERROR   cannot rebuild message\n");
      darts_key_free (k);
      rejected++;
      return;
    }

  v = darts_verify (k, msg, msglen, value + DARTS_PREFIX_LEN, want);
  darts_key_free (k);

  if (v < 0)
    {
      printf ("ERROR   verification could not run\n");
      rejected++;
      return;
    }
  if (v != 0)
    {
      printf ("REJECT  bad signature for this owner name\n");
      rejected++;
      return;
    }

  // signature is good; now the window
  if (now + SKEW < p.not_before)
    {
      verdict = "REJECT  not yet valid";
    }
  else if (now > p.not_after + SKEW)
    {
      verdict = "REJECT  expired";
    }

  if (verdict != NULL)
    {
      printf ("%s (window %llu..%llu, now %llu)\n", verdict,
              (unsigned long long)p.not_before, (unsigned long long)p.not_after,
              (unsigned long long)now);
      rejected++;
      return;
    }

  printf ("ACCEPT  signature ok, in window\n");
  accepted++;
}

/**
 * @brief
 *     Read a zone file, check the secprofile value of every SVCB and HTTPS
 *     line, print one verdict line per record and a summary.  A record
 *     without secprofile is reported as a fallback to full TLS and counted
 *     as rejected.  The owner name is the first field of the line joined
 *     with the origin.
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --zone FILE (required), --origin NAME (required) and
 *     --keydir DIR with the DARTS keys (default: current directory).
 * @return
 *     0 after checking the zone, also when records were rejected; 1 on a
 *     usage error, an unreadable zone file or a zone without SVCB records.
 */
int
main (int argc, char **argv)
{
  const char *zonepath = NULL, *keydir = ".", *origin = NULL;
  FILE *f;
  char line[16384];
  uint64_t now = (uint64_t)time (NULL);
  bool saw_svcb = false;

  for (int i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--zone") == 0 && i + 1 < argc)
        {
          zonepath = argv[++i];
        }
      else if (strcmp (argv[i], "--keydir") == 0 && i + 1 < argc)
        {
          keydir = argv[++i];
        }
      else if (strcmp (argv[i], "--origin") == 0 && i + 1 < argc)
        {
          origin = argv[++i];
        }
      else
        {
          fprintf (stderr, "usage: checkzone --zone FILE --origin NAME "
                           "[--keydir DIR]\n");
          return 1;
        }
    }
  if (zonepath == NULL || origin == NULL)
    {
      fprintf (stderr, "usage: checkzone --zone FILE --origin NAME "
                       "[--keydir DIR]\n");
      return 1;
    }

  f = fopen (zonepath, "r");
  if (f == NULL)
    {
      fprintf (stderr, "checkzone: cannot open %s\n", zonepath);
      return 1;
    }

  while (fgets (line, sizeof (line), f) != NULL)
    {
      char *sp, *end, owner[512], label[256];
      uint8_t *value;
      word32 valuelen;
      size_t b64len;
      int n;

      if (strstr (line, " SVCB ") == NULL && strstr (line, " HTTPS ") == NULL)
        {
          continue;
        }
      saw_svcb = true;

      if (sscanf (line, "%255s", label) != 1)
        {
          continue;
        }
      snprintf (owner, sizeof (owner), "%s.%s", label, origin);

      sp = strstr (line, "secprofile=");
      if (sp == NULL)
        {
          printf ("%-28s -- no secprofile -> full TLS fallback\n", owner);
          records++;
          rejected++;
          continue;
        }
      sp += strlen ("secprofile=");
      end = strpbrk (sp, " \t\r\n");
      b64len = (end != NULL) ? (size_t)(end - sp) : strlen (sp);

      valuelen = (word32)b64len;
      value = malloc (b64len + 1);
      if (value == NULL)
        {
          break;
        }
      n = Base64_Decode ((const byte *)sp, (word32)b64len, value, &valuelen);
      if (n != 0)
        {
          printf ("%-28s REJECT  base64 decode failed\n", owner);
          records++;
          rejected++;
          free (value);
          continue;
        }

      check_record (owner, value, valuelen, keydir, now);
      free (value);
    }
  fclose (f);

  if (!saw_svcb)
    {
      fprintf (stderr, "checkzone: no SVCB records found in %s\n", zonepath);
      return 1;
    }

  printf ("\n%d records: %d accept, %d reject\n", records, accepted, rejected);
  return 0;
}
