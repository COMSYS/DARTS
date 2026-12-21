/**
 * @file
 *
 * @brief
 *     Command line that reports the client's verdict for one endpoint, using
 *     the same darts_decide() as the measurement client.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "darts_decide.h"
#include "darts_tls.h"
#include "darts_wire.h"

/**
 * @brief
 *     Print the command-line synopsis and option descriptions to stderr and
 *     exit with DARTS_ERROR.
 */
static void
usage (void);

static void
usage (void)
{
  fprintf (
      stderr,
      "usage: dartsc --name NAME --svcport PORT --proto tcp|udp\n"
      "              [--server IP] [--port N]\n"
      "              [--anchor-file FILE | --anchor-dir DIR]\n"
      "              [--anchor-fetch [--ca FILE] [--service-ip IP]\n"
      "                              [--service-port N]]\n"
      "              [--cache-dir DIR] [--cert-key FILE]\n"
      "              [--min-integrity N] [--min-conf N] [--min-kex N]\n"
      "              [--allow-plaintext]\n"
      "              [--no-dnssec] [--dump-msg]\n"
      "\n"
      "  --server IP      resolver address (default 127.0.0.1)\n"
      "  --port N         resolver port (default 5301)\n"
      "  --anchor-fetch   permit first contact over TLS\n"
      "  --ca FILE        trust anchor for first contact "
      "(default pki/ca.cert.pem)\n"
      "  --cache-dir DIR  anchor cache (default out/anchor-cache)\n"
      "  --cert-key FILE  certificate SPKI DER, for pre-provisioned\n"
      "                   anchors (default pki/server.pub.der)\n"
      "  --min-integrity N  refuse a profile below this integrity level\n"
      "  --min-conf N       refuse a profile below this confidentiality level\n"
      "  --min-kex N        refuse a profile below this key-exchange level\n"
      "  --allow-plaintext  also speak \"no security protocol\", which is\n"
      "                   otherwise not in the speakable set\n");
  exit (DARTS_ERROR);
}

/**
 * @brief
 *     Run darts_decide() for _<svcport>._<proto>.<name> and print one line
 *     with the owner name, the parsed profile if any, and the verdict with
 *     its reason.  The speakable protocol set is the one binding that matches
 *     --proto, plus "no security protocol" with --allow-plaintext.
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --name NAME, --svcport PORT and --proto tcp|udp name the
 *     endpoint; --server IP and --port N the resolver; --anchor-file FILE,
 *     --anchor-dir DIR or --anchor-fetch (with --ca FILE, --service-ip IP,
 *     --service-port N) the anchor source; --cache-dir DIR the anchor
 *     cache; --cert-key FILE the certificate SPKI; --min-integrity N,
 *     --min-conf N and --min-kex N the floors; --allow-plaintext,
 *     --no-dnssec and --dump-msg as described in the usage text.
 * @return
 *     The verdict: 0 ACCEPT, 1 ERROR, 2 REJECT, 3 FALLBACK.  Usage errors
 *     exit with 1.
 */
int
main (int argc, char **argv)
{
  darts_decide_cfg_t cfg;
  darts_decision_t d;
  const char *name = NULL, *proto = "tcp";
  int svcport = 0;
  bool plaintext = false;

  darts_decide_defaults (&cfg);

  /**
   * @brief
   *     Match option flag and store its argument in var.
   */
#define ARG(flag, var)                                                         \
  else if (strcmp (argv[i], flag) == 0 && i + 1 < argc)                        \
  {                                                                            \
    (var) = argv[++i];                                                         \
  }

  for (int i = 1; i < argc; i++)
    {
      if (0)
        {
        }
      ARG ("--server", cfg.resolver_ip)
      ARG ("--name", name)
      ARG ("--proto", proto)
      ARG ("--anchor-file", cfg.anchorfile)
      ARG ("--anchor-dir", cfg.anchordir)
      ARG ("--cache-dir", cfg.cachedir)
      ARG ("--ca", cfg.ca)
      ARG ("--service-ip", cfg.service_ip)
      ARG ("--cert-key", cfg.certkey)
      else if (strcmp (argv[i], "--port") == 0 && i + 1 < argc)
      {
        cfg.resolver_port = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--service-port") == 0 && i + 1 < argc)
      {
        cfg.service_port = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--svcport") == 0 && i + 1 < argc)
      {
        svcport = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--min-integrity") == 0 && i + 1 < argc)
      {
        cfg.min_integrity = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--min-conf") == 0 && i + 1 < argc)
      {
        cfg.min_confidentiality = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--min-kex") == 0 && i + 1 < argc)
      {
        cfg.min_kex = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--allow-plaintext") == 0)
      {
        plaintext = true;
      }
      else if (strcmp (argv[i], "--anchor-fetch") == 0)
      {
        cfg.fetch = true;
      }
      else if (strcmp (argv[i], "--no-dnssec") == 0)
      {
        cfg.want_dnssec = false;
      }
      else if (strcmp (argv[i], "--dump-msg") == 0)
      {
        cfg.dump_msg = true;
      }
      else
      {
        usage ();
      }
    }
#undef ARG

  if (name == NULL || svcport <= 0
      || (strcmp (proto, "tcp") != 0 && strcmp (proto, "udp") != 0))
    {
      usage ();
    }
  if (cfg.anchorfile == NULL && cfg.anchordir == NULL && !cfg.fetch)
    {
      fprintf (stderr, "dartsc: need --anchor-file, --anchor-dir or "
                       "--anchor-fetch\n");
      usage ();
    }

  // The transport fixes the speakable protocol; a record for any other
  // protocol falls back.
  cfg.protocols = DARTS_PROTO_BIT (darts_tls_protocol (
      (strcmp (proto, "udp") == 0) ? DARTS_UDP : DARTS_TCP));
  // Plaintext is a protocol like the others and is not in the default set, so
  // a plaintext profile falls back unless --allow-plaintext is given.
  if (plaintext)
    {
      cfg.protocols |= DARTS_PROTO_BIT (DARTS_PROTO_NONE);
    }

  darts_decide (&cfg, name, svcport, proto, &d);

  printf ("%-28s ", d.owner);
  if (d.have_profile)
    {
      printf ("v%-2u %-10s i=%u c=%u k=%u ", d.profile.version,
              darts_sig_name (d.profile.sig_alg), d.profile.integrity,
              d.profile.confidentiality, d.profile.kex);
    }
  printf ("%s\n", d.reason);

  return d.verdict;
}
