/**
 * @file
 *
 * @brief
 *     Measurement client: one sample resolves and verifies the profile with
 *     darts_decide(), connects under it, downloads a payload and times each
 *     stage.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/ssl.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "darts_decide.h"
#include "darts_marker.h"
#include "darts_metrics.h"
#include "darts_resolve.h"
#include "darts_suite.h"
#include "darts_tls.h"
#include "darts_wire.h"

/**
 * @brief
 *     Exit statuses of the client.
 */
#define EXIT_OK 0      /**< The sample succeeded. */
#define EXIT_FAILED 1  /**< Measurement or setup failure. */
#define EXIT_REFUSED 2 /**< The profile refused; not a measurement failure. */

/**
 * @brief
 *     Measured values of one sample, written as one CSV row; times are in
 *     nanoseconds.  cpu_ns is the energy proxy, and the Pi measures energy
 *     with an external meter.  The baseline reports its address lookup as
 *     dns_ns and leaves addr_ns and addr_wait_ns zero.  The hs_* fields come
 *     from wolfSSL's I/O callbacks and stay zero without TLS or DTLS.
 */
typedef struct
{
  uint64_t dns_ns;        /**< DNS time of the profile or address query. */
  uint64_t anchor_ns;     /**< Anchor load or fetch time. */
  uint64_t verify_ns;     /**< Signature verification time. */
  uint64_t verify_cpu_ns; /**< CPU time of the verification. */
  uint64_t connect_ns;    /**< Socket connect time. */
  uint64_t handshake_ns;  /**< TLS or DTLS handshake time. */
  uint64_t ttfb_ns;       /**< Request to first payload octet. */
  uint64_t download_ns;   /**< Request to last payload octet. */
  uint64_t total_ns;      /**< Whole sample. */

  size_t dns_bytes;        /**< DNS answer size in octets. */
  int dns_tcp;             /**< Nonzero if the answer came over TCP. */
  int dns_ad;              /**< AD bit of the DNS answer. */
  size_t bytes;            /**< Payload octets received. */
  uint16_t protocol;       /**< Security protocol from the profile. */
  uint16_t suite;          /**< Cipher suite from the profile. */
  uint16_t group;          /**< Supported group from the profile. */
  uint16_t negotiated;     /**< Negotiated cipher suite. */
  uint16_t sig_alg;        /**< Signature algorithm of the profile. */
  uint8_t integrity;       /**< Integrity level from the profile. */
  uint8_t confidentiality; /**< Confidentiality level from the profile. */
  uint8_t kex;             /**< Key exchange level from the profile. */
  int retransmits;         /**< Handshake retransmissions, DTLS only. */
  int keyshare;            /**< Nonzero if the profile's share was pre-sent. */

  uint64_t cpu_ns; /**< Process CPU time of the whole sample. */

  uint64_t addr_ns;      /**< Duration of the parallel address lookup. */
  uint64_t addr_wait_ns; /**< Wait for the lookup after darts_decide(). */

  uint64_t hs_bytes_out; /**< Handshake octets sent. */
  uint64_t hs_bytes_in;  /**< Handshake octets received. */
  int hs_flights;        /**< Handshake flights. */
  int hs_dgrams_out;     /**< Handshake datagrams sent. */
  int hs_dgrams_in;      /**< Handshake datagrams received. */
} sample_t;

/**
 * @brief
 *     Print the command-line synopsis and option help to stderr and exit with
 *     EXIT_FAILED.
 */
static void
usage (void);

/**
 * @brief
 *     Append one sample as a CSV row to a file, writing csv_header first when
 *     the file does not exist yet.
 *
 * @param path
 *     CSV file to append to.
 * @param label
 *     Free-form label from --label.
 * @param mode
 *     "baseline" or "darts".
 * @param owner
 *     SVCB owner name of the service, "_port._proto.name".
 * @param payload
 *     Requested payload size in octets.
 * @param verdict
 *     Outcome of the sample, such as "OK", "REJECT" or "HANDSHAKE-FAILED".
 * @param anchor_state
 *     Anchor state reported by darts_decide(), or "n/a" for the baseline.
 * @param s
 *     Measured values of the sample.
 */
static void
csv_write (const char *path, const char *label, const char *mode,
           const char *owner, size_t payload, const char *verdict,
           const char *anchor_state, const sample_t *s);

/**
 * @brief
 *     Request a payload over an established TLS or DTLS connection and read
 *     it back, recording the byte count, the time to first byte and the
 *     download time in the sample.  The request is a 4-octet big-endian
 *     length, so the octets on the wire are exactly accounted for; a
 *     text-based request would put a parser in the measurement path.
 *
 * @param ssl
 *     Established connection.
 * @param payload
 *     Number of octets to request.
 * @param s
 *     Sample that receives bytes, ttfb_ns and download_ns.
 * @return
 *     0 if the whole payload arrived, -1 otherwise.
 */
static int
download (WOLFSSL *ssl, size_t payload, sample_t *s);

/**
 * @brief
 *     Perform the same exchange as download() with no security protocol
 *     under it.  It has the same shape as download() because the plaintext
 *     configuration is subtracted from the others: if the two differed in how
 *     they framed the request or sized their reads, the difference between
 *     the rows would not be the time of the record layer alone.  It serves
 *     both socket types unchanged.  On a connected datagram socket each
 *     read() returns one datagram, and the server sends the payload in
 *     datagrams of DTLS_CHUNK application octets, as on the DTLS path; a
 *     datagram that never arrives ends the loop at the receive timeout and
 *     leaves the byte count short, which is reported like any other short
 *     transfer.
 *
 * @param fd
 *     Connected TCP or UDP socket.
 * @param payload
 *     Number of octets to request.
 * @param s
 *     Sample that receives bytes, ttfb_ns and download_ns.
 * @return
 *     0 if the whole payload arrived, -1 otherwise.
 */
static int
download_plain (int fd, size_t payload, sample_t *s);

/**
 * @brief
 *     Send a one-octet request on the plaintext connection before the
 *     measured one and wait for its answer.  connect() returns once the
 *     kernel has completed the TCP handshake, which is before the server has
 *     accepted the socket and started the thread that serves it, so without
 *     this request the first request would include both in the download
 *     window.  A TLS connection completes them during its handshake, and the
 *     warm-up keeps download_ns comparable between the two.  Over UDP there
 *     is no accept and no thread, but the client sends the request as well,
 *     so both plaintext configurations follow one procedure; it also confirms
 *     that the server answers before the timed window opens.
 *
 * @param fd
 *     Connected TCP or UDP socket.
 * @return
 *     0 on success, -1 if the request cannot be sent or gets no answer.
 */
static int
warmup_plain (int fd);

static void
usage (void)
{
  fprintf (stderr,
           "usage: darts_client --name NAME --svcport PORT "
           "[--proto tcp|udp]\n"
           "                    [--baseline] [--allow-plaintext] "
           "[--payload N]\n"
           "                    [--server IP] [--port N] [--service-ip IP]\n"
           "                    [--anchor-file F | --anchor-dir D | "
           "--anchor-fetch]\n"
           "                    [--cache-dir D] [--ca F] [--cert-key F]\n"
           "                    [--min-integrity N] [--min-conf N] "
           "[--min-kex N]\n"
           "                    [--csv FILE] "
           "[--label TEXT]\n"
           "                    [--repeat N] [--quiet]\n"
           "                    [--offer-any] [--force-suite 0xNNNN]\n"
           "                    [--marker-cmd CMD]\n"
           "                    [--no-keyshare]\n"
           "\n"
           "  --baseline    standard TLS 1.3 with no profile, for the "
           "paired arm\n"
           "  --payload N   octets to download (default 4096)\n"
           "  --no-keyshare do not pre-send the profile's key share.  "
           "Measured\n"
           "                to change nothing here; see darts_tls.h for "
           "why.\n"
           "  --marker-cmd  run CMD begin/end around the whole --repeat "
           "batch,\n"
           "                to delimit the window for an external energy "
           "rig\n"
           "  --csv FILE    append one row per sample; a header is "
           "written\n"
           "                when the file is created\n"
           "\n"
           "Rogue-table options, which break the profile contract on purpose:\n"
           "  --offer-any       offer the library default suites instead "
           "of the\n"
           "                    profile's, but still check the readback "
           "(row 10)\n"
           "  --force-suite X   offer only X regardless of the profile "
           "(case 11)\n");
  exit (EXIT_FAILED);
}

/**
 * @brief
 *     Header line of the CSV file, naming the columns csv_write() writes.
 */
static const char csv_header[]
    = "label,mode,owner,payload,verdict,anchor_state,"
      "integrity,confidentiality,kex,protocol,suite,group,sig_alg,"
      "negotiated_suite,"
      "dns_ns,dns_bytes,dns_tcp,dns_ad,anchor_ns,verify_ns,verify_cpu_ns,"
      "addr_ns,addr_wait_ns,"
      "connect_ns,handshake_ns,ttfb_ns,download_ns,total_ns,bytes,"
      "retransmits,keyshare,cpu_ns,hs_bytes_out,hs_bytes_in,hs_flights,"
      "hs_dgrams_out,hs_dgrams_in\n";

static void
csv_write (const char *path, const char *label, const char *mode,
           const char *owner, size_t payload, const char *verdict,
           const char *anchor_state, const sample_t *s)
{
  FILE *f;
  bool fresh;

  f = fopen (path, "r");
  fresh = (f == NULL);
  if (f != NULL)
    {
      fclose (f);
    }

  f = fopen (path, "a");
  if (f == NULL)
    {
      fprintf (stderr, "darts_client: cannot append to %s\n", path);
      return;
    }
  if (fresh)
    {
      fputs (csv_header, f);
    }
  fprintf (
      f,
      "%s,%s,%s,%zu,%s,%s,"
      "%u,%u,%u,%u,0x%04x,0x%04x,%u,0x%04x,"
      "%llu,%zu,%d,%d,%llu,%llu,%llu,%llu,%llu,"
      "%llu,%llu,%llu,%llu,%llu,%zu,%d,%d,%llu,%llu,%llu,%d,%d,%d\n",
      label, mode, owner, payload, verdict, anchor_state, s->integrity,
      s->confidentiality, s->kex, s->protocol, s->suite, s->group, s->sig_alg,
      s->negotiated, (unsigned long long)s->dns_ns, s->dns_bytes, s->dns_tcp,
      s->dns_ad, (unsigned long long)s->anchor_ns,
      (unsigned long long)s->verify_ns, (unsigned long long)s->verify_cpu_ns,
      (unsigned long long)s->addr_ns, (unsigned long long)s->addr_wait_ns,
      (unsigned long long)s->connect_ns, (unsigned long long)s->handshake_ns,
      (unsigned long long)s->ttfb_ns, (unsigned long long)s->download_ns,
      (unsigned long long)s->total_ns, s->bytes, s->retransmits, s->keyshare,
      (unsigned long long)s->cpu_ns, (unsigned long long)s->hs_bytes_out,
      (unsigned long long)s->hs_bytes_in, s->hs_flights, s->hs_dgrams_out,
      s->hs_dgrams_in);
  fclose (f);
}

static int
download (WOLFSSL *ssl, size_t payload, sample_t *s)
{
  uint8_t hdr[4];
  uint8_t buf[16384];
  uint64_t t0, tfirst = 0;
  size_t have = 0;

  hdr[0] = (uint8_t)(payload >> 24);
  hdr[1] = (uint8_t)(payload >> 16);
  hdr[2] = (uint8_t)(payload >> 8);
  hdr[3] = (uint8_t)payload;

  t0 = darts_now_ns ();
  if (wolfSSL_write (ssl, hdr, sizeof (hdr)) != (int)sizeof (hdr))
    {
      fprintf (stderr, "darts_client: cannot send the request\n");
      return -1;
    }

  while (have < payload)
    {
      size_t want = payload - have;
      int r;

      if (want > sizeof (buf))
        {
          want = sizeof (buf);
        }
      r = wolfSSL_read (ssl, buf, (int)want);
      if (r <= 0)
        {
          break;
        }
      if (tfirst == 0)
        {
          tfirst = darts_now_ns ();
        }
      have += (size_t)r;
    }

  s->bytes = have;
  s->ttfb_ns = (tfirst != 0) ? tfirst - t0 : 0;
  s->download_ns = darts_now_ns () - t0;

  if (have != payload)
    {
      fprintf (stderr, "darts_client: got %zu of %zu octets\n", have, payload);
      return -1;
    }
  return 0;
}

static int
download_plain (int fd, size_t payload, sample_t *s)
{
  uint8_t hdr[4];
  uint8_t buf[16384];
  uint64_t t0, tfirst = 0;
  size_t have = 0;

  hdr[0] = (uint8_t)(payload >> 24);
  hdr[1] = (uint8_t)(payload >> 16);
  hdr[2] = (uint8_t)(payload >> 8);
  hdr[3] = (uint8_t)payload;

  t0 = darts_now_ns ();
  if (write (fd, hdr, sizeof (hdr)) != (ssize_t)sizeof (hdr))
    {
      fprintf (stderr, "darts_client: cannot send the request\n");
      return -1;
    }

  while (have < payload)
    {
      size_t want = payload - have;
      ssize_t r;

      if (want > sizeof (buf))
        {
          want = sizeof (buf);
        }
      r = read (fd, buf, want);
      if (r <= 0)
        {
          break;
        }
      if (tfirst == 0)
        {
          tfirst = darts_now_ns ();
        }
      have += (size_t)r;
    }

  s->bytes = have;
  s->ttfb_ns = (tfirst != 0) ? tfirst - t0 : 0;
  s->download_ns = darts_now_ns () - t0;

  if (have != payload)
    {
      fprintf (stderr, "darts_client: got %zu of %zu octets\n", have, payload);
      return -1;
    }
  return 0;
}

static int
warmup_plain (int fd)
{
  uint8_t hdr[4] = { 0, 0, 0, 1 };
  uint8_t b;

  if (write (fd, hdr, sizeof (hdr)) != (ssize_t)sizeof (hdr))
    {
      fprintf (stderr, "darts_client: cannot send the warm-up request\n");
      return -1;
    }
  if (read (fd, &b, 1) != 1)
    {
      fprintf (stderr, "darts_client: no answer to the warm-up request\n");
      return -1;
    }
  return 0;
}

/**
 * @brief
 *     Run the measurement client: for each of --repeat samples, resolve and
 *     verify the service's DARTS profile (or, with --baseline, only its
 *     address), connect under the profile, download a payload, and report
 *     the time of every stage on stdout and optionally as a CSV row.
 *
 * @param argc
 *     Number of command-line arguments.
 * @param argv
 *     Command-line arguments: --name NAME and --svcport PORT (required);
 *     --proto tcp|udp; --baseline; --allow-plaintext; --payload N;
 *     --server IP and --port N for the resolver; --service-ip IP and
 *     --service-port N to override the service address; --anchor-file F,
 *     --anchor-dir D or --anchor-fetch (one required without --baseline);
 *     --cache-dir D; --ca F; --cert-key F; --min-integrity N, --min-conf N
 *     and --min-kex N; --no-dnssec; --csv FILE; --label TEXT; --repeat N;
 *     --quiet; --marker-cmd CMD; --no-keyshare; and, for the
 *     rogue-resolver table, --offer-any and --force-suite 0xNNNN.
 * @return
 *     The status of the last sample: EXIT_OK (0) on success, EXIT_REFUSED
 *     (2) when the profile rejected the connection, EXIT_FAILED (1)
 *     otherwise.
 */
int
main (int argc, char **argv)
{
  darts_decide_cfg_t cfg;
  darts_decision_t d;
  darts_tls_timing_t tt;
  sample_t s;
  WOLFSSL_CTX *ctx = NULL;
  WOLFSSL *ssl = NULL;
  const char *name = NULL, *proto = "tcp";
  const char *csv = NULL, *label = "-";
  const char *marker_cmd = NULL;
  const char *verdict = "OK", *mode;
  darts_transport_t tp_label; // the binding the owner name implies
  uint64_t cpu0;
  char ip[64];
  size_t payload = 4096;
  uint64_t t0;
  int svcport = 0, sock = -1, repeat = 1;
  bool baseline = false, quiet = false, offer_any = false;
  bool allow_plaintext = false;
  bool keyshare = true;
  uint16_t force_suite = 0;
  int rc = EXIT_FAILED;

  darts_decide_defaults (&cfg);

  /**
   * @brief
   *     Branch of the option chain that stores the value of option flag in
   *     var.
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
      ARG ("--name", name)
      ARG ("--proto", proto)
      ARG ("--server", cfg.resolver_ip)
      ARG ("--service-ip", cfg.service_ip)
      ARG ("--anchor-file", cfg.anchorfile)
      ARG ("--anchor-dir", cfg.anchordir)
      ARG ("--cache-dir", cfg.cachedir)
      ARG ("--ca", cfg.ca)
      ARG ("--cert-key", cfg.certkey)
      ARG ("--csv", csv)
      ARG ("--label", label)
      ARG ("--marker-cmd", marker_cmd)
      else if (strcmp (argv[i], "--svcport") == 0 && i + 1 < argc)
      {
        svcport = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--port") == 0 && i + 1 < argc)
      {
        cfg.resolver_port = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--service-port") == 0 && i + 1 < argc)
      {
        cfg.service_port = atoi (argv[++i]);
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
      else if (strcmp (argv[i], "--payload") == 0 && i + 1 < argc)
      {
        payload = (size_t)strtoul (argv[++i], NULL, 0);
      }
      else if (strcmp (argv[i], "--repeat") == 0 && i + 1 < argc)
      {
        repeat = atoi (argv[++i]);
      }
      else if (strcmp (argv[i], "--anchor-fetch") == 0)
      {
        cfg.fetch = true;
      }
      else if (strcmp (argv[i], "--no-dnssec") == 0)
      {
        cfg.want_dnssec = false;
      }
      else if (strcmp (argv[i], "--force-suite") == 0 && i + 1 < argc)
      {
        force_suite = (uint16_t)strtoul (argv[++i], NULL, 0);
      }
      else if (strcmp (argv[i], "--no-keyshare") == 0)
      {
        keyshare = false;
      }
      else if (strcmp (argv[i], "--offer-any") == 0)
      {
        offer_any = true;
      }
      else if (strcmp (argv[i], "--allow-plaintext") == 0)
      {
        allow_plaintext = true;
      }
      else if (strcmp (argv[i], "--baseline") == 0)
      {
        baseline = true;
      }
      else if (strcmp (argv[i], "--quiet") == 0)
      {
        quiet = true;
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
  if (!baseline && cfg.anchorfile == NULL && cfg.anchordir == NULL
      && !cfg.fetch)
    {
      fprintf (stderr, "darts_client: need --anchor-file, "
                       "--anchor-dir or --anchor-fetch\n");
      usage ();
    }
  mode = baseline ? "baseline" : "darts";
  // --proto names the transport of the owner name, and the record names the
  // security protocol, so "udp" does not imply DTLS.  The transport narrows
  // the protocols darts_decide() accepts, and a mismatched record falls back.
  tp_label = (strcmp (proto, "udp") == 0) ? DARTS_UDP : DARTS_TCP;
  cfg.protocols = DARTS_PROTO_BIT (darts_tls_protocol (tp_label));
  // No security protocol is a protocol like any other, outside the default
  // set.  Only an explicit flag admits it, so a profile alone cannot move a
  // configuration to plaintext.
  if (allow_plaintext)
    {
      cfg.protocols |= DARTS_PROTO_BIT (DARTS_PROTO_NONE);
    }

  if (darts_tls_init () != 0)
    {
      return EXIT_FAILED;
    }

  // The marked window spans the whole --repeat batch, because one handshake
  // is far below the noise floor of the external meter (darts_marker.h).
  darts_marker_init (marker_cmd);
  if (marker_cmd != NULL)
    {
      printf ("marker begin %llu\n", (unsigned long long)darts_marker_begin ());
    }

  for (int n = 0; n < repeat; n++)
    {
      const char *anchor_state = "n/a";
      char owner[512];
      // Per sample, because DARTS takes it from the verified record.  The
      // baseline uses the binding the owner name implies.
      darts_transport_t tp = tp_label;
      darts_addr_lookup_t al;

      memset (&al, 0, sizeof (al));
      memset (&s, 0, sizeof (s));
      memset (&d, 0, sizeof (d));
      verdict = "OK";
      rc = EXIT_FAILED;
      t0 = darts_now_ns ();
      cpu0 = darts_cpu_ns ();

      snprintf (owner, sizeof (owner), "_%d._%s.%s", svcport, proto, name);

      if (baseline)
        {
          // The baseline resolves the name too and times it as dns_ns, so
          // the overhead of the profile query is a difference of like values.
          uint64_t t1 = darts_now_ns ();

          if (cfg.service_ip != NULL)
            {
              snprintf (ip, sizeof (ip), "%s", cfg.service_ip);
            }
          else if (darts_resolve_a (cfg.resolver_ip, cfg.resolver_port, name,
                                    ip, sizeof (ip))
                   != 0)
            {
              verdict = "DNS-FAILED";
              goto row;
            }
          s.dns_ns = darts_now_ns () - t1;

          ctx = darts_tls_client_ctx_tp (cfg.ca, tp);
          if (ctx == NULL)
            {
              verdict = "CTX-FAILED";
              goto row;
            }
        }
      else
        {
          // Address and SVCB queries go out together (RFC 9460, 7.1).  First
          // contact joins the address lookup early to fetch the binding blob.
          cfg.addr = NULL;
          if (cfg.service_ip == NULL)
            {
              if (darts_resolve_a_start (&al, cfg.resolver_ip,
                                         cfg.resolver_port, name)
                  != 0)
                {
                  verdict = "DNS-FAILED";
                  goto row;
                }
              cfg.addr = &al;
            }
          darts_decide (&cfg, name, svcport, proto, &d);
          anchor_state = d.anchor_state;
          s.dns_ns = d.t_dns_ns;
          s.anchor_ns = d.t_anchor_ns;
          s.verify_ns = d.t_verify_ns;
          s.verify_cpu_ns = d.t_verify_cpu_ns;
          s.dns_bytes = d.ans.answer_len;
          s.dns_tcp = d.ans.used_tcp;
          s.dns_ad = d.ans.ad;
          if (d.have_profile)
            {
              s.integrity = d.profile.integrity;
              s.confidentiality = d.profile.confidentiality;
              s.kex = d.profile.kex;
              s.protocol = d.profile.protocol;
              s.suite = d.profile.cipher_suite;
              s.group = d.profile.group;
              s.sig_alg = d.profile.sig_alg;
            }

          if (d.verdict != DARTS_ACCEPT)
            {
              // A REJECT is a valid outcome and is recorded with its
              // verdict, so an unexpected refusal shows in the data.
              verdict = (d.verdict == DARTS_REJECT)     ? "REJECT"
                        : (d.verdict == DARTS_FALLBACK) ? "FALLBACK"
                                                        : "ERROR";
              rc = (d.verdict == DARTS_REJECT) ? EXIT_REFUSED : EXIT_FAILED;
              goto row;
            }

          if (cfg.service_ip != NULL)
            {
              snprintf (ip, sizeof (ip), "%s", cfg.service_ip);
            }
          else
            {
              uint64_t tw = darts_now_ns ();
              int arc = darts_resolve_a_join (&al, ip, sizeof (ip));

              s.addr_wait_ns = darts_now_ns () - tw;
              s.addr_ns = al.t_done_ns - al.t_start_ns;
              if (arc != 0)
                {
                  verdict = "DNS-FAILED";
                  goto row;
                }
            }

          // No security protocol: no context, suite or readback.  The row is
          // the transfer time without a record layer, the floor the other
          // configurations are measured against.
          if (d.profile.protocol == DARTS_PROTO_NONE)
            {
              uint64_t cns = 0;
              // the owner name's transport label selects the socket
              int pfd = darts_plain_connect (
                  ip, cfg.service_port ? cfg.service_port : svcport, tp_label,
                  &cns);

              if (pfd < 0)
                {
                  verdict = "HANDSHAKE-FAILED";
                  goto row;
                }
              s.connect_ns = cns;
              if (warmup_plain (pfd) != 0)
                {
                  close (pfd);
                  verdict = "DOWNLOAD-FAILED";
                  goto row;
                }
              if (download_plain (pfd, payload, &s) != 0)
                {
                  close (pfd);
                  verdict = "DOWNLOAD-FAILED";
                  goto row;
                }
              close (pfd);
              rc = EXIT_OK;
              goto row;
            }

          // darts_decide() has already fallen back on unspeakable protocols,
          // but a -1 here would become DARTS_TCP and measure the wrong
          // protocol under the right label.
          {
            int b = darts_tls_binding (d.profile.protocol);

            if (b < 0)
              {
                verdict = "PROTO-FAILED";
                goto row;
              }
            tp = (darts_transport_t)b;
          }

          ctx = darts_tls_client_ctx_tp (cfg.ca, tp);
          if (ctx == NULL)
            {
              verdict = "CTX-FAILED";
              goto row;
            }
          // --offer-any and --force-suite reach failures a conforming client
          // cannot produce: with the suite pinned, a server below the floor
          // fails the handshake before row 10's readback runs.
          if (force_suite != 0)
            {
              if (darts_suite_apply (ctx, s.protocol, force_suite, s.group,
                                     s.integrity, s.confidentiality, s.kex)
                  != 0)
                {
                  verdict = "SUITE-FAILED";
                  goto row;
                }
            }
          else if (!offer_any
                   && darts_suite_apply (ctx, s.protocol, s.suite, s.group,
                                         s.integrity, s.confidentiality, s.kex)
                          != 0)
            {
              verdict = "SUITE-FAILED";
              goto row;
            }
        }

      {
        // The baseline offers a classical first share (secp256r1), as a real
        // client does; the build's default PQC hybrid share would add a
        // HelloRetryRequest round trip (5 flights against 3).
        darts_tls_opts_t o = {
          .tp = tp,
          .keyshare_group
          = baseline ? 0x0017 : ((keyshare && force_suite == 0) ? s.group : 0),
        };

        ssl = darts_tls_connect_o (
            ctx, ip, cfg.service_port ? cfg.service_port : svcport, name, &sock,
            &tt, &o);
      }
      if (ssl == NULL)
        {
          verdict = "HANDSHAKE-FAILED";
          goto row;
        }
      s.connect_ns = tt.connect_ns;
      s.handshake_ns = tt.handshake_ns;
      s.retransmits = tt.retransmits;
      s.hs_bytes_out = tt.hs_bytes_out;
      s.hs_bytes_in = tt.hs_bytes_in;
      s.hs_flights = tt.hs_flights;
      s.hs_dgrams_out = tt.hs_dgrams_out;
      s.hs_dgrams_in = tt.hs_dgrams_in;
      s.keyshare = (!baseline && keyshare && force_suite == 0);
      s.negotiated = (uint16_t)wolfSSL_get_current_cipher_suite (ssl);

      // Client half of the readback, so a server that is not ours cannot
      // mislabel a row.
      if (!baseline && force_suite == 0
          && darts_suite_check (ssl, s.suite, s.integrity, s.confidentiality,
                                NULL)
                 != 0)
        {
          verdict = "SUITE-MISMATCH";
          goto row;
        }

      if (download (ssl, payload, &s) != 0)
        {
          verdict = "DOWNLOAD-FAILED";
          goto row;
        }
      rc = EXIT_OK;

    row:
      s.total_ns = darts_now_ns () - t0;
      // A REJECT or FALLBACK leaves the address thread running; reaping it
      // after the timestamp keeps an unused lookup out of the total.
      if (al.started && !al.joined)
        {
          darts_resolve_a_join (&al, NULL, 0);
        }
      cfg.addr = NULL;
      s.cpu_ns = darts_cpu_ns () - cpu0;

      if (ssl != NULL)
        {
          darts_tls_close_tp (ssl, sock, tp);
          ssl = NULL;
          sock = -1;
        }
      if (ctx != NULL)
        {
          wolfSSL_CTX_free (ctx);
          ctx = NULL;
        }

      if (csv != NULL)
        {
          csv_write (csv, label, mode, owner, payload, verdict, anchor_state,
                     &s);
        }
      if (!quiet)
        {
          printf ("%-28s %-8s %-16s anchor=%-15s "
                  "dns=%.3fms hs=%.3fms ttfb=%.3fms "
                  "total=%.3fms %zuB suite=0x%04x%s\n",
                  owner, mode, verdict, anchor_state, s.dns_ns / 1e6,
                  s.handshake_ns / 1e6, s.ttfb_ns / 1e6, s.total_ns / 1e6,
                  s.bytes, s.negotiated, tp == DARTS_UDP ? " dtls" : "");
          if (tp == DARTS_UDP && s.retransmits > 0)
            {
              printf ("%-28s   retransmits=%d\n", "", s.retransmits);
            }
        }
      if (rc != EXIT_OK && repeat == 1)
        {
          break;
        }
    }

  if (marker_cmd != NULL)
    {
      printf ("marker end %llu\n", (unsigned long long)darts_marker_end ());
    }

  darts_tls_cleanup ();
  return rc;
}
