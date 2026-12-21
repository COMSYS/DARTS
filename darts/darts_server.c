/**
 * @file
 *
 * @brief
 *     Measurement service: a TLS 1.3, DTLS 1.3 or plaintext server that
 *     enforces one security profile per server name and serves payloads.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/ssl.h>

#include <sys/socket.h>
#include <sys/time.h> // struct timeval: not via sys/socket.h on glibc
#include <sys/types.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h> // strcasecmp
#include <unistd.h>

#include "darts_suite.h"
#include "darts_tls.h"

/**
 * @brief
 *     Maximum number of server names with a profile.
 */
#define MAX_SNI 8

/**
 * @brief
 *     Largest payload the server serves, 1 MiB.
 */
#define PAYLOAD_CAP (1024 * 1024)

/**
 * @brief
 *     Application octets per DTLS record.  A record is one datagram, capped at
 *     WOLFSSL_MAX_MTU (1400), so 1200 leaves room for header and AEAD tag.
 */
#define DTLS_CHUNK 1200

/**
 * @brief
 *     URL path of the anchor blob, served on the payload port.  "GET " read
 *     as a payload length is 1195725856, above any permitted payload.
 */
#define ANCHOR_PATH "/.well-known/darts-anchor"

/**
 * @brief
 *     Maximum size of the anchor blob in octets.
 */
#define BLOB_MAX 8192

/**
 * @brief
 *     Security profile of one server name.
 */
typedef struct
{
  char name[256]; /**< Server name, compared without case. */
  uint16_t suite; /**< Pinned cipher suite codepoint. */
  uint16_t group; /**< Pinned supported-group codepoint. */
} endpoint_t;

/**
 * @brief
 *     Configured endpoints, one per server name.
 */
static endpoint_t endpoints[MAX_SNI];

/**
 * @brief
 *     Number of entries in endpoints.
 */
static int nendpoints = 0;

/**
 * @brief
 *     Transport from --proto.  It fixes the server's security protocol, so
 *     the server does not derive the protocol from a DNS label.
 */
static darts_transport_t server_tp = DARTS_TCP;

/**
 * @brief
 *     Largest request served, from --max-payload.
 */
static size_t max_payload = PAYLOAD_CAP;

/**
 * @brief
 *     Set by --quiet: no per-connection log lines.
 */
static bool quiet = false;

/**
 * @brief
 *     Set by --plaintext: serve without a security protocol.
 */
static bool plaintext = false;

/**
 * @brief
 *     Payload buffer of max_payload octets, filled with a fixed pattern.
 */
static uint8_t *payload = NULL;

/**
 * @brief
 *     Anchor blob read from --anchor-dir.
 */
static uint8_t anchor_blob[BLOB_MAX];

/**
 * @brief
 *     Length of anchor_blob in octets, 0 if no anchor is served.
 */
static size_t anchor_len = 0;

/**
 * @brief
 *     Print the command-line synopsis and option help to stderr and exit with
 *     status 1.
 */
static void
usage (void);

/**
 * @brief
 *     Find the configured endpoint for a server name, compared without
 *     regard to case.
 *
 * @param name
 *     Server name to look up.
 * @return
 *     The matching endpoint, or NULL if no endpoint has this name.
 */
static const endpoint_t *
lookup (const char *name);

/**
 * @brief
 *     Copy the server name the client requested via SNI into a caller
 *     buffer.  wolfSSL returns a length and a pointer to bytes that are not
 *     NUL-terminated, so we copy them and terminate the copy.
 *
 * @param ssl
 *     Connection whose ClientHello carried the SNI extension.
 * @param buf
 *     Destination buffer for the NUL-terminated name.
 * @param buflen
 *     Size of buf in bytes; a name that does not fit is treated as absent.
 * @return
 *     buf, or NULL if the client sent no usable server name.
 */
static const char *
sni_name (WOLFSSL *ssl, char *buf, size_t buflen);

/**
 * @brief
 *     Servername callback that applies the per-SNI profile floor: it selects
 *     the endpoint for the requested name and pins the connection to that
 *     endpoint's suite and group.  The return value is wolfSSL's alert enum,
 *     not a WOLFSSL_SUCCESS/FAILURE pair, because SNI_Callback switches on it
 *     (`src/internal.c:43124`) and only fatal_return aborts the handshake.
 *     WOLFSSL_FAILURE would land in `default:` and the connection would
 *     continue with the floor unenforced.
 *
 * @param ssl
 *     Connection whose ClientHello is being processed.
 * @param alert
 *     Receives the TLS alert to send when the callback aborts:
 *     unrecognized_name (112) or insufficient_security (71).
 * @param arg
 *     Callback argument; unused.
 * @return
 *     0 to continue the handshake, or fatal_return to abort it.
 */
static int
sni_cb (WOLFSSL *ssl, int *alert, void *arg);

/**
 * @brief
 *     Read exactly n octets from the connection.
 *
 * @param ssl
 *     Connection to read from.
 * @param buf
 *     Destination buffer of at least n octets.
 * @param n
 *     Number of octets to read.
 * @return
 *     0 on success, -1 if the connection fails or closes first.
 */
static int
read_full (WOLFSSL *ssl, uint8_t *buf, size_t n);

/**
 * @brief
 *     Complete the server side of the handshake.  On DTLS, the application
 *     drives retransmission, so a read or write that would block triggers
 *     wolfSSL_dtls_got_timeout() and another attempt.  This mirrors the
 *     client side in darts_tls.c.
 *
 * @param ssl
 *     Connection to accept.
 * @param dtls
 *     True if the connection runs DTLS.
 * @return
 *     0 on success, otherwise the wolfSSL error code.
 */
static int
accept_handshake (WOLFSSL *ssl, bool dtls);

/**
 * @brief
 *     Serve one TLS or DTLS connection: complete the handshake, check that
 *     the negotiated suite matches the endpoint's profile, then answer either
 *     an anchor request ("GET " followed by the anchor path) or a payload
 *     request (a 4-octet big-endian length) and close the connection.  It
 *     runs as a thread start routine on TLS and is called directly on DTLS.
 *
 * @param arg
 *     The WOLFSSL object of the connection, with its descriptor set; serve
 *     frees it.
 * @return
 *     NULL.
 */
static void *
serve (void *arg);

/**
 * @brief
 *     Serve a plaintext TCP connection for an endpoint whose profile declares
 *     DARTS_PROTO_NONE.  It uses the same 4-octet request and the same
 *     payload as serve(), so the plaintext configuration differs from the TLS
 *     configurations only in the absence of a handshake and a record layer.
 *     There is no readback, because with no negotiation the connection cannot
 *     have negotiated something other than what the row states.  Requests are
 *     served until the client closes the connection.
 *
 * @param arg
 *     The connected socket descriptor, cast through intptr_t; serve_plain
 *     closes it.
 * @return
 *     NULL.
 */
static void *
serve_plain (void *arg);

/**
 * @brief
 *     Serve plaintext requests over a datagram socket.  Each datagram carries
 *     one request with the same 4-octet big-endian length as on TCP, and the
 *     answer is sent in datagrams of DTLS_CHUNK octets, so the plaintext UDP
 *     configuration sends as many datagrams as the DTLS configurations and
 *     differs from them only in the absence of a handshake and a record
 *     layer.  Like the DTLS server, it serves one peer at a time on one
 *     unconnected socket and does not retransmit.
 *
 * @param fd
 *     Bound UDP socket.
 * @param once
 *     If true, return after the first request larger than one octet, so that
 *     the client's warm-up request does not end the run.
 */
static void
serve_plain_udp (int fd, bool once);

/**
 * @brief
 *     Open an IPv4 socket bound to all addresses on the given port, and put
 *     it in the listening state for TCP.
 *
 * @param port
 *     Port to bind.
 * @param tp
 *     DARTS_TCP for a stream socket, DARTS_UDP for a datagram socket.
 * @return
 *     The socket descriptor, or -1 on failure.
 */
static int
listen_on (int port, darts_transport_t tp);

/**
 * @brief
 *     Parse a "name:suite:group" specification, with suite and group in 0x
 *     form or decimal, and append it to the endpoint table.
 *
 * @param spec
 *     Endpoint specification from --sni or built from --origin.
 * @return
 *     0 on success, -1 if the table is full or the specification is
 *     malformed.
 */
static int
add_endpoint (const char *spec);

static void
usage (void)
{
  fprintf (stderr,
           "usage: darts_server --port N --cert FILE --key FILE\n"
           "                    [--proto tcp|udp]\n"
           "                    [--origin NAME --suite 0xNNNN "
           "--group 0xNNNN]\n"
           "                    [--sni NAME:SUITE:GROUP]...\n"
           "                    [--anchor-dir DIR]\n"
           "                    [--max-payload N] [--once] [--quiet]\n"
           "                    [--plaintext]\n"
           "\n"
           "  --sni            a profile per server name; repeatable.\n"
           "                   --origin/--suite/--group is shorthand for "
           "one.\n"
           "  --anchor-dir DIR also answer GET " ANCHOR_PATH " with this\n"
           "                   endpoint's binding blob, for first contact\n"
           "  --max-payload N  refuse a request larger than this "
           "(default 1 MiB)\n"
           "  --once           serve a single connection and exit\n"
           "  --plaintext      serve with no security protocol, for an\n"
           "                   endpoint whose profile declares none.\n"
           "                   TCP or UDP; takes no cert, key or suite\n");
  exit (1);
}

static const endpoint_t *
lookup (const char *name)
{
  for (int i = 0; i < nendpoints; i++)
    {
      if (strcasecmp (endpoints[i].name, name) == 0)
        {
          return &endpoints[i];
        }
    }
  return NULL;
}

static const char *
sni_name (WOLFSSL *ssl, char *buf, size_t buflen)
{
  void *data = NULL;
  unsigned short len
      = wolfSSL_SNI_GetRequest (ssl, WOLFSSL_SNI_HOST_NAME, &data);

  if (data == NULL || len == 0 || (size_t)len >= buflen)
    {
      return NULL;
    }
  memcpy (buf, data, len);
  buf[len] = '\0';
  return buf;
}

static int
sni_cb (WOLFSSL *ssl, int *alert, void *arg)
{
  const endpoint_t *ep;
  char buf[256];
  const char *name;

  (void)arg;

  name = sni_name (ssl, buf, sizeof (buf));
  if (name == NULL)
    {
      // Omitting SNI is legal: with one endpoint we use its profile, and we
      // refuse only when several endpoints make the profile ambiguous.
      if (nendpoints == 1)
        {
          ep = &endpoints[0];
        }
      else
        {
          *alert = 112; // unrecognized_name
          return fatal_return;
        }
    }
  else
    {
      ep = lookup (name);
      if (ep == NULL)
        {
          if (!quiet)
            {
              fprintf (stderr,
                       "darts_server: no profile for SNI "
                       "'%s'\n",
                       name);
            }
          *alert = 112; // unrecognized_name
          return fatal_return;
        }
    }

  // The protocol comes from the server's own transport via darts_tls_protocol,
  // the mapping the zone uses.  Levels come from the endpoint's suite, so the
  // floor the server enforces equals the floor it advertises.
  uint8_t ep_i = 0, ep_c = 0, ep_k = 0;

  (void)darts_suite_levels (ep->suite, &ep_i, &ep_c);
  (void)darts_group_kex (ep->group, &ep_k);

  if (darts_suite_apply_ssl (ssl, darts_tls_protocol (server_tp), ep->suite,
                             ep->group, ep_i, ep_c, ep_k)
      != 0)
    {
      *alert = 71; // insufficient_security
      return fatal_return;
    }
  return 0;
}

static int
read_full (WOLFSSL *ssl, uint8_t *buf, size_t n)
{
  size_t have = 0;

  while (have < n)
    {
      int r = wolfSSL_read (ssl, buf + have, (int)(n - have));

      if (r <= 0)
        {
          return -1;
        }
      have += (size_t)r;
    }
  return 0;
}

static int
accept_handshake (WOLFSSL *ssl, bool dtls)
{
  for (;;)
    {
      int ret = wolfSSL_accept (ssl);
      int err;

      if (ret == WOLFSSL_SUCCESS)
        {
          return 0;
        }
      err = wolfSSL_get_error (ssl, ret);
      if (dtls
          && (err == WOLFSSL_ERROR_WANT_READ
              || err == WOLFSSL_ERROR_WANT_WRITE))
        {
          if (wolfSSL_dtls_got_timeout (ssl) != WOLFSSL_SUCCESS)
            {
              return err;
            }
          continue;
        }
      return err;
    }
}

static void *
serve (void *arg)
{
  WOLFSSL *ssl = (WOLFSSL *)arg;
  int fd = wolfSSL_get_fd (ssl);
  bool dtls = wolfSSL_dtls (ssl) != 0;
  uint8_t hdr[4];
  size_t want, sent = 0;
  uint16_t got = 0;
  int err;

  err = accept_handshake (ssl, dtls);
  if (err != 0)
    {
      char buf[80];

      wolfSSL_ERR_error_string ((unsigned long)err, buf);
      if (!quiet)
        {
          fprintf (stderr,
                   "darts_server: handshake failed: %s "
                   "(%d)\n",
                   buf, err);
        }
      goto out;
    }

  // Readback: a negotiated suite that differs from the endpoint's profile
  // ends the connection unserved, so a mislabeled run fails visibly.
  if (nendpoints > 0)
    {
      const endpoint_t *ep = &endpoints[0];
      char buf[256];
      const char *name = sni_name (ssl, buf, sizeof (buf));

      if (name != NULL && lookup (name) != NULL)
        {
          ep = lookup (name);
        }
      uint8_t want_i = 0, want_c = 0;

      (void)darts_suite_levels (ep->suite, &want_i, &want_c);
      if (darts_suite_check (ssl, ep->suite, want_i, want_c, &got) != 0)
        {
          goto out;
        }
    }

  if (read_full (ssl, hdr, sizeof (hdr)) != 0)
    {
      goto out;
    }

  if (memcmp (hdr, "GET ", 4) == 0)
    {
      char rest[1024];
      char head[256];
      int n;

      n = wolfSSL_read (ssl, rest, (int)sizeof (rest) - 1);
      if (n <= 0)
        {
          goto out;
        }
      rest[n] = '\0';

      if (anchor_len == 0
          || strncmp (rest, ANCHOR_PATH, strlen (ANCHOR_PATH)) != 0)
        {
          const char *nf = "HTTP/1.1 404 Not Found\r\n"
                           "Content-Length: 0\r\n"
                           "Connection: close\r\n\r\n";

          wolfSSL_write (ssl, nf, (int)strlen (nf));
          goto out;
        }

      n = snprintf (head, sizeof (head),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Length: %zu\r\n"
                    "Connection: close\r\n\r\n",
                    anchor_len);
      if (n > 0 && wolfSSL_write (ssl, head, n) == n)
        {
          wolfSSL_write (ssl, anchor_blob, (int)anchor_len);
        }
      if (!quiet)
        {
          fprintf (stderr,
                   "darts_server: served the anchor "
                   "(%zu octets)\n",
                   anchor_len);
        }
      goto out;
    }

  want = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8)
         | (size_t)hdr[3];
  if (want > max_payload)
    {
      if (!quiet)
        {
          fprintf (stderr, "darts_server: refusing a %zu octet request\n",
                   want);
        }
      goto out;
    }

  while (sent < want)
    {
      size_t chunk = want - sent;
      // DTLS does not retransmit application data, so a lossy path may
      // deliver fewer octets; every row records the byte count.
      size_t cap = dtls ? DTLS_CHUNK : 16384;
      int w;

      if (chunk > cap)
        {
          chunk = cap;
        }
      w = wolfSSL_write (ssl, payload + sent, (int)chunk);
      if (w <= 0)
        {
          break;
        }
      sent += (size_t)w;
    }

  if (!quiet)
    {
      fprintf (stderr, "darts_server: served %zu octets, suite=0x%04x\n", sent,
               got);
    }

out:
  // On DTLS the descriptor is the listening socket, reused for the next peer.
  darts_tls_close_tp (ssl, dtls ? -1 : fd, dtls ? DARTS_UDP : DARTS_TCP);
  return NULL;
}

static void *
serve_plain (void *arg)
{
  int fd = (int)(intptr_t)arg;

  // Serve until the client closes.  Its one-octet warm-up request moves the
  // accept and thread start out of the timed window, like a TLS handshake.
  for (;;)
    {
      uint8_t hdr[4];
      size_t want, sent = 0, have = 0;

      while (have < sizeof (hdr))
        {
          ssize_t r = read (fd, hdr + have, sizeof (hdr) - have);

          if (r <= 0)
            {
              goto out;
            }
          have += (size_t)r;
        }

      want = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16)
             | ((size_t)hdr[2] << 8) | (size_t)hdr[3];
      if (want > max_payload)
        {
          if (!quiet)
            {
              fprintf (stderr, "darts_server: refusing a %zu octet request\n",
                       want);
            }
          goto out;
        }

      while (sent < want)
        {
          size_t chunk = want - sent;
          ssize_t w;

          if (chunk > 16384)
            {
              chunk = 16384;
            }
          w = write (fd, payload + sent, chunk);
          if (w <= 0)
            {
              goto out;
            }
          sent += (size_t)w;
        }

      if (!quiet)
        {
          fprintf (stderr, "darts_server: served %zu octets, plaintext\n",
                   sent);
        }
    }

out:
  close (fd);
  return NULL;
}

static void
serve_plain_udp (int fd, bool once)
{
  for (;;)
    {
      struct sockaddr_in peer;
      socklen_t plen = sizeof (peer);
      uint8_t hdr[4];
      size_t want, sent = 0;
      ssize_t r = recvfrom (fd, hdr, sizeof (hdr), 0, (struct sockaddr *)&peer,
                            &plen);

      if (r < 0)
        {
          if (errno == EINTR)
            {
              continue;
            }
          perror ("darts_server: recvfrom");
          return;
        }
      if (r != (ssize_t)sizeof (hdr))
        {
          continue; // not a request
        }

      want = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16)
             | ((size_t)hdr[2] << 8) | (size_t)hdr[3];
      if (want > max_payload)
        {
          if (!quiet)
            {
              fprintf (stderr, "darts_server: refusing a %zu octet request\n",
                       want);
            }
          continue;
        }

      while (sent < want)
        {
          size_t chunk = want - sent;
          ssize_t w;

          if (chunk > DTLS_CHUNK)
            {
              chunk = DTLS_CHUNK;
            }
          w = sendto (fd, payload + sent, chunk, 0, (struct sockaddr *)&peer,
                      plen);
          if (w <= 0)
            {
              break;
            }
          sent += (size_t)w;
        }

      if (!quiet)
        {
          fprintf (stderr,
                   "darts_server: served %zu octets, plaintext over UDP\n",
                   sent);
        }
      if (once && want > 1)
        {
          return; // the warm-up request does not end a --once run
        }
    }
}

static int
listen_on (int port, darts_transport_t tp)
{
  struct sockaddr_in sa;
  int fd, one = 1;

  fd = socket (AF_INET, tp == DARTS_UDP ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (fd < 0)
    {
      perror ("darts_server: socket");
      return -1;
    }
  setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));

  memset (&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl (INADDR_ANY);
  sa.sin_port = htons ((uint16_t)port);

  if (bind (fd, (struct sockaddr *)&sa, sizeof (sa)) != 0)
    {
      perror ("darts_server: bind");
      close (fd);
      return -1;
    }
  if (tp == DARTS_TCP && listen (fd, 128) != 0)
    {
      perror ("darts_server: listen");
      close (fd);
      return -1;
    }
  return fd;
}

static int
add_endpoint (const char *spec)
{
  char *copy, *p, *q;
  endpoint_t *ep;

  if (nendpoints >= MAX_SNI)
    {
      fprintf (stderr, "darts_server: too many --sni entries\n");
      return -1;
    }
  copy = strdup (spec);
  if (copy == NULL)
    {
      return -1;
    }
  p = strchr (copy, ':');
  if (p == NULL)
    {
      goto bad;
    }
  *p++ = '\0';
  q = strchr (p, ':');
  if (q == NULL)
    {
      goto bad;
    }
  *q++ = '\0';

  ep = &endpoints[nendpoints];
  snprintf (ep->name, sizeof (ep->name), "%s", copy);
  ep->suite = (uint16_t)strtoul (p, NULL, 0);
  ep->group = (uint16_t)strtoul (q, NULL, 0);
  nendpoints++;
  free (copy);
  return 0;

bad:
  fprintf (stderr, "darts_server: --sni wants NAME:SUITE:GROUP, got %s\n",
           spec);
  free (copy);
  return -1;
}

/**
 * @brief
 *     Run the measurement service: listen on one port, enforce the security
 *     profile configured for each server name, and serve payloads of the
 *     requested size, optionally together with the anchor blob.
 *
 * @param argc
 *     Number of command-line arguments.
 * @param argv
 *     Command-line arguments: --port N, --cert FILE and --key FILE (the
 *     latter two not needed with --plaintext); --proto tcp|udp; --sni
 *     NAME:SUITE:GROUP (repeatable) or --origin NAME with --suite and
 *     --group; --anchor-dir DIR to also serve the anchor blob;
 *     --max-payload N (at most 1 MiB); --once to serve one connection;
 *     --plaintext for an endpoint with no security protocol; --quiet.
 * @return
 *     0 when the serving loop ends, 1 on a usage or setup error.
 */
int
main (int argc, char **argv)
{
  const char *cert = NULL, *key = NULL, *origin = NULL;
  const char *proto = "tcp";
  const char *anchordir = NULL;
  WOLFSSL_CTX *ctx = NULL;
  darts_transport_t tp;
  uint16_t suite = 0x1301, group = 0x0017;
  int port = 0, lfd = -1;
  bool once = false;
  int rc = 1;

  signal (SIGPIPE, SIG_IGN);

  for (int i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--port") == 0 && i + 1 < argc)
        {
          port = atoi (argv[++i]);
        }
      else if (strcmp (argv[i], "--cert") == 0 && i + 1 < argc)
        {
          cert = argv[++i];
        }
      else if (strcmp (argv[i], "--key") == 0 && i + 1 < argc)
        {
          key = argv[++i];
        }
      else if (strcmp (argv[i], "--anchor-dir") == 0 && i + 1 < argc)
        {
          anchordir = argv[++i];
        }
      else if (strcmp (argv[i], "--proto") == 0 && i + 1 < argc)
        {
          proto = argv[++i];
        }
      else if (strcmp (argv[i], "--origin") == 0 && i + 1 < argc)
        {
          origin = argv[++i];
        }
      else if (strcmp (argv[i], "--suite") == 0 && i + 1 < argc)
        {
          suite = (uint16_t)strtoul (argv[++i], NULL, 0);
        }
      else if (strcmp (argv[i], "--group") == 0 && i + 1 < argc)
        {
          group = (uint16_t)strtoul (argv[++i], NULL, 0);
        }
      else if (strcmp (argv[i], "--sni") == 0 && i + 1 < argc)
        {
          if (add_endpoint (argv[++i]) != 0)
            {
              return 1;
            }
        }
      else if (strcmp (argv[i], "--max-payload") == 0 && i + 1 < argc)
        {
          max_payload = (size_t)strtoul (argv[++i], NULL, 0);
        }
      else if (strcmp (argv[i], "--once") == 0)
        {
          once = true;
        }
      else if (strcmp (argv[i], "--plaintext") == 0)
        {
          plaintext = true;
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

  // A plaintext endpoint takes no certificate or key, so the process holds
  // no credentials it does not use.
  if (port <= 0 || (!plaintext && (cert == NULL || key == NULL)))
    {
      usage ();
    }
  if (strcmp (proto, "tcp") == 0)
    {
      tp = DARTS_TCP;
    }
  else if (strcmp (proto, "udp") == 0)
    {
      tp = DARTS_UDP;
    }
  else
    {
      usage ();
      return 1; // not reached; keeps tp definitely assigned
    }
  server_tp = tp;
  if (nendpoints == 0)
    {
      char spec[320];

      if (origin == NULL)
        {
          fprintf (stderr, "darts_server: need --origin or "
                           "--sni\n");
          return 1;
        }
      snprintf (spec, sizeof (spec), "%s:0x%04x:0x%04x", origin, suite, group);
      if (add_endpoint (spec) != 0)
        {
          return 1;
        }
    }
  if (max_payload > PAYLOAD_CAP)
    {
      max_payload = PAYLOAD_CAP;
    }

  if (anchordir != NULL)
    {
      char path[1024];
      FILE *f;

      snprintf (path, sizeof (path), "%s/_%d._%s.%s.anchor", anchordir, port,
                proto, origin != NULL ? origin : endpoints[0].name);
      f = fopen (path, "rb");
      if (f == NULL)
        {
          fprintf (stderr, "darts_server: cannot open %s\n", path);
          return 1;
        }
      anchor_len = fread (anchor_blob, 1, sizeof (anchor_blob), f);
      fclose (f);
      if (anchor_len == 0)
        {
          fprintf (stderr, "darts_server: %s is empty\n", path);
          return 1;
        }
    }

  payload = malloc (max_payload);
  if (payload == NULL)
    {
      fprintf (stderr, "darts_server: out of memory\n");
      return 1;
    }
  // Fixed byte pattern: zeroes would let a compressing layer inflate the
  // throughput, and random bytes would put a generator in the measured path.
  for (size_t i = 0; i < max_payload; i++)
    {
      payload[i] = (uint8_t)(i & 0xff);
    }

  // A plaintext endpoint builds no TLS context, so it carries no setup work
  // that its profile does not declare.
  if (plaintext)
    {
      lfd = listen_on (port, tp);
      if (lfd < 0)
        {
          goto out;
        }
      if (tp == DARTS_UDP)
        {
          serve_plain_udp (lfd, once);
          rc = 0;
          goto out;
        }
      for (;;)
        {
          pthread_t tid;
          int one = 1;
          int fd = accept (lfd, NULL, NULL);

          if (fd < 0)
            {
              if (errno == EINTR)
                {
                  continue;
                }
              perror ("darts_server: accept");
              break;
            }
          setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));

          if (once)
            {
              serve_plain ((void *)(intptr_t)fd);
              break;
            }
          if (pthread_create (&tid, NULL, serve_plain, (void *)(intptr_t)fd)
              != 0)
            {
              serve_plain ((void *)(intptr_t)fd);
            }
          else
            {
              pthread_detach (tid);
            }
        }
      rc = 0;
      goto out;
    }

  if (darts_tls_init () != 0)
    {
      goto out;
    }
  ctx = darts_tls_server_ctx_tp (cert, key, tp);
  if (ctx == NULL)
    {
      goto out;
    }

  // PSK resumption skips the server's suite match and would bypass the floor.
  // This covers TLS 1.2-style tickets; the build has neither session tickets
  // nor a session cache (NO_SESSION_CACHE), so TLS 1.3 cannot resume.
  wolfSSL_CTX_set_options (ctx, WOLFSSL_OP_NO_TICKET);
  // Follow the client's order among admitted suites, so each client gets the
  // fastest suite on its hardware.  Returns 0 on success, not WOLFSSL_SUCCESS.
  if (wolfSSL_CTX_UseClientSuites (ctx) != 0)
    {
      fprintf (stderr, "darts_server: UseClientSuites failed\n");
      goto out;
    }
  // wolfSSL calls sni_cb before MatchSuite (src/tls13.c), so the per-SNI
  // floor governs suite selection and rogue-table row 11 fails in the
  // handshake.
  wolfSSL_CTX_set_servername_callback (ctx, sni_cb);

  lfd = listen_on (port, tp);
  if (lfd < 0)
    {
      goto out;
    }

  fprintf (stderr, "darts_server: listening on :%d/%s, %d endpoint%s\n", port,
           proto, nendpoints, nendpoints == 1 ? "" : "s");
  for (int i = 0; i < nendpoints; i++)
    {
      fprintf (stderr, "  %-24s suite=0x%04x (%s) group=0x%04x (%s)\n",
               endpoints[i].name, endpoints[i].suite,
               darts_suite_iana (endpoints[i].suite), endpoints[i].group,
               darts_group_iana (endpoints[i].group));
    }

  if (tp == DARTS_UDP)
    {
      // One socket, one peer at a time: the DTLS configurations run at
      // concurrency 1, so the server does not demultiplex peers.
      for (;;)
        {
          struct sockaddr_in peer;
          socklen_t plen = sizeof (peer);
          struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
          struct timeval none = { .tv_sec = 0, .tv_usec = 0 };
          WOLFSSL *ssl;
          uint8_t probe[1];

          // learn the peer without consuming the ClientHello
          if (recvfrom (lfd, probe, sizeof (probe), MSG_PEEK,
                        (struct sockaddr *)&peer, &plen)
              < 0)
            {
              if (errno == EINTR)
                {
                  continue;
                }
              perror ("darts_server: recvfrom");
              break;
            }
          // The socket stays unconnected: wolfSSL sends with sendto(), which
          // BSD stacks refuse on a connected socket (EISCONN).  wolfSSL
          // filters peers via dtls_set_peer.

          // receive timeout only while a handshake is live
          setsockopt (lfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));

          ssl = wolfSSL_new (ctx);
          if (ssl != NULL)
            {
              wolfSSL_set_fd (ssl, lfd);
              // The default retransmission schedule reaches 64 s, and this
              // socket is shared with the next session.
              wolfSSL_dtls_set_timeout_init (ssl, 1);
              wolfSSL_dtls_set_timeout_max (ssl, 4);
              wolfSSL_dtls_set_peer (ssl, &peer, (unsigned int)sizeof (peer));
              serve (ssl);
            }

          setsockopt (lfd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof (none));

          // Drain this peer's leftovers (close_notify, retransmissions), so
          // the next MSG_PEEK does not bind to a departed peer.  Datagrams
          // of other peers stay, so a new ClientHello is not lost.
          {
            uint8_t drain[2048];
            struct sockaddr_in from;
            socklen_t flen;
            ssize_t r;
            int flags = fcntl (lfd, F_GETFL, 0);

            fcntl (lfd, F_SETFL, flags | O_NONBLOCK);
            for (;;)
              {
                flen = sizeof (from);
                r = recvfrom (lfd, drain, sizeof (drain), MSG_PEEK,
                              (struct sockaddr *)&from, &flen);
                if (r <= 0)
                  {
                    break;
                  }
                if (from.sin_addr.s_addr != peer.sin_addr.s_addr
                    || from.sin_port != peer.sin_port)
                  {
                    break; // a new peer: leave it
                  }
                (void)recvfrom (lfd, drain, sizeof (drain), 0, NULL, NULL);
              }
            fcntl (lfd, F_SETFL, flags);
          }

          if (once)
            {
              break;
            }
        }
    }
  else
    {
      for (;;)
        {
          WOLFSSL *ssl;
          pthread_t tid;
          int fd = accept (lfd, NULL, NULL);
          int one = 1;

          if (fd < 0)
            {
              if (errno == EINTR)
                {
                  continue;
                }
              perror ("darts_server: accept");
              break;
            }
          setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));

          ssl = wolfSSL_new (ctx);
          if (ssl == NULL)
            {
              close (fd);
              continue;
            }
          wolfSSL_set_fd (ssl, fd);

          if (once)
            {
              serve (ssl);
              break;
            }
          if (pthread_create (&tid, NULL, serve, ssl) != 0)
            {
              serve (ssl);
            }
          else
            {
              pthread_detach (tid);
            }
        }
    }
  rc = 0;

out:
  if (lfd >= 0)
    {
      close (lfd);
    }
  if (ctx != NULL)
    {
      wolfSSL_CTX_free (ctx);
    }
  darts_tls_cleanup ();
  free (payload);
  return rc;
}
