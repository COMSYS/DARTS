/**
 * @file
 *
 * @brief
 *     First-contact server that hands the client the anchor binding blob over
 *     a web-PKI-authenticated TLS channel independent of the resolver.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <sys/socket.h>
#include <sys/types.h>

#include <netinet/in.h>

#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "darts_tls.h"

/**
 * @brief
 *     HTTP path at which the anchor blob is served.
 */
#define ANCHOR_PATH "/.well-known/darts-anchor"

/**
 * @brief
 *     Maximum size of the anchor blob in octets.
 */
#define BLOB_MAX 8192

/**
 * @brief
 *     Set by on_signal() to end the accept loop.
 */
static volatile sig_atomic_t stop = 0;

/**
 * @brief
 *     Signal handler for SIGINT and SIGTERM; sets stop so that the accept
 *     loop ends.
 *
 * @param sig
 *     Signal number, unused.
 */
static void
on_signal (int sig);

/**
 * @brief
 *     Read the anchor container file at path into buf.  A file longer than
 *     buflen is truncated to buflen octets.
 *
 * @param path
 *     Anchor file.
 * @param buf
 *     Destination buffer.
 * @param buflen
 *     Size of buf in bytes.
 * @return
 *     Number of octets read; 0 if the file cannot be opened or is empty.
 */
static size_t
read_anchor (const char *path, uint8_t *buf, size_t buflen);

/**
 * @brief
 *     Answer one HTTP request on an established TLS connection.  A GET for
 *     the well-known anchor path receives the blob as
 *     application/octet-stream; any other request receives 404.
 *
 * @param ssl
 *     TLS connection after a completed handshake.
 * @param blob
 *     Anchor container to serve.
 * @param bloblen
 *     Length of blob in octets.
 */
static void
serve (WOLFSSL *ssl, const uint8_t *blob, size_t bloblen);

static void
on_signal (int sig)
{
  (void)sig;
  stop = 1;
}

static size_t
read_anchor (const char *path, uint8_t *buf, size_t buflen)
{
  FILE *f = fopen (path, "rb");
  size_t n;

  if (f == NULL)
    {
      fprintf (stderr, "anchord: cannot open %s\n", path);
      return 0;
    }
  n = fread (buf, 1, buflen, f);
  fclose (f);
  return n;
}

static void
serve (WOLFSSL *ssl, const uint8_t *blob, size_t bloblen)
{
  char req[1024];
  char head[256];
  int n;

  n = wolfSSL_read (ssl, req, (int)sizeof (req) - 1);
  if (n <= 0)
    {
      return;
    }
  req[n] = '\0';

  if (strncmp (req, "GET " ANCHOR_PATH, 4 + strlen (ANCHOR_PATH)) != 0)
    {
      const char *nf = "HTTP/1.1 404 Not Found\r\n"
                       "Content-Length: 0\r\n"
                       "Connection: close\r\n\r\n";
      wolfSSL_write (ssl, nf, (int)strlen (nf));
      return;
    }

  n = snprintf (head, sizeof (head),
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: %zu\r\n"
                "Connection: close\r\n\r\n",
                bloblen);
  if (n <= 0 || wolfSSL_write (ssl, head, n) != n)
    {
      return;
    }
  wolfSSL_write (ssl, blob, (int)bloblen);
}

/**
 * @brief
 *     Load the anchor file for _<port>._<proto>.<name> from the anchor
 *     directory and serve it over TLS 1.3 on 127.0.0.1:<port> at
 *     /.well-known/darts-anchor until SIGINT or SIGTERM.
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --anchor-dir DIR and --name NAME (required); --port N
 *     (default 8443); --proto tcp|udp, which selects the anchor file only
 *     (default tcp); --cert FILE and --key FILE for the server certificate
 *     (default pki/server.cert.pem and pki/server.key.pem).
 * @return
 *     0 after a signal ends the server; 1 on a usage error, a missing
 *     anchor file, or a TLS or socket setup failure.
 */
int
main (int argc, char **argv)
{
  const char *anchordir = NULL, *name = NULL, *proto = "tcp";
  const char *cert = "pki/server.cert.pem", *key = "pki/server.key.pem";
  int port = 8443;
  char path[1024];
  uint8_t blob[BLOB_MAX];
  size_t bloblen;
  WOLFSSL_CTX *ctx = NULL;
  struct sockaddr_in sa;
  struct pollfd pfd;
  int ls = -1, one = 1, rc = 1;

  for (int i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--anchor-dir") == 0 && i + 1 < argc)
        {
          anchordir = argv[++i];
        }
      else if (strcmp (argv[i], "--name") == 0 && i + 1 < argc)
        {
          name = argv[++i];
        }
      else if (strcmp (argv[i], "--proto") == 0 && i + 1 < argc)
        {
          proto = argv[++i];
        }
      else if (strcmp (argv[i], "--cert") == 0 && i + 1 < argc)
        {
          cert = argv[++i];
        }
      else if (strcmp (argv[i], "--key") == 0 && i + 1 < argc)
        {
          key = argv[++i];
        }
      else if (strcmp (argv[i], "--port") == 0 && i + 1 < argc)
        {
          port = atoi (argv[++i]);
        }
      else
        {
          fprintf (stderr, "usage: anchord --anchor-dir DIR --name NAME "
                           "[--port N] [--proto tcp|udp]\n"
                           "               [--cert FILE] [--key FILE]\n");
          return 1;
        }
    }
  if (anchordir == NULL || name == NULL)
    {
      fprintf (stderr, "usage: anchord --anchor-dir DIR --name NAME "
                       "[--port N] [--proto tcp|udp]\n"
                       "               [--cert FILE] [--key FILE]\n");
      return 1;
    }

  // Serve only this endpoint's anchor, so a client cannot bind another
  // endpoint's key; the client checks the name as well.
  snprintf (path, sizeof (path), "%s/_%d._%s.%s.anchor", anchordir, port, proto,
            name);
  bloblen = read_anchor (path, blob, sizeof (blob));
  if (bloblen == 0)
    {
      return 1;
    }

  if (darts_tls_init () != 0)
    {
      return 1;
    }
  ctx = darts_tls_server_ctx (cert, key);
  if (ctx == NULL)
    {
      goto out;
    }

  signal (SIGINT, on_signal);
  signal (SIGTERM, on_signal);
  signal (SIGPIPE, SIG_IGN);

  memset (&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons ((uint16_t)port);
  sa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);

  ls = socket (AF_INET, SOCK_STREAM, 0);
  if (ls < 0)
    {
      perror ("anchord: socket");
      goto out;
    }
  setsockopt (ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));
  if (bind (ls, (struct sockaddr *)&sa, sizeof (sa)) != 0
      || listen (ls, 8) != 0)
    {
      perror ("anchord: bind");
      goto out;
    }

  fprintf (stderr,
           "anchord: %zu-octet anchor from %s, TLS 1.3 on "
           "127.0.0.1:%d%s\n",
           bloblen, path, port, ANCHOR_PATH);

  pfd.fd = ls;
  pfd.events = POLLIN;

  while (!stop)
    {
      int c;
      WOLFSSL *ssl;

      if (poll (&pfd, 1, 200) <= 0)
        {
          continue;
        }
      c = accept (ls, NULL, NULL);
      if (c < 0)
        {
          continue;
        }
      ssl = wolfSSL_new (ctx);
      if (ssl == NULL)
        {
          close (c);
          continue;
        }
      wolfSSL_set_fd (ssl, c);
      if (wolfSSL_accept (ssl) == WOLFSSL_SUCCESS)
        {
          serve (ssl, blob, bloblen);
        }
      darts_tls_close (ssl, c);
    }
  rc = 0;

out:
  if (ls >= 0)
    {
      close (ls);
    }
  if (ctx != NULL)
    {
      wolfSSL_CTX_free (ctx);
    }
  darts_tls_cleanup ();
  return rc;
}
