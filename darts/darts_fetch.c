/**
 * @file
 *
 * @brief
 *     Anchor fetch over TLS 1.3 with a minimal HTTP/1.1 GET.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h> // strncasecmp

#include "darts_fetch.h"
#include "darts_tls.h"

/**
 * @brief
 *     Maximum anchor container size in octets.
 */
#define BLOB_MAX 8192

/**
 * @brief
 *     Maximum size of the HTTP response headers in octets.
 */
#define HEAD_MAX 2048

/**
 * @brief
 *     Find the first occurrence of sub in s, ignoring case.  We write this
 *     out instead of using strcasestr because strcasestr is a GNU
 *     extension: glibc hides it without _GNU_SOURCE and other platforms may
 *     lack it.  HTTP header names are case-insensitive, so the comparison
 *     is too.
 *
 * @param s
 *     NUL-terminated string to search.
 * @param sub
 *     NUL-terminated string to find.
 * @return
 *     Pointer to the first match in s, s itself if sub is empty, or NULL
 *     if there is no match.
 */
static const char *
find_ci (const char *s, const char *sub);

/**
 * @brief
 *     Send a GET request and read the response: first up to the header
 *     terminator, then the number of body octets announced in
 *     Content-Length.  This is enough HTTP/1.1 to fetch one static object
 *     over a channel that is already authenticated; there is no chunked
 *     encoding, no redirect handling and no keep-alive.
 *
 * @param ssl
 *     Connection with a completed handshake.
 * @param host
 *     Value of the Host header.
 * @param path
 *     Request path.
 * @param body
 *     Buffer that receives the response body.
 * @param bodycap
 *     Size of body in bytes.
 * @param bodylen
 *     Receives the number of body octets read.
 * @return
 *     0 if a 200 response with a complete body arrived, -1 otherwise.
 */
static int
http_get (WOLFSSL *ssl, const char *host, const char *path, uint8_t *body,
          size_t bodycap, size_t *bodylen);

static const char *
find_ci (const char *s, const char *sub)
{
  size_t n = strlen (sub);

  if (n == 0)
    {
      return s;
    }
  for (; *s != '\0'; s++)
    {
      if (strncasecmp (s, sub, n) == 0)
        {
          return s;
        }
    }
  return NULL;
}

static int
http_get (WOLFSSL *ssl, const char *host, const char *path, uint8_t *body,
          size_t bodycap, size_t *bodylen)
{
  char req[512];
  uint8_t buf[HEAD_MAX + BLOB_MAX];
  size_t have = 0;
  char *hdrend = NULL;
  size_t headlen, want;
  const char *cl;
  int n;

  n = snprintf (req, sizeof (req),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Accept: application/octet-stream\r\n"
                "Connection: close\r\n\r\n",
                path, host);
  if (n <= 0 || wolfSSL_write (ssl, req, n) != n)
    {
      fprintf (stderr, "darts: cannot send the anchor request\n");
      return -1;
    }

  // read up to the header terminator
  while (have < sizeof (buf) - 1)
    {
      n = wolfSSL_read (ssl, buf + have, (int)(sizeof (buf) - 1 - have));
      if (n <= 0)
        {
          break;
        }
      have += (size_t)n;
      buf[have] = '\0';
      hdrend = strstr ((char *)buf, "\r\n\r\n");
      if (hdrend != NULL)
        {
          break;
        }
    }
  if (hdrend == NULL)
    {
      fprintf (stderr, "darts: no HTTP response headers\n");
      return -1;
    }

  if (strncmp ((char *)buf, "HTTP/1.1 200", 12) != 0)
    {
      char line[80];
      size_t l = strcspn ((char *)buf, "\r\n");

      if (l >= sizeof (line))
        {
          l = sizeof (line) - 1;
        }
      memcpy (line, buf, l);
      line[l] = '\0';
      fprintf (stderr, "darts: anchor endpoint returned: %s\n", line);
      return -1;
    }

  cl = find_ci ((char *)buf, "Content-Length:");
  if (cl == NULL)
    {
      fprintf (stderr, "darts: anchor response has no Content-Length\n");
      return -1;
    }
  want = (size_t)strtoul (cl + strlen ("Content-Length:"), NULL, 10);
  if (want == 0 || want > bodycap)
    {
      fprintf (stderr, "darts: anchor is %zu octets, refusing\n", want);
      return -1;
    }

  headlen = (size_t)(hdrend - (char *)buf) + 4;
  if (have > headlen)
    {
      size_t already = have - headlen;

      if (already > want)
        {
          already = want;
        }
      memcpy (body, buf + headlen, already);
      *bodylen = already;
    }
  else
    {
      *bodylen = 0;
    }

  while (*bodylen < want)
    {
      n = wolfSSL_read (ssl, body + *bodylen, (int)(want - *bodylen));
      if (n <= 0)
        {
          break;
        }
      *bodylen += (size_t)n;
    }

  if (*bodylen != want)
    {
      fprintf (stderr, "darts: anchor truncated (%zu of %zu octets)\n",
               *bodylen, want);
      return -1;
    }
  return 0;
}

int
darts_anchor_fetch (const char *ip, int port, const char *sni,
                    const char *ca_file, const char *outpath,
                    uint8_t fingerprint[32])
{
  WOLFSSL_CTX *ctx = NULL;
  WOLFSSL *ssl = NULL;
  int sock = -1, ret = -1;
  uint8_t body[BLOB_MAX];
  size_t bodylen = 0;
  FILE *f;

  if (darts_tls_init () != 0)
    {
      return -1;
    }
  ctx = darts_tls_client_ctx (ca_file);
  if (ctx == NULL)
    {
      goto out;
    }

  ssl = darts_tls_connect (ctx, ip, port, sni, &sock);
  if (ssl == NULL)
    {
      goto out;
    }

  // the cache keys the anchor to this certificate, so a later connection
  // with a different certificate invalidates it
  if (darts_tls_peer_fingerprint (ssl, fingerprint) != 0)
    {
      goto out;
    }

  if (http_get (ssl, sni, DARTS_ANCHOR_URL_PATH, body, sizeof (body), &bodylen)
      != 0)
    {
      goto out;
    }

  f = fopen (outpath, "wb");
  if (f == NULL)
    {
      fprintf (stderr, "darts: cannot write %s\n", outpath);
      goto out;
    }
  if (fwrite (body, 1, bodylen, f) != bodylen)
    {
      fprintf (stderr, "darts: short write to %s\n", outpath);
      fclose (f);
      remove (outpath);
      goto out;
    }
  fclose (f);
  ret = 0;

out:
  darts_tls_close (ssl, sock);
  if (ctx != NULL)
    {
      wolfSSL_CTX_free (ctx);
    }
  darts_tls_cleanup ();
  return ret;
}
