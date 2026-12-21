/**
 * @file
 *
 * @brief
 *     TLS 1.3 and DTLS 1.3 connection setup with handshake accounting at the
 *     wolfSSL I/O callbacks.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/hash.h>

#include <sys/socket.h>
#include <sys/time.h> // struct timeval; glibc's sys/socket.h lacks it
#include <sys/types.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <wolfssl/wolfio.h>

#include <stdlib.h>

#include "darts_metrics.h"
#include "darts_tls.h"

int
darts_plain_connect (const char *ip, int port, darts_transport_t tp,
                     uint64_t *connect_ns)
{
  struct sockaddr_in sa;
  uint64_t t0;
  int fd, one = 1;

  memset (&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons ((uint16_t)port);
  if (inet_pton (AF_INET, ip, &sa.sin_addr) != 1)
    {
      fprintf (stderr, "darts: %s is not an IPv4 address\n", ip);
      return -1;
    }

  fd = socket (AF_INET, tp == DARTS_UDP ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (fd < 0)
    {
      perror ("darts: socket");
      return -1;
    }
  if (tp == DARTS_TCP)
    {
      setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));
    }
  else
    {
      // a lost datagram must not block forever
      struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };

      setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
    }

  t0 = darts_now_ns ();
  if (connect (fd, (struct sockaddr *)&sa, sizeof (sa)) != 0)
    {
      fprintf (stderr, "darts: cannot connect to %s:%d\n", ip, port);
      close (fd);
      return -1;
    }
  if (connect_ns != NULL)
    {
      *connect_ns = (tp == DARTS_TCP) ? darts_now_ns () - t0 : 0;
    }
  return fd;
}

/**
 * @brief
 *     Marks an I/O context as a darts_io_t allocated by this file.
 */
#define DARTS_IO_MAGIC 0xda275510u

/**
 * @brief
 *     Per-connection I/O accounting around wolfSSL's default callbacks.  On
 *     DTLS the callbacks pass wolfSSL's own WOLFSSL_DTLS_CTX through, so the
 *     datagram I/O stays wolfSSL's, and one invocation is one datagram.
 */
typedef struct
{
  unsigned magic;     /**< DARTS_IO_MAGIC. */
  int fd;             /**< Socket of the connection. */
  void *inner;        /**< DTLS: wolfSSL's own WOLFSSL_DTLS_CTX. */
  uint64_t bytes_out; /**< Octets sent while counting. */
  uint64_t bytes_in;  /**< Octets received while counting. */
  int flights;        /**< Direction changes while counting. */
  int dgrams_out;     /**< DTLS: datagrams sent while counting. */
  int dgrams_in;      /**< DTLS: datagrams received while counting. */
  int last_dir;       /**< 0 none, 1 out, 2 in. */
  int counting;       /**< Nonzero until the handshake completes. */
} darts_io_t;

/**
 * @brief
 *     Record the direction of an I/O operation and count a new flight when
 *     the direction changes.
 *
 * @param io
 *     Accounting block of the connection.
 * @param dir
 *     1 for outgoing, 2 for incoming.
 */
static void
note_dir (darts_io_t *io, int dir);

/**
 * @brief
 *     TLS send callback: pass the data to wolfSSL's EmbedSend on the
 *     connection's descriptor and count the octets sent while counting is
 *     on.
 *
 * @param ssl
 *     Connection.
 * @param buf
 *     Data to send.
 * @param sz
 *     Number of bytes in buf.
 * @param ctx
 *     The connection's darts_io_t.
 * @return
 *     The EmbedSend result: bytes sent, or a wolfSSL I/O error code.
 */
static int
io_send (WOLFSSL *ssl, char *buf, int sz, void *ctx);

/**
 * @brief
 *     TLS receive callback: read through wolfSSL's EmbedReceive on the
 *     connection's descriptor and count the octets received while counting
 *     is on.
 *
 * @param ssl
 *     Connection.
 * @param buf
 *     Buffer that receives the data.
 * @param sz
 *     Size of buf in bytes.
 * @param ctx
 *     The connection's darts_io_t.
 * @return
 *     The EmbedReceive result: bytes received, or a wolfSSL I/O error code.
 */
static int
io_recv (WOLFSSL *ssl, char *buf, int sz, void *ctx);

/**
 * @brief
 *     DTLS send callback: pass the datagram to wolfSSL's EmbedSendTo with
 *     wolfSSL's own DTLS context and count octets and datagrams sent while
 *     counting is on.
 *
 * @param ssl
 *     Connection.
 * @param buf
 *     Datagram to send.
 * @param sz
 *     Number of bytes in buf.
 * @param ctx
 *     The connection's darts_io_t.
 * @return
 *     The EmbedSendTo result: bytes sent, or a wolfSSL I/O error code.
 */
static int
io_send_dtls (WOLFSSL *ssl, char *buf, int sz, void *ctx);

/**
 * @brief
 *     DTLS receive callback: read a datagram through wolfSSL's
 *     EmbedReceiveFrom with wolfSSL's own DTLS context and count octets and
 *     datagrams received while counting is on.
 *
 * @param ssl
 *     Connection.
 * @param buf
 *     Buffer that receives the datagram.
 * @param sz
 *     Size of buf in bytes.
 * @param ctx
 *     The connection's darts_io_t.
 * @return
 *     The EmbedReceiveFrom result: bytes received, or a wolfSSL I/O error
 *     code.
 */
static int
io_recv_dtls (WOLFSSL *ssl, char *buf, int sz, void *ctx);

/**
 * @brief
 *     Drive a client handshake to completion, retransmitting lost flights
 *     on DTLS.  On a datagram transport a lost flight shows up as a receive
 *     timeout, and the application must ask for the retransmission.  The
 *     retransmission count is a reported metric: it shows the effect of a
 *     1.2 KB ML-KEM key share in the PQC-over-DTLS configuration, where the
 *     ClientHello no longer fits one datagram.
 *
 * @param ssl
 *     Connection to drive.
 * @param tp
 *     Binding of the connection.
 * @param retransmits
 *     Incremented once per retransmission; may be NULL.
 * @return
 *     0 on success, otherwise the wolfSSL error code.
 */
static int
handshake (WOLFSSL *ssl, darts_transport_t tp, int *retransmits);

/**
 * @brief
 *     Fetch the peer certificate and its DER encoding.
 *
 * @param ssl
 *     Connection with a completed handshake.
 * @param x509
 *     Receives the certificate, which the caller frees with
 *     wolfSSL_X509_free; set to NULL on failure.
 * @param derlen
 *     Receives the DER length.
 * @return
 *     The DER, owned by *x509, or NULL on failure.
 */
static const unsigned char *
peer_der (WOLFSSL *ssl, WOLFSSL_X509 **x509, int *derlen);

static void
note_dir (darts_io_t *io, int dir)
{
  if (io->last_dir != dir)
    {
      io->flights++;
      io->last_dir = dir;
    }
}

static int
io_send (WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  darts_io_t *io = (darts_io_t *)ctx;
  int n = EmbedSend (ssl, buf, sz, &io->fd);

  if (n > 0 && io->counting)
    {
      io->bytes_out += (uint64_t)n;
      note_dir (io, 1);
    }
  return n;
}

static int
io_recv (WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  darts_io_t *io = (darts_io_t *)ctx;
  int n = EmbedReceive (ssl, buf, sz, &io->fd);

  if (n > 0 && io->counting)
    {
      io->bytes_in += (uint64_t)n;
      note_dir (io, 2);
    }
  return n;
}

static int
io_send_dtls (WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  darts_io_t *io = (darts_io_t *)ctx;
  int n = EmbedSendTo (ssl, buf, sz, io->inner);

  if (n > 0 && io->counting)
    {
      io->bytes_out += (uint64_t)n;
      io->dgrams_out++;
      note_dir (io, 1);
    }
  return n;
}

static int
io_recv_dtls (WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
  darts_io_t *io = (darts_io_t *)ctx;
  int n = EmbedReceiveFrom (ssl, buf, sz, io->inner);

  if (n > 0 && io->counting)
    {
      io->bytes_in += (uint64_t)n;
      io->dgrams_in++;
      note_dir (io, 2);
    }
  return n;
}

int
darts_tls_binding (uint16_t protocol)
{
  switch (protocol)
    {
    case DARTS_PROTO_TLS13:
      return DARTS_TCP;
    case DARTS_PROTO_DTLS13:
      return DARTS_UDP;
    default:
      return -1;
    }
}

uint16_t
darts_tls_protocol (darts_transport_t tp)
{
  return (tp == DARTS_UDP) ? DARTS_PROTO_DTLS13 : DARTS_PROTO_TLS13;
}

int
darts_tls_init (void)
{
  if (wolfSSL_Init () != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: wolfSSL_Init failed\n");
      return -1;
    }
  return 0;
}

void
darts_tls_cleanup (void)
{
  wolfSSL_Cleanup ();
}

WOLFSSL_CTX *
darts_tls_client_ctx (const char *ca_file)
{
  return darts_tls_client_ctx_tp (ca_file, DARTS_TCP);
}

WOLFSSL_CTX *
darts_tls_client_ctx_tp (const char *ca_file, darts_transport_t tp)
{
  WOLFSSL_CTX *ctx
      = wolfSSL_CTX_new (tp == DARTS_UDP ? wolfDTLSv1_3_client_method ()
                                         : wolfTLSv1_3_client_method ());

  if (ctx == NULL)
    {
      fprintf (stderr, "darts: cannot create a TLS 1.3 client context\n");
      return NULL;
    }
  if (wolfSSL_CTX_load_verify_locations (ctx, ca_file, NULL) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: cannot load the CA file %s\n", ca_file);
      wolfSSL_CTX_free (ctx);
      return NULL;
    }
  wolfSSL_CTX_set_verify (ctx, WOLFSSL_VERIFY_PEER, NULL);
  return ctx;
}

WOLFSSL_CTX *
darts_tls_server_ctx (const char *cert_file, const char *key_file)
{
  return darts_tls_server_ctx_tp (cert_file, key_file, DARTS_TCP);
}

WOLFSSL_CTX *
darts_tls_server_ctx_tp (const char *cert_file, const char *key_file,
                         darts_transport_t tp)
{
  WOLFSSL_CTX *ctx
      = wolfSSL_CTX_new (tp == DARTS_UDP ? wolfDTLSv1_3_server_method ()
                                         : wolfTLSv1_3_server_method ());

  if (ctx == NULL)
    {
      fprintf (stderr, "darts: cannot create a TLS 1.3 server context\n");
      return NULL;
    }
  if (wolfSSL_CTX_use_certificate_chain_file (ctx, cert_file)
      != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: cannot load the certificate %s\n", cert_file);
      goto fail;
    }
  if (wolfSSL_CTX_use_PrivateKey_file (ctx, key_file, WOLFSSL_FILETYPE_PEM)
      != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: cannot load the key %s\n", key_file);
      goto fail;
    }
  return ctx;

fail:
  wolfSSL_CTX_free (ctx);
  return NULL;
}

WOLFSSL *
darts_tls_connect (WOLFSSL_CTX *ctx, const char *ip, int port, const char *sni,
                   int *sockfd)
{
  return darts_tls_connect_t (ctx, ip, port, sni, sockfd, NULL);
}

WOLFSSL *
darts_tls_connect_t (WOLFSSL_CTX *ctx, const char *ip, int port,
                     const char *sni, int *sockfd, darts_tls_timing_t *t)
{
  return darts_tls_connect_tp (ctx, ip, port, sni, sockfd, t, DARTS_TCP);
}

static int
handshake (WOLFSSL *ssl, darts_transport_t tp, int *retransmits)
{
  for (;;)
    {
      int ret = wolfSSL_connect (ssl);
      int err;

      if (ret == WOLFSSL_SUCCESS)
        {
          return 0;
        }
      err = wolfSSL_get_error (ssl, ret);
      if (tp == DARTS_UDP
          && (err == WOLFSSL_ERROR_WANT_READ
              || err == WOLFSSL_ERROR_WANT_WRITE))
        {
          if (wolfSSL_dtls_got_timeout (ssl) != WOLFSSL_SUCCESS)
            {
              // out of retries: the peer is not answering
              return err;
            }
          if (retransmits != NULL)
            {
              (*retransmits)++;
            }
          continue;
        }
      return err;
    }
}

WOLFSSL *
darts_tls_connect_tp (WOLFSSL_CTX *ctx, const char *ip, int port,
                      const char *sni, int *sockfd, darts_tls_timing_t *t,
                      darts_transport_t tp)
{
  darts_tls_opts_t o = { .tp = tp, .keyshare_group = 0 };

  return darts_tls_connect_o (ctx, ip, port, sni, sockfd, t, &o);
}

WOLFSSL *
darts_tls_connect_o (WOLFSSL_CTX *ctx, const char *ip, int port,
                     const char *sni, int *sockfd, darts_tls_timing_t *t,
                     const darts_tls_opts_t *o)
{
  darts_transport_t tp = o->tp;
  struct sockaddr_in sa;
  WOLFSSL *ssl = NULL;
  uint64_t t0;
  int fd, one = 1, rx = 0;

  *sockfd = -1;
  if (t != NULL)
    {
      t->connect_ns = 0;
      t->handshake_ns = 0;
      t->retransmits = 0;
      t->hs_bytes_out = 0;
      t->hs_bytes_in = 0;
      t->hs_flights = 0;
    }

  memset (&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons ((uint16_t)port);
  if (inet_pton (AF_INET, ip, &sa.sin_addr) != 1)
    {
      fprintf (stderr, "darts: %s is not an IPv4 address\n", ip);
      return NULL;
    }

  fd = socket (AF_INET, tp == DARTS_UDP ? SOCK_DGRAM : SOCK_STREAM, 0);
  if (fd < 0)
    {
      perror ("darts: socket");
      return NULL;
    }
  if (tp == DARTS_TCP)
    {
      setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof (one));
    }
  else
    {
      // without a timeout a lost flight blocks and is never retransmitted
      struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };

      setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
    }

  // only TCP connects: BSD stacks reject wolfSSL's DTLS sendto() with
  // EISCONN on a connected socket, so connect_ns stays 0 on UDP
  if (tp == DARTS_TCP)
    {
      t0 = darts_now_ns ();
      if (connect (fd, (struct sockaddr *)&sa, sizeof (sa)) != 0)
        {
          fprintf (stderr, "darts: cannot connect to %s:%d\n", ip, port);
          close (fd);
          return NULL;
        }
      if (t != NULL)
        {
          t->connect_ns = darts_now_ns () - t0;
        }
    }

  ssl = wolfSSL_new (ctx);
  if (ssl == NULL)
    {
      close (fd);
      return NULL;
    }
  wolfSSL_set_fd (ssl, fd);

  // the default schedule doubles up to 64 s; 1 s to 4 s bounds a failed
  // handshake to a few seconds and still allows two retransmissions
  if (tp == DARTS_UDP)
    {
      wolfSSL_dtls_set_timeout_init (ssl, 1);
      wolfSSL_dtls_set_timeout_max (ssl, 4);
    }

  // key share for the first ClientHello
  if (o->keyshare_group != 0
      && wolfSSL_UseKeyShare (ssl, o->keyshare_group) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr,
               "darts: cannot pre-send a key share for "
               "group 0x%04x\n",
               o->keyshare_group);
      wolfSSL_free (ssl);
      close (fd);
      return NULL;
    }

  if (tp == DARTS_UDP
      && wolfSSL_dtls_set_peer (ssl, &sa, sizeof (sa)) != WOLFSSL_SUCCESS)
    {
      fprintf (stderr, "darts: cannot set the DTLS peer\n");
      wolfSSL_free (ssl);
      close (fd);
      return NULL;
    }

  // install the accounting after the peer is set, because on DTLS it keeps
  // wolfSSL's own I/O context
  {
    darts_io_t *io = calloc (1, sizeof (*io));

    if (io == NULL)
      {
        wolfSSL_free (ssl);
        close (fd);
        return NULL;
      }
    io->magic = DARTS_IO_MAGIC;
    io->fd = fd;
    io->inner = wolfSSL_GetIOReadCtx (ssl);
    io->counting = 1;
    // per connection, because wolfSSL_new has already copied the CTX
    // callbacks into the connection
    if (tp == DARTS_UDP)
      {
        wolfSSL_SSLSetIOSend (ssl, io_send_dtls);
        wolfSSL_SSLSetIORecv (ssl, io_recv_dtls);
      }
    else
      {
        wolfSSL_SSLSetIOSend (ssl, io_send);
        wolfSSL_SSLSetIORecv (ssl, io_recv);
      }
    wolfSSL_SetIOWriteCtx (ssl, io);
    wolfSSL_SetIOReadCtx (ssl, io);
  }

  if (sni != NULL)
    {
      wolfSSL_UseSNI (ssl, WOLFSSL_SNI_HOST_NAME, sni,
                      (unsigned short)strlen (sni));
      // without the name check a certificate for the wrong name passes
      if (wolfSSL_check_domain_name (ssl, sni) != WOLFSSL_SUCCESS)
        {
          fprintf (stderr, "darts: cannot set the domain check\n");
          wolfSSL_free (ssl);
          close (fd);
          return NULL;
        }
    }

  t0 = darts_now_ns ();
  {
    int err = handshake (ssl, tp, &rx);

    if (err != 0)
      {
        char buf[80];

        wolfSSL_ERR_error_string ((unsigned long)err, buf);
        fprintf (stderr, "darts: %s handshake failed: %s (%d)\n",
                 tp == DARTS_UDP ? "DTLS" : "TLS", buf, err);
        wolfSSL_free (ssl);
        close (fd);
        return NULL;
      }
  }
  if (t != NULL)
    {
      t->handshake_ns = darts_now_ns () - t0;
      t->retransmits = rx;
    }
  {
    darts_io_t *io = (darts_io_t *)wolfSSL_GetIOReadCtx (ssl);

    if (io != NULL && io->magic == DARTS_IO_MAGIC)
      {
        io->counting = 0; // stop before application data
        if (t != NULL)
          {
            t->hs_bytes_out = io->bytes_out;
            t->hs_bytes_in = io->bytes_in;
            t->hs_flights = io->flights;
            t->hs_dgrams_out = io->dgrams_out;
            t->hs_dgrams_in = io->dgrams_in;
          }
      }
  }

  *sockfd = fd;
  return ssl;
}

void
darts_tls_close (WOLFSSL *ssl, int sockfd)
{
  darts_tls_close_tp (ssl, sockfd, DARTS_TCP);
}

void
darts_tls_close_tp (WOLFSSL *ssl, int sockfd, darts_transport_t tp)
{
  if (ssl != NULL)
    {
      if (tp == DARTS_TCP)
        {
          wolfSSL_shutdown (ssl);
        }

      // free after the shutdown, which sends close_notify through these
      // callbacks; the magic skips contexts this file did not allocate
      {
        darts_io_t *io = (darts_io_t *)wolfSSL_GetIOReadCtx (ssl);

        if (io != NULL && io->magic == DARTS_IO_MAGIC)
          {
            wolfSSL_SetIOReadCtx (ssl, NULL);
            wolfSSL_SetIOWriteCtx (ssl, NULL);
            free (io);
          }
      }

      wolfSSL_free (ssl);
    }
  if (sockfd >= 0)
    {
      close (sockfd);
    }
}

static const unsigned char *
peer_der (WOLFSSL *ssl, WOLFSSL_X509 **x509, int *derlen)
{
  const unsigned char *der;

  *x509 = wolfSSL_get_peer_certificate (ssl);
  if (*x509 == NULL)
    {
      fprintf (stderr, "darts: no peer certificate retained; wolfSSL "
                       "must be built with -DKEEP_PEER_CERT\n");
      return NULL;
    }
  der = wolfSSL_X509_get_der (*x509, derlen);
  if (der == NULL || *derlen <= 0)
    {
      fprintf (stderr, "darts: peer certificate has no DER form\n");
      wolfSSL_X509_free (*x509);
      *x509 = NULL;
      return NULL;
    }
  return der;
}

int
darts_tls_peer_spki (WOLFSSL *ssl, uint8_t *out, size_t outlen, size_t *len)
{
  WOLFSSL_X509 *x509 = NULL;
  const unsigned char *der;
  int derlen = 0;
  word32 spkilen = (word32)outlen;
  int ret = -1;

  der = peer_der (ssl, &x509, &derlen);
  if (der == NULL)
    {
      return -1;
    }
  if (wc_GetSubjectPubKeyInfoDerFromCert (der, (word32)derlen, out, &spkilen)
      == 0)
    {
      *len = spkilen;
      ret = 0;
    }
  else
    {
      fprintf (stderr, "darts: cannot extract the peer SPKI\n");
    }
  wolfSSL_X509_free (x509);
  return ret;
}

int
darts_tls_peer_fingerprint (WOLFSSL *ssl, uint8_t out[32])
{
  WOLFSSL_X509 *x509 = NULL;
  const unsigned char *der;
  int derlen = 0;
  int ret;

  der = peer_der (ssl, &x509, &derlen);
  if (der == NULL)
    {
      return -1;
    }
  ret = wc_Sha256Hash (der, (word32)derlen, out);
  wolfSSL_X509_free (x509);
  return (ret == 0) ? 0 : -1;
}
