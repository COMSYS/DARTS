/**
 * @file
 *
 * @brief
 *     TLS 1.3 and DTLS 1.3 connection setup shared by the client, the anchor
 *     server and the measurement server.
 */

#ifndef DARTS_TLS_H
#define DARTS_TLS_H

#include <stddef.h>
#include <stdint.h>

#include "darts_wire.h"

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

/**
 * @brief
 *     (Security protocol, transport) bindings this build implements.  The
 *     values name bindings, not transports: RFC 3436 and RFC 6083 run TLS and
 *     DTLS over SCTP.
 */
typedef enum
{
  DARTS_TCP = 0, /**< TLS 1.3 over a stream socket. */
  DARTS_UDP = 1  /**< DTLS 1.3 over a datagram socket. */
} darts_transport_t;

/**
 * @brief
 *     Return the binding for a record's security protocol.  This function is
 *     the one place that states which transport a security protocol runs
 *     over in this implementation.  The client previously derived the
 *     transport from the _tcp/_udp label of the DNS owner name, which
 *     inferred a security protocol from a transport; enum darts_proto
 *     replaced that inference.  A protocol without a binding is not an error:
 *     the client falls back to a normal handshake, because a protocol the
 *     client cannot speak is a case of non-comprehension and not an attack.
 *
 * @param protocol
 *     Security protocol code from enum darts_proto.
 * @return
 *     DARTS_TCP for TLS 1.3, DARTS_UDP for DTLS 1.3, and -1 for a protocol
 *     this build has no binding for.
 */
int
darts_tls_binding (uint16_t protocol);

/**
 * @brief
 *     Return the security protocol this build runs over a binding; the
 *     inverse of darts_tls_binding().
 *
 * @param tp
 *     Binding.
 * @return
 *     DARTS_PROTO_DTLS13 for DARTS_UDP, DARTS_PROTO_TLS13 otherwise.
 */
uint16_t
darts_tls_protocol (darts_transport_t tp);

/**
 * @brief
 *     Initialize the TLS library once per process.
 *
 * @return
 *     0 on success, -1 if wolfSSL_Init fails.
 */
int
darts_tls_init (void);

/**
 * @brief
 *     Release the TLS library state set up by darts_tls_init().
 */
void
darts_tls_cleanup (void);

/**
 * @brief
 *     Create a TLS 1.3 client context that verifies the peer against
 *     ca_file.  Verification is mandatory because this channel carries the
 *     anchor, and an unverified channel would defeat learning the DARTS key
 *     out of band.
 *
 * @param ca_file
 *     PEM file with the trusted CA certificates.
 * @return
 *     The context, or NULL on failure.
 */
WOLFSSL_CTX *
darts_tls_client_ctx (const char *ca_file);

/**
 * @brief
 *     Create a client context for the given binding that verifies the peer
 *     against ca_file; see darts_tls_client_ctx().
 *
 * @param ca_file
 *     PEM file with the trusted CA certificates.
 * @param tp
 *     DARTS_TCP for TLS 1.3, DARTS_UDP for DTLS 1.3.
 * @return
 *     The context, or NULL on failure.
 */
WOLFSSL_CTX *
darts_tls_client_ctx_tp (const char *ca_file, darts_transport_t tp);

/**
 * @brief
 *     Create a TLS 1.3 server context with a certificate chain and its key.
 *
 * @param cert_file
 *     PEM file with the certificate chain.
 * @param key_file
 *     PEM file with the private key.
 * @return
 *     The context, or NULL on failure.
 */
WOLFSSL_CTX *
darts_tls_server_ctx (const char *cert_file, const char *key_file);

/**
 * @brief
 *     Create a server context for the given binding with a certificate chain
 *     and its key.
 *
 * @param cert_file
 *     PEM file with the certificate chain.
 * @param key_file
 *     PEM file with the private key.
 * @param tp
 *     DARTS_TCP for TLS 1.3, DARTS_UDP for DTLS 1.3.
 * @return
 *     The context, or NULL on failure.
 */
WOLFSSL_CTX *
darts_tls_server_ctx_tp (const char *cert_file, const char *key_file,
                         darts_transport_t tp);

/**
 * @brief
 *     Timings and handshake counters of one connection establishment.  The
 *     TCP round trip is kept apart because it is a property of the path and
 *     the handshake a property of the profile.  The hs_* counters are taken
 *     at wolfSSL's I/O callbacks, so they count record-layer octets on the
 *     socket.  A full TLS 1.3 handshake has three flights (one round trip),
 *     and a HelloRetryRequest adds two.  On TCP hs_dgrams_* count socket
 *     operations and are not reported.
 */
typedef struct
{
  uint64_t connect_ns;   /**< socket() through connect(), in ns. */
  uint64_t handshake_ns; /**< ClientHello through completion, in ns. */
  int retransmits;       /**< DTLS only: flights sent again. */
  uint64_t hs_bytes_out; /**< Handshake octets sent. */
  uint64_t hs_bytes_in;  /**< Handshake octets received. */
  int hs_flights;        /**< Direction changes up to completion. */
  int hs_dgrams_out;     /**< DTLS: handshake datagrams sent. */
  int hs_dgrams_in;      /**< DTLS: handshake datagrams received. */
} darts_tls_timing_t;

/**
 * @brief
 *     Connect to ip:port over TCP and complete a TLS 1.3 handshake, sending
 *     sni as the server name and requiring the certificate to cover it.
 *
 * @param ctx
 *     Client context from darts_tls_client_ctx().
 * @param ip
 *     Server IPv4 address in dotted-quad form.
 * @param port
 *     Server port.
 * @param sni
 *     Server name to send and to check the certificate against; NULL sends
 *     no name and checks none.
 * @param sockfd
 *     Receives the socket for darts_tls_close(), or -1 on failure.
 * @return
 *     The connection, or NULL on failure.
 */
WOLFSSL *
darts_tls_connect (WOLFSSL_CTX *ctx, const char *ip, int port, const char *sni,
                   int *sockfd);

/**
 * @brief
 *     Like darts_tls_connect(), and additionally fill in the connection
 *     timings.
 *
 * @param ctx
 *     Client context from darts_tls_client_ctx().
 * @param ip
 *     Server IPv4 address in dotted-quad form.
 * @param port
 *     Server port.
 * @param sni
 *     Server name to send and to check the certificate against, or NULL.
 * @param sockfd
 *     Receives the socket for darts_tls_close(), or -1 on failure.
 * @param t
 *     Receives the timings and handshake counters; may be NULL.
 * @return
 *     The connection, or NULL on failure.
 */
WOLFSSL *
darts_tls_connect_t (WOLFSSL_CTX *ctx, const char *ip, int port,
                     const char *sni, int *sockfd, darts_tls_timing_t *t);

/**
 * @brief
 *     Like darts_tls_connect_t(), over the given binding.
 *
 * @param ctx
 *     Client context created for the same binding.
 * @param ip
 *     Server IPv4 address in dotted-quad form.
 * @param port
 *     Server port.
 * @param sni
 *     Server name to send and to check the certificate against, or NULL.
 * @param sockfd
 *     Receives the socket for darts_tls_close_tp(), or -1 on failure.
 * @param t
 *     Receives the timings and handshake counters; may be NULL.
 * @param tp
 *     DARTS_TCP for TLS 1.3, DARTS_UDP for DTLS 1.3.
 * @return
 *     The connection, or NULL on failure.
 */
WOLFSSL *
darts_tls_connect_tp (WOLFSSL_CTX *ctx, const char *ip, int port,
                      const char *sni, int *sockfd, darts_tls_timing_t *t,
                      darts_transport_t tp);

/**
 * @brief
 *     Connection options.  A keyshare_group has no effect on the flight count
 *     in this harness: on TLS a single configured group already sends its
 *     key share, and the DTLS HelloRetryRequest is the cookie exchange.
 */
typedef struct
{
  darts_transport_t tp;    /**< Binding of the connection. */
  uint16_t keyshare_group; /**< Key share to send first; 0 for default. */
} darts_tls_opts_t;

/**
 * @brief
 *     Connect to ip:port and complete a TLS 1.3 or DTLS 1.3 handshake with
 *     the given options, sending sni as the server name and requiring the
 *     certificate to cover it.  On DTLS the function bounds the retransmit
 *     schedule and retransmits lost flights; the handshake octets, flights
 *     and datagrams are counted at the I/O callbacks.
 *
 * @param ctx
 *     Client context created for the binding in o->tp.
 * @param ip
 *     Server IPv4 address in dotted-quad form.
 * @param port
 *     Server port.
 * @param sni
 *     Server name to send and to check the certificate against, or NULL.
 * @param sockfd
 *     Receives the socket for darts_tls_close_tp(), or -1 on failure.
 * @param t
 *     Receives the timings and handshake counters; may be NULL.
 * @param o
 *     Binding and key share options.
 * @return
 *     The connection, or NULL on failure.
 */
WOLFSSL *
darts_tls_connect_o (WOLFSSL_CTX *ctx, const char *ip, int port,
                     const char *sni, int *sockfd, darts_tls_timing_t *t,
                     const darts_tls_opts_t *o);

/**
 * @brief
 *     Open a socket with no security protocol on top, for a profile that
 *     declares DARTS_PROTO_NONE.  The function lives here because the
 *     harness's socket setup lives here, and a plaintext configuration is
 *     comparable with the TLS and DTLS configurations only if it sets up its
 *     socket in the same way: the same TCP_NODELAY and the same connect
 *     timing, so the only difference left in the row is the absence of a
 *     handshake.  A UDP socket gets a 1 s receive timeout and is connected,
 *     which is a local operation without a round trip, so *connect_ns is 0
 *     as on the DTLS path; connecting also filters out stray datagrams from
 *     earlier samples.
 *
 * @param ip
 *     Server IPv4 address in dotted-quad form.
 * @param port
 *     Server port.
 * @param tp
 *     Socket type only; there is no binding behind it.  The owner name's
 *     transport label is the one place a plaintext client can learn it,
 *     since the record names no protocol to derive it from.
 * @param connect_ns
 *     If not NULL, receives the connect round trip in nanoseconds, or 0 on
 *     UDP.
 * @return
 *     The socket descriptor, or -1 on failure.
 */
int
darts_plain_connect (const char *ip, int port, darts_transport_t tp,
                     uint64_t *connect_ns);

/**
 * @brief
 *     Close a TLS connection with the bidirectional close_notify exchange,
 *     free it and close its socket.
 *
 * @param ssl
 *     Connection to close; may be NULL.
 * @param sockfd
 *     Socket to close; ignored if negative.
 */
void
darts_tls_close (WOLFSSL *ssl, int sockfd);

/**
 * @brief
 *     Close a connection with the teardown that fits its binding.  TLS gets
 *     the bidirectional close_notify exchange.  DTLS does not, because a
 *     datagram session has no reliable teardown to protect, and waiting for
 *     a peer's close_notify enters wolfSSL's retransmit schedule against a
 *     peer that has usually already exited.  On a server that reuses one
 *     socket this stalls the next session (observed as "the first DTLS
 *     connection works and every later one times out"), and in a
 *     measurement run a slow teardown corrupts the following sample.
 *
 * @param ssl
 *     Connection to close; may be NULL.
 * @param sockfd
 *     Socket to close; ignored if negative.
 * @param tp
 *     Binding of the connection.
 */
void
darts_tls_close_tp (WOLFSSL *ssl, int sockfd, darts_transport_t tp);

/**
 * @brief
 *     Extract the peer certificate's SubjectPublicKeyInfo DER.  This is the
 *     representation pki/mkpki.sh writes with `openssl ec -pubout -outform
 *     DER`, so the fetched and pre-provisioned paths verify an anchor
 *     against identical bytes.  Requires a wolfSSL built with
 *     KEEP_PEER_CERT; without it wolfSSL_get_peer_certificate is not
 *     compiled in.
 *
 * @param ssl
 *     Connection with a completed handshake.
 * @param out
 *     Buffer that receives the DER.
 * @param outlen
 *     Size of out in bytes.
 * @param len
 *     Receives the DER length on success.
 * @return
 *     0 on success, -1 on failure.
 */
int
darts_tls_peer_spki (WOLFSSL *ssl, uint8_t *out, size_t outlen, size_t *len);

/**
 * @brief
 *     Compute the SHA-256 over the peer certificate DER, for the cache's
 *     rotation check.
 *
 * @param ssl
 *     Connection with a completed handshake.
 * @param out
 *     Receives the 32-byte digest.
 * @return
 *     0 on success, -1 on failure.
 */
int
darts_tls_peer_fingerprint (WOLFSSL *ssl, uint8_t out[32]);

#endif // DARTS_TLS_H
