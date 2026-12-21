/**
 * @file
 *
 * @brief
 *     First contact: fetching the anchor over a TLS 1.3 channel authenticated
 *     by the web PKI.  Kept apart from darts_anchor.h, which has no TLS
 *     dependency.
 */

#ifndef DARTS_FETCH_H
#define DARTS_FETCH_H

#include <stddef.h>
#include <stdint.h>

/**
 * @brief
 *     Well-known path of the anchor container on the service.
 */
#define DARTS_ANCHOR_URL_PATH "/.well-known/darts-anchor"

/**
 * @brief
 *     Connect to ip:port, verify the chain against ca_file and the name
 *     against sni, fetch the anchor container over HTTP/1.1 and write it to
 *     outpath.  On success the peer certificate's SHA-256 fingerprint is
 *     written to fingerprint; the cache compares it on the next contact, and
 *     a changed certificate invalidates the cached anchor.  There is no
 *     partial success: a failed fetch does not leave a usable anchor behind.
 *
 * @param ip
 *     Service IPv4 address in dotted-quad form.
 * @param port
 *     Service port.
 * @param sni
 *     Service name, sent as SNI and the HTTP Host and checked against the
 *     certificate.
 * @param ca_file
 *     PEM file with the trusted CA certificates.
 * @param outpath
 *     File that receives the anchor container.
 * @param fingerprint
 *     Receives the SHA-256 of the peer certificate DER.
 * @return
 *     0 on success, -1 on any failure.
 */
int
darts_anchor_fetch (const char *ip, int port, const char *sni,
                    const char *ca_file, const char *outpath,
                    uint8_t fingerprint[32]);

#endif // DARTS_FETCH_H
