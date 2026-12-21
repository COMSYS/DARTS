/**
 * @file
 *
 * @brief
 *     SVCB and A lookups over libresolv, with an SVCB parser that extracts
 *     the secprofile.  Link with -lresolv.
 */

#ifndef DARTS_RESOLVE_H
#define DARTS_RESOLVE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/**
 * @brief
 *     SVCB RR type (RFC 9460), which not every arpa/nameser.h defines.
 */
#define DARTS_TYPE_SVCB 64

/**
 * @brief
 *     Largest secprofile value: 28-octet prefix plus an ML-DSA-87 signature.
 */
#define DARTS_VALUE_MAX 4800

/**
 * @brief
 *     Parsed SVCB answer with the secprofile value, if any.
 */
typedef struct
{
  int rcode;         /**< Response code, 0 = NOERROR. */
  int ad;            /**< AD bit: the resolver says it validated. */
  int truncated;     /**< The UDP answer was truncated. */
  int used_tcp;      /**< Inferred from the response size. */
  int have_svcb;     /**< An SVCB RR was present in the answer. */
  int have_value;    /**< The SVCB RR carried SvcParamKey 13. */
  uint32_t ttl;      /**< TTL of the SVCB RR. */
  size_t answer_len; /**< Total response size in octets. */
  uint8_t value[DARTS_VALUE_MAX]; /**< Secprofile value. */
  size_t value_len;               /**< Length of value in octets. */
} darts_answer_t;

/**
 * @brief
 *     Query owner/SVCB at server:port and extract SvcParamKey 13 (the
 *     secprofile) from the first SVCB record in the answer.  A second
 *     record carrying a secprofile produces a warning and is ignored.
 *     used_tcp is inferred from the response size, because res_nsend does
 *     the TC -> TCP retry internally and does not report which transport
 *     delivered the answer; a packet capture gives the observed value.
 *
 * @param server
 *     Resolver IPv4 address in dotted-quad form.
 * @param port
 *     Resolver port.
 * @param owner
 *     Owner name to query.
 * @param want_dnssec
 *     Nonzero sets DO, which makes a validating resolver set AD in the reply
 *     (RFC 6840 section 5.7) and also pulls the RRSIG into the answer, so it
 *     changes the response size.  Leave it on unless measuring the record
 *     alone.
 * @param out
 *     Receives the parsed answer.
 * @return
 *     0 if a response came back (inspect out->rcode), -1 if the query could
 *     not be sent or the response could not be parsed.  A malformed response
 *     is an error and not a verdict: the caller must not treat it as "no
 *     profile".
 */
int
darts_resolve_svcb (const char *server, int port, const char *owner,
                    int want_dnssec, darts_answer_t *out);

/**
 * @brief
 *     Resolve name/A through the same resolver, for the address of the
 *     service itself.  The client queries the SVCB record and the address in
 *     parallel; resolving the address through the same resolver means the
 *     client reaches the service at first contact the way any client would,
 *     and not through a hard-coded address.
 *
 * @param server
 *     Resolver IPv4 address in dotted-quad form.
 * @param port
 *     Resolver port.
 * @param name
 *     Name to resolve.
 * @param out_ip
 *     Receives the first A record as a dotted quad.
 * @param outlen
 *     Size of out_ip in bytes.
 * @return
 *     0 on success, -1 on failure.
 */
int
darts_resolve_a (const char *server, int port, const char *name, char *out_ip,
                 size_t outlen);

/**
 * @brief
 *     A lookup that runs on its own thread with its own resolver state,
 *     beside the SVCB query (RFC 9460 section 7.1).  Timestamps are
 *     CLOCK_MONOTONIC nanoseconds, comparable with darts_now_ns().
 */
typedef struct
{
  pthread_t thread;    /**< Thread running the lookup. */
  bool started;        /**< The thread was created. */
  bool joined;         /**< The thread was joined. */
  int rc;              /**< 0 once an address was found. */
  char server[64];     /**< Resolver IPv4 address. */
  int port;            /**< Resolver port. */
  char name[256];      /**< Name to resolve. */
  char ip[64];         /**< Resulting address as a dotted quad. */
  uint64_t t_start_ns; /**< When the query was started. */
  uint64_t t_done_ns;  /**< When its answer was parsed. */
} darts_addr_lookup_t;

/**
 * @brief
 *     Start an A lookup on its own thread.
 *
 * @param l
 *     Lookup state; initialized by this function.
 * @param server
 *     Resolver IPv4 address in dotted-quad form.
 * @param port
 *     Resolver port.
 * @param name
 *     Name to resolve.
 * @return
 *     0 on success, -1 if no thread could be created.
 */
int
darts_resolve_a_start (darts_addr_lookup_t *l, const char *server, int port,
                       const char *name);

/**
 * @brief
 *     Wait for the lookup and copy its address into out_ip.  The function
 *     may be called more than once; later calls return the stored result.
 *
 * @param l
 *     Lookup state from darts_resolve_a_start().
 * @param out_ip
 *     Receives the address on success; may be NULL.
 * @param outlen
 *     Size of out_ip in bytes.
 * @return
 *     0 on success, -1 on failure or if the lookup was never started.
 */
int
darts_resolve_a_join (darts_addr_lookup_t *l, char *out_ip, size_t outlen);

#endif // DARTS_RESOLVE_H
