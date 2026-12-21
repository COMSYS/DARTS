/**
 * @file
 *
 * @brief
 *     The client's verdict on whether and how to connect, shared by dartsc and
 *     darts_client so that the tested and the measured path are the same code.
 */

#ifndef DARTS_DECIDE_H
#define DARTS_DECIDE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "darts_anchor.h"
#include "darts_resolve.h"
#include "darts_wire.h"

/**
 * @brief
 *     Verdicts of darts_decide(), also the exit status of dartsc, so that a
 *     shell script can tell refusal from safe degradation.
 */
#define DARTS_ACCEPT 0   /**< Profile verified and within the floor. */
#define DARTS_ERROR 1    /**< No verdict reached. */
#define DARTS_REJECT 2   /**< Refuse to connect. */
#define DARTS_FALLBACK 3 /**< No usable profile; connect with full TLS. */

/**
 * @brief
 *     Clock skew allowance in seconds.
 */
#define DARTS_SKEW 300

/**
 * @brief
 *     Minimum re-validation interval in seconds, independent of the DNS TTL.
 *     A resolver that rewrites the TTL to 0 would otherwise force a signature
 *     verification on every connection.  The TTL is not part of the RDATA, so
 *     the record's signature cannot cover it.
 */
#define DARTS_MIN_REVALIDATE 60

/**
 * @brief
 *     Client configuration for darts_decide().  A profile is accepted only if
 *     every dimension meets its floor and its protocol is in `protocols`; zero
 *     floors therefore still refuse plaintext unless DARTS_PROTO_NONE is in
 *     the set.  One set of floors serves all protocols, which holds because
 *     both implemented bindings grade their dimensions from IANA's registries.
 */
typedef struct
{
  const char *anchorfile;    /**< Explicit anchor file, or NULL. */
  const char *anchordir;     /**< Directory of <owner>.anchor, or NULL. */
  const char *cachedir;      /**< Anchor cache directory. */
  const char *ca;            /**< Trust anchor for first contact. */
  const char *certkey;       /**< Certificate SPKI DER file. */
  const char *service_ip;    /**< Skips the A lookup at first contact. */
  darts_addr_lookup_t *addr; /**< A lookup started beside the SVCB query. */
  const char *resolver_ip;   /**< Resolver to query. */
  int resolver_port;         /**< Resolver port. */
  int service_port;          /**< 0 means the endpoint's own port. */
  int min_integrity;         /**< Integrity floor. */
  int min_confidentiality;   /**< Confidentiality floor. */
  int min_kex;               /**< Key exchange floor. */
  uint32_t protocols; /**< Speakable DARTS_PROTO_BIT() set; 0 = default. */
  bool fetch;         /**< First contact over TLS is permitted. */
  bool want_dnssec;   /**< Set DO, so a validator sets AD. */
  bool dump_msg;      /**< Hexdump the signed message to stderr. */
} darts_decide_cfg_t;

/**
 * @brief
 *     Outcome of darts_decide(), with the sub-timers of each stage.  The
 *     timers are zero where the path was not reached; t_verify_cpu_ns is
 *     process CPU time and the others are elapsed time.
 */
typedef struct
{
  int verdict;      /**< One of the DARTS_* verdicts. */
  char reason[256]; /**< Verdict word plus its explanation. */
  char owner[512];  /**< Owner name _<port>._<proto>.<name>. */

  bool have_profile;      /**< The prefix parsed; `profile` is usable. */
  darts_prefix_t profile; /**< Parsed secprofile prefix. */
  darts_answer_t ans;     /**< DNS answer. */

  const char *anchor_state; /**< "none", "pre-provisioned", "warm", "cold". */
  bool rebootstrapped;      /**< Anchor re-fetched after a failed signature. */
  uint32_t revalidate;      /**< Effective interval, TTL floored. */

  uint64_t t_dns_ns;        /**< SVCB resolution, ns. */
  uint64_t t_anchor_ns;     /**< Obtaining the anchor, ns. */
  uint64_t t_verify_ns;     /**< Signature verification, ns. */
  uint64_t t_verify_cpu_ns; /**< Signature verification CPU, ns. */
  uint64_t t_total_ns;      /**< Whole call, ns. */
} darts_decision_t;

/**
 * @brief
 *     Fill cfg with the defaults that `dartsc` documents: the resolver at
 *     127.0.0.1 port 5301 with DNSSEC requested, the CA and certificate key
 *     under pki/, the anchor cache in out/anchor-cache, TLS 1.3 and DTLS 1.3
 *     as the speakable protocols, zero floors, and first contact disabled.
 *
 * @param cfg
 *     Configuration to overwrite.
 */
void
darts_decide_defaults (darts_decide_cfg_t *cfg);

/**
 * @brief
 *     Reach a verdict for the endpoint _<svcport>._<proto>.<name>.  The
 *     function resolves the SVCB record, parses the secprofile SvcParam,
 *     checks the version and the protocol set, obtains a verified anchor,
 *     verifies the record signature (re-fetching the anchor once on failure
 *     when DNSSEC validated and first contact is enabled), and checks the
 *     validity window, plaintext consistency, the agreement of pinned
 *     codepoints with the claimed levels, and the floors.  The verdict is
 *     also written to out->verdict, and out is always filled in, including
 *     on DARTS_ERROR.
 *
 * @param cfg
 *     Client configuration.
 * @param name
 *     Service name, without the _<port>._<proto> prefix.
 * @param svcport
 *     Port in the owner name.  First contact uses it as the service port
 *     unless cfg->service_port is set.
 * @param proto
 *     Transport label in the owner name, "tcp" or "udp".
 * @param out
 *     Receives the verdict, the reason string, the parsed profile, the DNS
 *     answer, the anchor state and the sub-timers.
 * @return
 *     DARTS_ACCEPT, DARTS_REJECT, DARTS_FALLBACK or DARTS_ERROR.
 */
int
darts_decide (const darts_decide_cfg_t *cfg, const char *name, int svcport,
              const char *proto, darts_decision_t *out);

#endif // DARTS_DECIDE_H
