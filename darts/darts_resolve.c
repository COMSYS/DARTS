/**
 * @file
 *
 * @brief
 *     SVCB and A queries to one pinned resolver through libresolv, with a
 *     hand-built EDNS0 OPT record and our own SVCB RDATA parser.
 */

#include <sys/types.h>

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netinet/in.h>

#include <resolv.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "darts_resolve.h"

/**
 * @brief
 *     Response buffer size, enough for a TCP answer with an ML-DSA-87 record
 *     and its RRSIG.
 */
#define ANSBUF 16384

/**
 * @brief
 *     UDP payload size advertised in EDNS0; the used_tcp inference relies on
 *     it.
 */
#define EDNS_BUFSIZE 1232

/**
 * @brief
 *     DNS header length: id, flags, and the four section counts.
 */
#define DNS_HDR 12

/**
 * @brief
 *     Append an EDNS0 OPT record to a query and increment ARCOUNT.  We build
 *     the record by hand instead of using RES_USE_EDNS0 / RES_USE_DNSSEC,
 *     because macOS ships a libresolv old enough that those options produce
 *     no OPT at all: the query goes out without one, the resolver never sets
 *     AD, and the client concludes without notice that nothing was
 *     validated.  Building the record here also pins the advertised buffer
 *     size, which the used_tcp inference in darts_resolve_svcb() depends on.
 *
 * @param q
 *     Query message, modified in place.
 * @param qlen
 *     Current query length in bytes.
 * @param qcap
 *     Size of the buffer q in bytes.
 * @param bufsize
 *     UDP payload size to advertise.
 * @param do_bit
 *     Nonzero sets the DO flag.
 * @return
 *     The new query length, or -1 if the record would not fit.
 */
static int
append_opt (uint8_t *q, int qlen, size_t qcap, uint16_t bufsize, int do_bit);

/**
 * @brief
 *     Skip a wire-format name, following compression pointers only far
 *     enough to know where the name ends.
 *
 * @param msg
 *     DNS message.
 * @param msglen
 *     Length of msg in bytes.
 * @param pos
 *     Offset of the name in msg.
 * @return
 *     The number of octets the name occupies at pos, or 0 on a malformed
 *     name.
 */
static size_t
name_skip (const uint8_t *msg, size_t msglen, size_t pos);

/**
 * @brief
 *     Extract SvcParamKey 13 from SVCB RDATA, which consists of
 *     SvcPriority(2), TargetName, then key(2) len(2) value tuples in
 *     ascending key order.
 *
 * @param msg
 *     DNS message.
 * @param msglen
 *     Length of msg in bytes.
 * @param rd
 *     Offset of the RDATA in msg.
 * @param rdlen
 *     Length of the RDATA in bytes.
 * @param out
 *     Receives the value; NULL asks only whether the key is present.
 * @param outlen
 *     Size of out in bytes.
 * @param valuelen
 *     Receives the value length; unused if out is NULL.
 * @return
 *     1 if the key is present, 0 if the RDATA is well-formed without it,
 *     and -1 on malformed RDATA or a value larger than outlen.
 */
static int
svcb_find_secprofile (const uint8_t *msg, size_t msglen, size_t rd,
                      size_t rdlen, uint8_t *out, size_t outlen,
                      size_t *valuelen);

/**
 * @brief
 *     Send one query to exactly one server and receive the response.  The
 *     SVCB and A paths share this function, so both get the same server
 *     pinning, the same hand-built OPT record and the same timeouts.
 *
 * @param server
 *     Resolver IPv4 address in dotted-quad form.
 * @param port
 *     Resolver port.
 * @param owner
 *     Name to query.
 * @param qtype
 *     Query type.
 * @param want_dnssec
 *     Nonzero sets the DO flag.
 * @param ans
 *     Buffer that receives the response.
 * @param anscap
 *     Size of ans in bytes.
 * @return
 *     The response length, or -1 on failure.
 */
static int
query_once (const char *server, int port, const char *owner, uint16_t qtype,
            int want_dnssec, uint8_t *ans, size_t anscap);

/**
 * @brief
 *     Read CLOCK_MONOTONIC.
 *
 * @return
 *     The current monotonic time in nanoseconds.
 */
static uint64_t
mono_ns (void);

/**
 * @brief
 *     Thread body of an address lookup: run darts_resolve_a() and record
 *     the result and the completion time in the lookup state.
 *
 * @param arg
 *     The darts_addr_lookup_t of the lookup.
 * @return
 *     NULL.
 */
static void *
a_lookup_thread (void *arg);

static int
append_opt (uint8_t *q, int qlen, size_t qcap, uint16_t bufsize, int do_bit)
{
  uint16_t arcount;

  if ((size_t)qlen + 11 > qcap)
    {
      return -1;
    }
  q[qlen + 0] = 0x00; // root name
  q[qlen + 1] = 0x00; // TYPE = 41, OPT
  q[qlen + 2] = 41;
  q[qlen + 3] = (uint8_t)(bufsize >> 8); // CLASS = payload size
  q[qlen + 4] = (uint8_t)(bufsize & 0xFF);
  q[qlen + 5] = 0x00;                 // extended RCODE
  q[qlen + 6] = 0x00;                 // EDNS version 0
  q[qlen + 7] = do_bit ? 0x80 : 0x00; // flags: DO
  q[qlen + 8] = 0x00;
  q[qlen + 9] = 0x00; // RDLEN = 0
  q[qlen + 10] = 0x00;

  arcount = (uint16_t)((q[10] << 8) | q[11]);
  arcount++;
  q[10] = (uint8_t)(arcount >> 8);
  q[11] = (uint8_t)(arcount & 0xFF);

  return qlen + 11;
}

static size_t
name_skip (const uint8_t *msg, size_t msglen, size_t pos)
{
  size_t start = pos;

  while (pos < msglen)
    {
      uint8_t len = msg[pos];

      if ((len & 0xC0) == 0xC0)
        {
          // a pointer always ends a name
          if (pos + 1 >= msglen)
            {
              return 0;
            }
          return pos + 2 - start;
        }
      if (len > 63)
        {
          return 0;
        }
      if (len == 0)
        {
          return pos + 1 - start;
        }
      pos += 1 + len;
    }
  return 0;
}

static int
svcb_find_secprofile (const uint8_t *msg, size_t msglen, size_t rd,
                      size_t rdlen, uint8_t *out, size_t outlen,
                      size_t *valuelen)
{
  size_t end = rd + rdlen;
  size_t n;

  if (rdlen < 2 || end > msglen)
    {
      return -1;
    }
  rd += 2; // SvcPriority

  n = name_skip (msg, msglen, rd);
  if (n == 0 || rd + n > end)
    {
      return -1;
    }
  rd += n;

  while (rd + 4 <= end)
    {
      uint16_t key = (uint16_t)((msg[rd] << 8) | msg[rd + 1]);
      uint16_t len = (uint16_t)((msg[rd + 2] << 8) | msg[rd + 3]);

      rd += 4;
      if (rd + len > end)
        {
          return -1;
        }
      if (key == 13)
        {
          if (out == NULL)
            {
              return 1;
            }
          if (len > outlen)
            {
              return -1;
            }
          memcpy (out, msg + rd, len);
          *valuelen = len;
          return 1;
        }
      rd += len;
    }
  return 0; // well-formed, no secprofile
}

static int
query_once (const char *server, int port, const char *owner, uint16_t qtype,
            int want_dnssec, uint8_t *ans, size_t anscap)
{
  struct __res_state st;
  uint8_t query[512];
  int qlen, alen = -1;

  memset (&st, 0, sizeof (st));
  if (res_ninit (&st) != 0)
    {
      fprintf (stderr, "darts: res_ninit failed\n");
      return -1;
    }

  // replace the server list, because /etc/resolv.conf would change the
  // measured path
  st.nscount = 1;
  memset (&st.nsaddr_list[0], 0, sizeof (st.nsaddr_list[0]));
  st.nsaddr_list[0].sin_family = AF_INET;
  st.nsaddr_list[0].sin_port = htons ((uint16_t)port);
  if (inet_pton (AF_INET, server, &st.nsaddr_list[0].sin_addr) != 1)
    {
      fprintf (stderr, "darts: %s is not an IPv4 address\n", server);
      goto out;
    }

  // no RES_USE_EDNS0: a second OPT record would be a format error
  st.options |= RES_RECURSE;

  // the default of 5 s x 3 tries reports an unreachable server after 15 s
  st.retrans = 2;
  st.retry = 2;

  qlen = res_nmkquery (&st, ns_o_query, owner, ns_c_in, qtype, NULL, 0, NULL,
                       query, (int)sizeof (query));
  if (qlen < 0)
    {
      fprintf (stderr, "darts: cannot build a query for %s\n", owner);
      goto out;
    }

  // DO=1 makes a validating resolver set AD (RFC 6840 section 5.7)
  qlen = append_opt (query, qlen, sizeof (query), EDNS_BUFSIZE, want_dnssec);
  if (qlen < 0)
    {
      fprintf (stderr, "darts: query too long for %s\n", owner);
      goto out;
    }

  alen = res_nsend (&st, query, qlen, ans, (int)anscap);

out:
  res_nclose (&st);
  return alen;
}

int
darts_resolve_a (const char *server, int port, const char *name, char *out_ip,
                 size_t outlen)
{
  uint8_t ans[ANSBUF];
  int alen;
  size_t pos;
  unsigned qdcount, ancount;

  alen = query_once (server, port, name, 1, 1, ans, sizeof (ans)); // type A
  if (alen < DNS_HDR || (ans[3] & 0x0F) != 0)
    {
      fprintf (stderr, "darts: no address for %s\n", name);
      return -1;
    }

  qdcount = (unsigned)((ans[4] << 8) | ans[5]);
  ancount = (unsigned)((ans[6] << 8) | ans[7]);
  pos = DNS_HDR;

  for (unsigned i = 0; i < qdcount; i++)
    {
      size_t n = name_skip (ans, (size_t)alen, pos);
      if (n == 0 || pos + n + 4 > (size_t)alen)
        {
          return -1;
        }
      pos += n + 4;
    }
  for (unsigned i = 0; i < ancount; i++)
    {
      size_t n = name_skip (ans, (size_t)alen, pos);
      uint16_t type, rdlen;

      if (n == 0 || pos + n + 10 > (size_t)alen)
        {
          return -1;
        }
      pos += n;
      type = (uint16_t)((ans[pos] << 8) | ans[pos + 1]);
      rdlen = (uint16_t)((ans[pos + 8] << 8) | ans[pos + 9]);
      pos += 10;
      if (pos + rdlen > (size_t)alen)
        {
          return -1;
        }
      if (type == 1 && rdlen == 4)
        {
          snprintf (out_ip, outlen, "%u.%u.%u.%u", ans[pos], ans[pos + 1],
                    ans[pos + 2], ans[pos + 3]);
          return 0;
        }
      pos += rdlen;
    }
  fprintf (stderr, "darts: %s has no A record\n", name);
  return -1;
}

static uint64_t
mono_ns (void)
{
  struct timespec ts;

  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void *
a_lookup_thread (void *arg)
{
  darts_addr_lookup_t *l = arg;

  l->rc = darts_resolve_a (l->server, l->port, l->name, l->ip, sizeof (l->ip));
  l->t_done_ns = mono_ns ();
  return NULL;
}

int
darts_resolve_a_start (darts_addr_lookup_t *l, const char *server, int port,
                       const char *name)
{
  memset (l, 0, sizeof (*l));
  l->rc = -1;
  snprintf (l->server, sizeof (l->server), "%s", server);
  l->port = port;
  snprintf (l->name, sizeof (l->name), "%s", name);
  l->t_start_ns = mono_ns ();
  if (pthread_create (&l->thread, NULL, a_lookup_thread, l) != 0)
    {
      fprintf (stderr, "darts: cannot start the address lookup\n");
      return -1;
    }
  l->started = true;
  return 0;
}

int
darts_resolve_a_join (darts_addr_lookup_t *l, char *out_ip, size_t outlen)
{
  if (!l->started)
    {
      return -1;
    }
  if (!l->joined)
    {
      pthread_join (l->thread, NULL);
      l->joined = true;
    }
  if (l->rc == 0 && out_ip != NULL)
    {
      snprintf (out_ip, outlen, "%s", l->ip);
    }
  return l->rc;
}

int
darts_resolve_svcb (const char *server, int port, const char *owner,
                    int want_dnssec, darts_answer_t *out)
{
  uint8_t ans[ANSBUF];
  int alen;
  size_t pos;
  int warned_multi = 0;
  unsigned qdcount, ancount;
  int ret = -1;

  memset (out, 0, sizeof (*out));

  alen = query_once (server, port, owner, DARTS_TYPE_SVCB, want_dnssec, ans,
                     sizeof (ans));
  if (alen < DNS_HDR)
    {
      fprintf (stderr, "darts: no usable response from %s:%d\n", server, port);
      return -1;
    }
  out->answer_len = (size_t)alen;

  out->rcode = ans[3] & 0x0F;
  out->ad = (ans[3] & 0x20) ? 1 : 0;
  out->truncated = (ans[2] & 0x02) ? 1 : 0;

  // an answer larger than EDNS_BUFSIZE cannot have arrived over UDP; the
  // tshark capture gives the observed transport
  out->used_tcp = (out->answer_len > EDNS_BUFSIZE) ? 1 : 0;

  qdcount = (unsigned)((ans[4] << 8) | ans[5]);
  ancount = (unsigned)((ans[6] << 8) | ans[7]);

  pos = DNS_HDR;
  for (unsigned i = 0; i < qdcount; i++)
    {
      size_t n = name_skip (ans, (size_t)alen, pos);
      if (n == 0 || pos + n + 4 > (size_t)alen)
        {
          fprintf (stderr, "darts: malformed question section\n");
          goto out;
        }
      pos += n + 4;
    }

  for (unsigned i = 0; i < ancount; i++)
    {
      size_t n = name_skip (ans, (size_t)alen, pos);
      uint16_t type, rdlen;
      uint32_t ttl;

      if (n == 0 || pos + n + 10 > (size_t)alen)
        {
          fprintf (stderr, "darts: malformed answer section\n");
          goto out;
        }
      pos += n;
      type = (uint16_t)((ans[pos] << 8) | ans[pos + 1]);
      ttl = ((uint32_t)ans[pos + 4] << 24) | ((uint32_t)ans[pos + 5] << 16)
            | ((uint32_t)ans[pos + 6] << 8) | (uint32_t)ans[pos + 7];
      rdlen = (uint16_t)((ans[pos + 8] << 8) | ans[pos + 9]);
      pos += 10;
      if (pos + rdlen > (size_t)alen)
        {
          fprintf (stderr, "darts: RR overruns the message\n");
          goto out;
        }

      if (type == DARTS_TYPE_SVCB && !out->have_svcb)
        {
          int found
              = svcb_find_secprofile (ans, (size_t)alen, pos, rdlen, out->value,
                                      sizeof (out->value), &out->value_len);

          if (found < 0)
            {
              fprintf (stderr, "darts: malformed SVCB RDATA\n");
              goto out;
            }
          out->have_svcb = 1;
          out->have_value = (found == 1);
          out->ttl = ttl;
        }
      else if (type == DARTS_TYPE_SVCB && out->have_svcb)
        {
          // one secprofile per RRset; DNSSEC and the owner name binding
          // rule out a forged second one, so it only gets a warning
          int found = svcb_find_secprofile (ans, (size_t)alen, pos, rdlen, NULL,
                                            0, NULL);

          if (found == 1 && !warned_multi)
            {
              fprintf (stderr, "darts: more than one secprofile in "
                               "this RRset; using the first\n");
              warned_multi = 1;
            }
        }
      pos += rdlen;
    }

  ret = 0;
out:
  return ret;
}
