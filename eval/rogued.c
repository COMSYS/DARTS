/**
 * @file
 *
 * @brief
 *     Hostile resolver for the rogue-resolver table that serves unsigned SVCB
 *     answers from a genzone variant zone and NXDOMAIN for every other query.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/wolfcrypt/coding.h>

#include <sys/socket.h>
#include <sys/types.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "darts_resolve.h" // DARTS_TYPE_SVCB
#include "darts_wire.h"

/**
 * @brief
 *     Maximum number of SVCB records loaded from the zone.
 */
#define MAX_RECORDS 64

/**
 * @brief
 *     Maximum SVCB RDATA length in octets.
 */
#define RDATA_MAX 8192

/**
 * @brief
 *     Maximum DNS message length in octets.
 */
#define MSG_MAX 16384

/**
 * @brief
 *     Length of the DNS header in octets.
 */
#define DNS_HDR 12

/**
 * @brief
 *     One SVCB record served by the resolver.
 */
typedef struct
{
  char owner[DARTS_NAME_WIRE_MAX];   /**< Owner in presentation format. */
  uint8_t wire[DARTS_NAME_WIRE_MAX]; /**< Owner in lowercase wire form. */
  size_t wirelen;                    /**< Length of wire in octets. */
  uint32_t ttl;                      /**< TTL served, in seconds. */
  uint8_t rdata[RDATA_MAX];          /**< SVCB RDATA. */
  size_t rdlen;                      /**< Length of rdata in octets. */
} rec_t;

/**
 * @brief
 *     Records loaded by load_zone().
 */
static rec_t records[MAX_RECORDS];

/**
 * @brief
 *     Number of entries in records.
 */
static int nrecords = 0;

/**
 * @brief
 *     Set the AD bit in every response (--set-ad).
 */
static bool set_ad = false;

/**
 * @brief
 *     Set by on_signal() to end the main loop.
 */
static volatile sig_atomic_t stop = 0;

/**
 * @brief
 *     Signal handler for SIGINT and SIGTERM; sets stop so that the main loop
 *     exits.
 *
 * @param sig
 *     The signal number (unused).
 */
static void
on_signal (int sig);

/**
 * @brief
 *     Build the SVCB RDATA of a record into r->rdata: SvcPriority (2 octets),
 *     TargetName in wire format, then the SvcParams in ascending key order.
 *     Only the two parameters genzone emits are supported, alpn (key 1, with
 *     a single alpn-id) and secprofile (key 13), which is all the variant
 *     zones contain.
 *
 * @param r
 *     Record whose rdata and rdlen are set.
 * @param priority
 *     SvcPriority.
 * @param target
 *     TargetName in presentation format.
 * @param alpn
 *     The alpn-id, or NULL or "" to omit the alpn parameter.
 * @param secprofile
 *     Decoded secprofile value.
 * @param seclen
 *     Length of secprofile in octets; 0 omits the secprofile parameter.
 * @return
 *     0 on success, -1 if the target name is invalid or the RDATA does not
 *     fit in r->rdata.
 */
static int
build_rdata (rec_t *r, int priority, const char *target, const char *alpn,
             const uint8_t *secprofile, size_t seclen);

/**
 * @brief
 *     Load the SVCB records of a genzone zone file into records.  Only lines
 *     that contain " SVCB " are read; their owner label, TTL, priority,
 *     target, alpn and base64 secprofile are parsed, and the owner is
 *     qualified with origin.  Lines that cannot be parsed are skipped.
 *
 * @param path
 *     Path of the zone file.
 * @param origin
 *     Zone origin appended to each owner label.
 * @param ttl_override
 *     TTL to serve for every record, or a negative value to keep the TTL
 *     from the zone file.
 * @return
 *     0 if at least one record was loaded, -1 otherwise.
 */
static int
load_zone (const char *path, const char *origin, long ttl_override);

/**
 * @brief
 *     Compute the length of the wire-format name that starts at pos, up to
 *     and including its root label or a compression pointer.
 *
 * @param msg
 *     DNS message.
 * @param msglen
 *     Length of msg in octets.
 * @param pos
 *     Offset of the name in msg.
 * @return
 *     The length of the name in octets, or 0 if it is malformed or runs past
 *     the end of the message.
 */
static size_t
name_skip (const uint8_t *msg, size_t msglen, size_t pos);

/**
 * @brief
 *     Lowercase the ASCII letters of a wire-format name in place, so that
 *     lookups are case-insensitive.
 *
 * @param w
 *     The name in wire format.
 * @param len
 *     Length of w in octets.
 */
static void
wire_lower (uint8_t *w, size_t len);

/**
 * @brief
 *     Find the client's advertised EDNS0 UDP buffer size by walking the
 *     answer, authority and additional sections for an OPT record.
 *
 * @param q
 *     The query message, at least DNS_HDR octets long.
 * @param qlen
 *     Length of q in octets.
 * @param after_question
 *     Offset of the first octet after the question section.
 * @return
 *     The buffer size from the OPT record, or 512 if there is none or the
 *     message is malformed.
 */
static uint16_t
query_bufsize (const uint8_t *q, size_t qlen, size_t after_question);

/**
 * @brief
 *     Build the response to a query.  A known owner queried for SVCB gets
 *     its record as the single answer; every other query gets NXDOMAIN.  RA
 *     is always set and AD is set with --set-ad.  Over UDP, an answer larger
 *     than the client's advertised buffer is replaced by an empty response
 *     with TC set.
 *
 * @param q
 *     The query message.
 * @param qlen
 *     Length of q in octets.
 * @param out
 *     Buffer that receives the response.
 * @param outcap
 *     Size of out in octets.
 * @param over_tcp
 *     true for a query received over TCP, which suppresses truncation: a TCP
 *     answer is never truncated, so the ML-DSA records are reachable over
 *     TCP.
 * @return
 *     The length of the response, or 0 if the query is unusable or the
 *     response does not fit in out.
 */
static size_t
build_response (const uint8_t *q, size_t qlen, uint8_t *out, size_t outcap,
                bool over_tcp);

static void
on_signal (int sig)
{
  (void)sig;
  stop = 1;
}

// zone

static int
build_rdata (rec_t *r, int priority, const char *target, const char *alpn,
             const uint8_t *secprofile, size_t seclen)
{
  uint8_t twire[DARTS_NAME_WIRE_MAX];
  size_t twirelen = 0, n = 0;

  if (darts_name_to_wire (target, twire, sizeof (twire), &twirelen) != 0)
    {
      return -1;
    }
  if (2 + twirelen + 4 + (alpn ? strlen (alpn) + 1 : 0) + 4 + seclen
      > sizeof (r->rdata))
    {
      return -1;
    }

  r->rdata[n++] = (uint8_t)(priority >> 8);
  r->rdata[n++] = (uint8_t)(priority & 0xFF);
  memcpy (r->rdata + n, twire, twirelen);
  n += twirelen;

  if (alpn != NULL && *alpn != '\0')
    {
      size_t l = strlen (alpn);

      r->rdata[n++] = 0x00; // key 1
      r->rdata[n++] = 0x01;
      r->rdata[n++] = (uint8_t)((l + 1) >> 8);
      r->rdata[n++] = (uint8_t)((l + 1) & 0xFF);
      r->rdata[n++] = (uint8_t)l; // one alpn-id
      memcpy (r->rdata + n, alpn, l);
      n += l;
    }

  if (seclen > 0)
    {
      r->rdata[n++] = 0x00; // key 13
      r->rdata[n++] = 0x0D;
      r->rdata[n++] = (uint8_t)(seclen >> 8);
      r->rdata[n++] = (uint8_t)(seclen & 0xFF);
      memcpy (r->rdata + n, secprofile, seclen);
      n += seclen;
    }

  r->rdlen = n;
  return 0;
}

static int
load_zone (const char *path, const char *origin, long ttl_override)
{
  FILE *f = fopen (path, "r");
  char line[16384];

  if (f == NULL)
    {
      fprintf (stderr, "rogued: cannot open %s\n", path);
      return -1;
    }

  while (fgets (line, sizeof (line), f) != NULL)
    {
      char label[256], target[256], alpn[64] = "";
      char *svcb, *sp, *end, *ap;
      long ttl = 300;
      int priority = 1;
      uint8_t secprofile[DARTS_VALUE_MAX];
      word32 seclen = 0;
      rec_t *r;

      svcb = strstr (line, " SVCB ");
      if (svcb == NULL)
        {
          continue;
        }
      if (nrecords >= MAX_RECORDS)
        {
          fprintf (stderr, "rogued: too many records in %s\n", path);
          break;
        }
      if (sscanf (line, "%255s %ld", label, &ttl) < 1)
        {
          continue;
        }
      if (sscanf (svcb + 6, "%d %255s", &priority, target) != 2)
        {
          continue;
        }

      // alpn="h2"
      ap = strstr (line, "alpn=\"");
      if (ap != NULL)
        {
          ap += 6;
          end = strchr (ap, '"');
          if (end != NULL && (size_t)(end - ap) < sizeof (alpn))
            {
              memcpy (alpn, ap, (size_t)(end - ap));
              alpn[end - ap] = '\0';
            }
        }

      sp = strstr (line, "secprofile=");
      if (sp != NULL)
        {
          size_t b64len;

          sp += strlen ("secprofile=");
          end = strpbrk (sp, " \t\r\n");
          b64len = (end != NULL) ? (size_t)(end - sp) : strlen (sp);
          seclen = (word32)sizeof (secprofile);
          if (Base64_Decode ((const byte *)sp, (word32)b64len, secprofile,
                             &seclen)
              != 0)
            {
              fprintf (stderr, "rogued: bad base64 for %s\n", label);
              continue;
            }
        }

      r = &records[nrecords];
      memset (r, 0, sizeof (*r));
      snprintf (r->owner, sizeof (r->owner), "%s.%s", label, origin);
      if (darts_name_to_wire (r->owner, r->wire, sizeof (r->wire), &r->wirelen)
          != 0)
        {
          continue;
        }
      r->ttl = (uint32_t)(ttl_override >= 0 ? ttl_override : ttl);

      if (build_rdata (r, priority, target, alpn, secprofile, (size_t)seclen)
          != 0)
        {
          fprintf (stderr, "rogued: cannot build RDATA for %s\n", r->owner);
          continue;
        }
      nrecords++;
    }
  fclose (f);

  if (nrecords == 0)
    {
      fprintf (stderr, "rogued: no SVCB records in %s\n", path);
      return -1;
    }
  return 0;
}

// answers

static size_t
name_skip (const uint8_t *msg, size_t msglen, size_t pos)
{
  size_t start = pos;

  while (pos < msglen)
    {
      uint8_t len = msg[pos];

      if ((len & 0xC0) == 0xC0)
        {
          return (pos + 1 < msglen) ? pos + 2 - start : 0;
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

static void
wire_lower (uint8_t *w, size_t len)
{
  size_t i = 0;

  while (i < len && w[i] != 0)
    {
      uint8_t l = w[i];

      for (size_t j = i + 1; j <= i + l && j < len; j++)
        {
          if (w[j] >= 'A' && w[j] <= 'Z')
            {
              w[j] = (uint8_t)(w[j] + 32);
            }
        }
      i += 1 + l;
    }
}

static uint16_t
query_bufsize (const uint8_t *q, size_t qlen, size_t after_question)
{
  unsigned arcount = (unsigned)((q[10] << 8) | q[11]);
  unsigned ancount = (unsigned)((q[6] << 8) | q[7]);
  unsigned nscount = (unsigned)((q[8] << 8) | q[9]);
  size_t pos = after_question;

  for (unsigned i = 0; i < ancount + nscount + arcount; i++)
    {
      size_t n = name_skip (q, qlen, pos);
      uint16_t type, rdlen;

      if (n == 0 || pos + n + 10 > qlen)
        {
          return 512;
        }
      pos += n;
      type = (uint16_t)((q[pos] << 8) | q[pos + 1]);
      rdlen = (uint16_t)((q[pos + 8] << 8) | q[pos + 9]);
      if (type == 41)
        {
          return (uint16_t)((q[pos + 2] << 8) | q[pos + 3]);
        }
      pos += 10 + rdlen;
    }
  return 512;
}

static size_t
build_response (const uint8_t *q, size_t qlen, uint8_t *out, size_t outcap,
                bool over_tcp)
{
  uint8_t qname[DARTS_NAME_WIRE_MAX];
  size_t qnamelen, pos, n;
  uint16_t qtype;
  const rec_t *hit = NULL;
  size_t len;
  uint16_t bufsize;

  if (qlen < DNS_HDR)
    {
      return 0;
    }
  n = name_skip (q, qlen, DNS_HDR);
  if (n == 0 || n > sizeof (qname) || DNS_HDR + n + 4 > qlen)
    {
      return 0;
    }
  memcpy (qname, q + DNS_HDR, n);
  qnamelen = n;
  wire_lower (qname, qnamelen);
  qtype = (uint16_t)((q[DNS_HDR + n] << 8) | q[DNS_HDR + n + 1]);
  pos = DNS_HDR + n + 4;

  for (int i = 0; i < nrecords; i++)
    {
      if (records[i].wirelen == qnamelen
          && memcmp (records[i].wire, qname, qnamelen) == 0)
        {
          hit = &records[i];
          break;
        }
    }

  // header: copy the ID, QR=1, RD echoed, RA=1
  if (outcap < pos)
    {
      return 0;
    }
  memcpy (out, q, pos);
  out[2] = (uint8_t)(0x80 | (q[2] & 0x01));          // QR | RD
  out[3] = (uint8_t)(0x80 | (set_ad ? 0x20 : 0x00)); // RA [| AD]
  out[6] = 0;
  out[7] = 0;
  out[8] = 0;
  out[9] = 0;
  out[10] = 0;
  out[11] = 0; // drop the client's OPT; we send none
  len = pos;

  if (hit == NULL || qtype != DARTS_TYPE_SVCB)
    {
      out[3] |= 0x03; // NXDOMAIN
      return len;
    }

  if (len + 2 + 10 + hit->rdlen > outcap)
    {
      return 0;
    }
  out[len++] = 0xC0; // pointer to the question's name
  out[len++] = 0x0C;
  out[len++] = (uint8_t)(DARTS_TYPE_SVCB >> 8);
  out[len++] = (uint8_t)(DARTS_TYPE_SVCB & 0xFF);
  out[len++] = 0x00;
  out[len++] = 0x01; // IN
  out[len++] = (uint8_t)(hit->ttl >> 24);
  out[len++] = (uint8_t)(hit->ttl >> 16);
  out[len++] = (uint8_t)(hit->ttl >> 8);
  out[len++] = (uint8_t)(hit->ttl & 0xFF);
  out[len++] = (uint8_t)(hit->rdlen >> 8);
  out[len++] = (uint8_t)(hit->rdlen & 0xFF);
  memcpy (out + len, hit->rdata, hit->rdlen);
  len += hit->rdlen;
  out[6] = 0;
  out[7] = 1; // ANCOUNT

  // Truncate an answer larger than the client's buffer; without TC the client
  // would not retry over TCP and the ML-DSA variants would never arrive.
  if (!over_tcp)
    {
      bufsize = query_bufsize (q, qlen, pos);
      if (len > bufsize)
        {
          memcpy (out, q, pos);
          out[2] = (uint8_t)(0x80 | 0x02 | (q[2] & 0x01)); // TC
          out[3] = (uint8_t)(0x80 | (set_ad ? 0x20 : 0x00));
          out[6] = out[7] = out[8] = out[9] = 0;
          out[10] = out[11] = 0;
          return pos;
        }
    }
  return len;
}

// main

/**
 * @brief
 *     Run the rogue resolver: load the SVCB records of a variant zone and
 *     answer DNS queries for them on 127.0.0.1 over UDP and TCP until SIGINT
 *     or SIGTERM.
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --zone FILE (zone file from genzone); --origin NAME (zone
 *     origin); --port N (listening port, default 5399); --ttl N (serve every
 *     record with this TTL); --set-ad (set the AD bit in every response).
 * @return
 *     0 after a clean shutdown, 1 on a usage error, a zone that yields no
 *     records, or a socket failure.
 */
int
main (int argc, char **argv)
{
  const char *zone = NULL, *origin = NULL;
  int port = 5399;
  long ttl_override = -1;
  int us = -1, ts = -1;
  struct sockaddr_in sa;
  struct pollfd pfd[2];

  for (int i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--zone") == 0 && i + 1 < argc)
        {
          zone = argv[++i];
        }
      else if (strcmp (argv[i], "--origin") == 0 && i + 1 < argc)
        {
          origin = argv[++i];
        }
      else if (strcmp (argv[i], "--port") == 0 && i + 1 < argc)
        {
          port = atoi (argv[++i]);
        }
      else if (strcmp (argv[i], "--ttl") == 0 && i + 1 < argc)
        {
          ttl_override = atol (argv[++i]);
        }
      else if (strcmp (argv[i], "--set-ad") == 0)
        {
          // a false claim of DNSSEC validation must not change the verdict
          set_ad = true;
        }
      else
        {
          fprintf (stderr, "usage: rogued --zone FILE --origin NAME "
                           "[--port N] [--ttl N] [--set-ad]\n");
          return 1;
        }
    }
  if (zone == NULL || origin == NULL)
    {
      fprintf (stderr, "usage: rogued --zone FILE --origin NAME "
                       "[--port N] [--ttl N] [--set-ad]\n");
      return 1;
    }

  if (load_zone (zone, origin, ttl_override) != 0)
    {
      return 1;
    }

  signal (SIGINT, on_signal);
  signal (SIGTERM, on_signal);

  memset (&sa, 0, sizeof (sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons ((uint16_t)port);
  sa.sin_addr.s_addr = htonl (INADDR_LOOPBACK);

  us = socket (AF_INET, SOCK_DGRAM, 0);
  ts = socket (AF_INET, SOCK_STREAM, 0);
  if (us < 0 || ts < 0)
    {
      perror ("rogued: socket");
      return 1;
    }
  {
    // rogue.sh restarts rogued per row; without SO_REUSEADDR the next bind
    // fails and the previous row's zone keeps answering, which can look like
    // a pass.
    int one = 1;
    setsockopt (ts, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));
    setsockopt (us, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one));
  }
  if (bind (us, (struct sockaddr *)&sa, sizeof (sa)) != 0
      || bind (ts, (struct sockaddr *)&sa, sizeof (sa)) != 0
      || listen (ts, 8) != 0)
    {
      perror ("rogued: bind");
      return 1;
    }

  fprintf (stderr, "rogued: %d records from %s, 127.0.0.1:%d%s\n", nrecords,
           zone, port, set_ad ? " (claiming AD)" : "");

  pfd[0].fd = us;
  pfd[0].events = POLLIN;
  pfd[1].fd = ts;
  pfd[1].events = POLLIN;

  while (!stop)
    {
      if (poll (pfd, 2, 200) <= 0)
        {
          continue;
        }

      if (pfd[0].revents & POLLIN)
        {
          uint8_t q[MSG_MAX], a[MSG_MAX];
          struct sockaddr_in from;
          socklen_t fromlen = sizeof (from);
          ssize_t qn;
          size_t an;

          qn = recvfrom (us, q, sizeof (q), 0, (struct sockaddr *)&from,
                         &fromlen);
          if (qn > 0)
            {
              an = build_response (q, (size_t)qn, a, sizeof (a), false);
              if (an > 0)
                {
                  sendto (us, a, an, 0, (struct sockaddr *)&from, fromlen);
                }
            }
        }

      if (pfd[1].revents & POLLIN)
        {
          uint8_t q[MSG_MAX], a[MSG_MAX + 2];
          uint8_t lenbuf[2];
          int c = accept (ts, NULL, NULL);
          ssize_t got;
          size_t want, an;

          if (c < 0)
            {
              continue;
            }
          if (read (c, lenbuf, 2) == 2)
            {
              want = (size_t)((lenbuf[0] << 8) | lenbuf[1]);
              if (want <= sizeof (q))
                {
                  size_t have = 0;

                  while (have < want)
                    {
                      got = read (c, q + have, want - have);
                      if (got <= 0)
                        {
                          break;
                        }
                      have += (size_t)got;
                    }
                  if (have == want)
                    {
                      an = build_response (q, want, a + 2, sizeof (a) - 2,
                                           true);
                      if (an > 0)
                        {
                          a[0] = (uint8_t)(an >> 8);
                          a[1] = (uint8_t)(an & 0xFF);
                          (void)!write (c, a, an + 2);
                        }
                    }
                }
            }
          close (c);
        }
    }

  close (us);
  close (ts);
  return 0;
}
