/**
 * @file
 *
 * @brief
 *     The client's verdict logic declared in darts_decide.h.  The
 *     rogue-resolver table matches on the verdict strings, so their wording
 *     must stay stable.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <sys/stat.h>

#include <unistd.h>

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "darts_decide.h"
#include "darts_fetch.h"
#include "darts_metrics.h"
#include "darts_sign.h"
#include "darts_suite.h"

/**
 * @brief
 *     Record a verdict and its explanation in d.
 *
 * @param d
 *     Result to update.
 * @param v
 *     Verdict, one of the DARTS_* verdict values.
 * @param fmt
 *     printf-style format of the explanation, starting with the verdict word.
 * @return
 *     v, so that callers can return the result directly.
 */
static int
verdict (darts_decision_t *d, int v, const char *fmt, ...);

/**
 * @brief
 *     Write len octets at p to stderr as hex, 32 octets per line, preceded by
 *     a line naming what is dumped and its length.
 *
 * @param what
 *     Label for the header line.
 * @param p
 *     Octets to dump.
 * @param len
 *     Number of octets.
 */
static void
hexdump (const char *what, const uint8_t *p, size_t len);

/**
 * @brief
 *     Build the path of the certificate fingerprint file for owner in the
 *     anchor cache, <cachedir>/<owner>.fp.
 *
 * @param buf
 *     Output buffer.
 * @param buflen
 *     Size of buf in bytes.
 * @param c
 *     Client configuration, for the cache directory.
 * @param owner
 *     Owner name _<port>._<proto>.<name>.
 */
static void
fingerprint_path (char *buf, size_t buflen, const darts_decide_cfg_t *c,
                  const char *owner);

/**
 * @brief
 *     Read a 32-octet SHA-256 certificate fingerprint from path.
 *
 * @param path
 *     Fingerprint file.
 * @param out
 *     Receives the fingerprint.
 * @return
 *     0 if 32 octets were read, -1 if the file is missing or short.
 */
static int
read_fingerprint (const char *path, uint8_t out[32]);

/**
 * @brief
 *     Write a 32-octet SHA-256 certificate fingerprint to path.  A failure to
 *     open the file is ignored, because the fingerprint only serves to log
 *     certificate changes.
 *
 * @param path
 *     Fingerprint file.
 * @param fp
 *     Fingerprint to write.
 */
static void
write_fingerprint (const char *path, const uint8_t fp[32]);

/**
 * @brief
 *     Perform first contact: determine the service address, fetch the anchor
 *     container over TLS with the chain validated against c->ca, write it to
 *     cachepath, and store the certificate fingerprint in the cache.  The
 *     address is c->service_ip if set, else the result of the A lookup in
 *     c->addr, else a new A lookup of name.  A changed fingerprint is logged
 *     as a certificate change.
 *
 * @param c
 *     Client configuration.
 * @param service_port
 *     Port of the service.
 * @param owner
 *     Owner name _<port>._<proto>.<name>, which names the fingerprint file.
 * @param name
 *     Service name, used for the A lookup and as the TLS server name.
 * @param cachepath
 *     Path where the fetched anchor container is written.
 * @return
 *     0 on success, -1 on failure.
 */
static int
first_contact (const darts_decide_cfg_t *c, int service_port, const char *owner,
               const char *name, const char *cachepath);

/**
 * @brief
 *     Obtain a verified anchor for owner.  An anchor file or directory in
 *     the configuration takes precedence; its validity window is checked by
 *     the caller.  Otherwise a cached anchor that verifies and lies inside
 *     its window is used.  Otherwise, if first contact is enabled, the
 *     anchor is fetched from the service, cached and loaded.
 *
 * @param c
 *     Client configuration.
 * @param service_port
 *     Port of the service for first contact.
 * @param owner
 *     Owner name _<port>._<proto>.<name> that the anchor must bind.
 * @param name
 *     Service name, used at first contact.
 * @param certkey
 *     Certificate public key that verifies the anchor binding.
 * @param anchor
 *     Receives the anchor.
 * @param state
 *     Receives "pre-provisioned", "warm" or "cold", naming the path taken,
 *     for the report.
 * @param force_fetch
 *     Skip the configured and cached anchors and fetch a new one.
 * @return
 *     0 on success, 1 if the anchor does not verify for owner (a REJECT
 *     verdict), -1 on an error.
 */
static int
obtain_anchor (const darts_decide_cfg_t *c, int service_port, const char *owner,
               const char *name, darts_key_t *certkey, darts_anchor_t *anchor,
               const char **state, bool force_fetch);

void
darts_decide_defaults (darts_decide_cfg_t *cfg)
{
  memset (cfg, 0, sizeof (*cfg));
  cfg->cachedir = "out/anchor-cache";
  cfg->ca = "pki/ca.cert.pem";
  cfg->certkey = "pki/server.pub.der";
  cfg->resolver_ip = "127.0.0.1";
  cfg->resolver_port = 5301;
  cfg->want_dnssec = true;
  cfg->protocols = DARTS_PROTO_BIT (DARTS_PROTO_TLS13)
                   | DARTS_PROTO_BIT (DARTS_PROTO_DTLS13);
}

static int
verdict (darts_decision_t *d, int v, const char *fmt, ...)
{
  va_list ap;

  va_start (ap, fmt);
  vsnprintf (d->reason, sizeof (d->reason), fmt, ap);
  va_end (ap);
  d->verdict = v;
  return v;
}

static void
hexdump (const char *what, const uint8_t *p, size_t len)
{
  fprintf (stderr, "%s (%zu octets)\n", what, len);
  for (size_t i = 0; i < len; i++)
    {
      fprintf (stderr, "%02x", p[i]);
      if ((i + 1) % 32 == 0 || i + 1 == len)
        {
          fprintf (stderr, "\n");
        }
    }
}

static void
fingerprint_path (char *buf, size_t buflen, const darts_decide_cfg_t *c,
                  const char *owner)
{
  snprintf (buf, buflen, "%s/%s.fp", c->cachedir, owner);
}

static int
read_fingerprint (const char *path, uint8_t out[32])
{
  FILE *f = fopen (path, "rb");
  size_t n;

  if (f == NULL)
    {
      return -1;
    }
  n = fread (out, 1, 32, f);
  fclose (f);
  return (n == 32) ? 0 : -1;
}

static void
write_fingerprint (const char *path, const uint8_t fp[32])
{
  FILE *f = fopen (path, "wb");

  if (f != NULL)
    {
      fwrite (fp, 1, 32, f);
      fclose (f);
    }
}

static int
first_contact (const darts_decide_cfg_t *c, int service_port, const char *owner,
               const char *name, const char *cachepath)
{
  char ip[64];
  char fppath[1024];
  uint8_t fp[32], oldfp[32];

  if (c->service_ip != NULL)
    {
      snprintf (ip, sizeof (ip), "%s", c->service_ip);
    }
  else if (c->addr != NULL)
    {
      if (darts_resolve_a_join (c->addr, ip, sizeof (ip)) != 0)
        {
          return -1;
        }
    }
  else if (darts_resolve_a (c->resolver_ip, c->resolver_port, name, ip,
                            sizeof (ip))
           != 0)
    {
      return -1;
    }

  if (darts_anchor_fetch (ip, service_port, name, c->ca, cachepath, fp) != 0)
    {
      return -1;
    }

  // A changed certificate is a rotation or a mis-issued certificate; we log it
  // because a compromised CA defeats this anchor.
  fingerprint_path (fppath, sizeof (fppath), c, owner);
  if (read_fingerprint (fppath, oldfp) == 0
      && memcmp (oldfp, fp, sizeof (fp)) != 0)
    {
      fprintf (stderr, "darts: the service certificate changed; "
                       "the cached anchor was replaced\n");
    }
  write_fingerprint (fppath, fp);
  return 0;
}

static int
obtain_anchor (const darts_decide_cfg_t *c, int service_port, const char *owner,
               const char *name, darts_key_t *certkey, darts_anchor_t *anchor,
               const char **state, bool force_fetch)
{
  char cachepath[1024], path[1024];
  uint64_t now = (uint64_t)time (NULL);
  int v;

  snprintf (cachepath, sizeof (cachepath), "%s/%s.anchor", c->cachedir, owner);

  // an explicitly supplied anchor takes precedence
  if (!force_fetch && (c->anchorfile != NULL || c->anchordir != NULL))
    {
      if (c->anchorfile != NULL)
        {
          snprintf (path, sizeof (path), "%s", c->anchorfile);
        }
      else
        {
          snprintf (path, sizeof (path), "%s/%s.anchor", c->anchordir, owner);
        }
      *state = "pre-provisioned";
      return darts_anchor_load (path, owner, certkey, anchor);
    }

  // no cache entry at first contact is the normal case and is not reported
  if (!force_fetch && access (cachepath, R_OK) == 0)
    {
      v = darts_anchor_load (cachepath, owner, certkey, anchor);
      if (v == 0 && darts_anchor_valid_now (anchor, now, DARTS_SKEW))
        {
          *state = "warm";
          return 0;
        }
      // An expired or unverifiable cached anchor leads to a new bootstrap and
      // no verdict.  Only a failure after a fresh fetch counts.
    }

  if (!c->fetch)
    {
      fprintf (stderr, "darts: no usable anchor and first contact is not "
                       "enabled (--anchor-fetch)\n");
      return -1;
    }

  mkdir (c->cachedir, 0700); // may exist already; the write below checks
  if (first_contact (c, service_port, owner, name, cachepath) != 0)
    {
      return -1;
    }
  *state = "cold";
  return darts_anchor_load (cachepath, owner, certkey, anchor);
}

int
darts_decide (const darts_decide_cfg_t *cfg, const char *name, int svcport,
              const char *proto, darts_decision_t *d)
{
  darts_anchor_t anchor;
  darts_key_t *certkey = NULL, *dartskey = NULL;
  uint8_t msg[1024];
  size_t msglen = 0, want;
  uint64_t now, t0, t1;
  int service_port;
  int rc, v;

  memset (d, 0, sizeof (*d));
  d->anchor_state = "none";
  d->verdict = DARTS_ERROR;

  service_port = (cfg->service_port != 0) ? cfg->service_port : svcport;
  snprintf (d->owner, sizeof (d->owner), "_%d._%s.%s", svcport, proto, name);

  t0 = darts_now_ns ();

  // resolve

  t1 = darts_now_ns ();
  v = darts_resolve_svcb (cfg->resolver_ip, cfg->resolver_port, d->owner,
                          cfg->want_dnssec, &d->ans);
  d->t_dns_ns = darts_now_ns () - t1;
  if (v != 0)
    {
      rc = verdict (d, DARTS_ERROR, "ERROR   no usable response from %s:%d",
                    cfg->resolver_ip, cfg->resolver_port);
      goto out;
    }

  if (d->ans.rcode != 0)
    {
      // Every DNS failure degrades to full TLS, the client's default, so that
      // breaking DNSSEC validation cannot cause an outage.  SERVFAIL gets its
      // own reason because it indicates an attack on the distribution layer.
      if (d->ans.rcode == 2)
        {
          rc = verdict (d, DARTS_FALLBACK,
                        "FALLBACK SERVFAIL: the resolver could "
                        "not validate -> full TLS");
        }
      else if (d->ans.rcode == 3)
        {
          rc = verdict (d, DARTS_FALLBACK,
                        "FALLBACK NXDOMAIN: no profile for this "
                        "endpoint -> full TLS");
        }
      else
        {
          rc = verdict (d, DARTS_FALLBACK, "FALLBACK DNS rcode %d -> full TLS",
                        d->ans.rcode);
        }
      goto out;
    }
  if (!d->ans.have_svcb)
    {
      rc = verdict (d, DARTS_FALLBACK, "FALLBACK no SVCB record -> full TLS");
      goto out;
    }
  if (!d->ans.have_value)
    {
      rc = verdict (d, DARTS_FALLBACK,
                    "FALLBACK SVCB without secprofile -> full TLS");
      goto out;
    }

  // parse

  if (d->ans.value_len < DARTS_PREFIX_LEN
      || darts_prefix_unpack (d->ans.value, d->ans.value_len, &d->profile) != 0)
    {
      rc = verdict (d, DARTS_FALLBACK,
                    "FALLBACK malformed secprofile (%zu octets) "
                    "-> full TLS",
                    d->ans.value_len);
      goto out;
    }
  d->have_profile = true;

  if (d->profile.version != DARTS_VERSION)
    {
      // an unknown version degrades safely to full TLS
      rc = verdict (d, DARTS_FALLBACK, "FALLBACK unknown version -> full TLS");
      goto out;
    }

  // A profile for a protocol the client does not speak does not apply, so the
  // client falls back.  Checked before the signature to avoid a needless
  // ML-DSA verification.
  {
    uint32_t speakable = cfg->protocols;

    if (speakable == 0)
      {
        speakable = DARTS_PROTO_BIT (DARTS_PROTO_TLS13)
                    | DARTS_PROTO_BIT (DARTS_PROTO_DTLS13);
      }
    if (d->profile.protocol > 31
        || (speakable & DARTS_PROTO_BIT (d->profile.protocol)) == 0)
      {
        rc = verdict (d, DARTS_FALLBACK,
                      "FALLBACK profile is for %s (%u), "
                      "not spoken here -> full TLS",
                      darts_proto_name (d->profile.protocol),
                      d->profile.protocol);
        goto out;
      }
  }

  want = darts_sig_len (d->profile.sig_alg);
  if (want == 0 || d->ans.value_len != DARTS_PREFIX_LEN + want)
    {
      rc = verdict (d, DARTS_FALLBACK,
                    "FALLBACK signature length %zu, expected %zu",
                    d->ans.value_len - DARTS_PREFIX_LEN, want);
      goto out;
    }

  // anchor

  certkey = darts_cert_key_load (cfg->certkey);
  if (certkey == NULL)
    {
      rc = verdict (d, DARTS_ERROR, "ERROR   no usable certificate key");
      goto out;
    }

  t1 = darts_now_ns ();
  v = obtain_anchor (cfg, service_port, d->owner, name, certkey, &anchor,
                     &d->anchor_state, false);
  d->t_anchor_ns = darts_now_ns () - t1;
  if (v < 0)
    {
      rc = verdict (d, DARTS_ERROR, "ERROR   no usable anchor");
      goto out;
    }
  if (v != 0)
    {
      rc = verdict (d, DARTS_REJECT,
                    "REJECT  anchor binding does not verify for this "
                    "endpoint");
      goto out;
    }

  now = (uint64_t)time (NULL);
  if (!darts_anchor_valid_now (&anchor, now, DARTS_SKEW))
    {
      rc = verdict (d, DARTS_REJECT,
                    "REJECT  anchor outside its own window "
                    "(%llu..%llu, now %llu)",
                    (unsigned long long)anchor.not_before,
                    (unsigned long long)anchor.not_after,
                    (unsigned long long)now);
      goto out;
    }

  for (;;)
    {
      // the anchor authorizes one key for one algorithm
      if (anchor.sig_alg != d->profile.sig_alg)
        {
          rc = verdict (d, DARTS_REJECT,
                        "REJECT  record is %s but the anchor "
                        "authorises %s",
                        darts_sig_name (d->profile.sig_alg),
                        darts_sig_name (anchor.sig_alg));
          goto out;
        }

      darts_key_free (dartskey);
      dartskey = darts_anchor_key (&anchor);
      if (dartskey == NULL)
        {
          rc = verdict (d, DARTS_ERROR,
                        "ERROR   anchor carries an unusable "
                        "public key");
          goto out;
        }

      // verify the record

      if (darts_profile_msg (d->owner, &d->profile, msg, sizeof (msg), &msglen)
          != 0)
        {
          rc = verdict (d, DARTS_ERROR,
                        "ERROR   cannot rebuild the signed "
                        "message");
          goto out;
        }
      if (cfg->dump_msg)
        {
          hexdump ("signed message", msg, msglen);
        }

      t1 = darts_now_ns ();
      {
        uint64_t c0 = darts_cpu_ns ();

        v = darts_verify (dartskey, msg, msglen,
                          d->ans.value + DARTS_PREFIX_LEN, want);
        d->t_verify_cpu_ns = darts_cpu_ns () - c0;
      }
      d->t_verify_ns = darts_now_ns () - t1;

      if (v < 0)
        {
          rc = verdict (d, DARTS_ERROR, "ERROR   verification could not run");
          goto out;
        }
      if (v == 0)
        {
          break;
        }

      // A failed signature with DNSSEC validated is likely a key rotation, so
      // re-bootstrap once.  Requiring AD keeps a forged signature from forcing
      // a TLS fetch on demand.
      if (d->ans.ad && cfg->fetch && !d->rebootstrapped)
        {
          d->rebootstrapped = true;
          fprintf (stderr, "darts: signature failed against the cached "
                           "anchor but DNSSEC validated; re-bootstrapping "
                           "once\n");
          t1 = darts_now_ns ();
          v = obtain_anchor (cfg, service_port, d->owner, name, certkey,
                             &anchor, &d->anchor_state, true);
          d->t_anchor_ns += darts_now_ns () - t1;
          if (v == 0 && darts_anchor_valid_now (&anchor, now, DARTS_SKEW))
            {
              continue;
            }
        }
      rc = verdict (d, DARTS_REJECT,
                    "REJECT  bad signature for this owner name");
      goto out;
    }

  // window and floor

  if (now + DARTS_SKEW < d->profile.not_before)
    {
      rc = verdict (d, DARTS_REJECT,
                    "REJECT  not yet valid (window %llu..%llu, "
                    "now %llu)",
                    (unsigned long long)d->profile.not_before,
                    (unsigned long long)d->profile.not_after,
                    (unsigned long long)now);
      goto out;
    }
  if (now > d->profile.not_after + DARTS_SKEW)
    {
      rc = verdict (
          d, DARTS_REJECT, "REJECT  expired (window %llu..%llu, now %llu)",
          (unsigned long long)d->profile.not_before,
          (unsigned long long)d->profile.not_after, (unsigned long long)now);
      goto out;
    }

  // Without a protocol binding there is no registry for the levels and
  // codepoints, so DARTS_PROTO_NONE must carry an all-zero profile.  This also
  // catches a generator that left `protocol` unset.
  if (d->profile.protocol == DARTS_PROTO_NONE
      && (d->profile.integrity != DARTS_INTEG_NONE
          || d->profile.confidentiality != DARTS_CONF_NONE
          || d->profile.kex != DARTS_KEX_NONE || d->profile.cipher_suite != 0
          || d->profile.group != 0))
    {
      rc = verdict (d, DARTS_REJECT,
                    "REJECT  no security protocol, but the "
                    "profile is not zero (i=%u c=%u k=%u "
                    "suite=0x%04x group=0x%04x)",
                    d->profile.integrity, d->profile.confidentiality,
                    d->profile.kex, d->profile.cipher_suite, d->profile.group);
      goto out;
    }

  // A pinned suite determines the levels, so derive them and compare with the
  // claim; otherwise integrity=2 with CCM_8 would pass both the floor and the
  // readback.
  if (d->profile.cipher_suite != DARTS_SUITE_ANY)
    {
      uint8_t si = 0, sc = 0;

      if (darts_suite_levels (d->profile.cipher_suite, &si, &sc) != 0)
        {
          rc = verdict (d, DARTS_FALLBACK,
                        "FALLBACK suite 0x%04x is unknown here "
                        "-> full TLS",
                        d->profile.cipher_suite);
          goto out;
        }
      if (si != d->profile.integrity || sc != d->profile.confidentiality)
        {
          rc = verdict (d, DARTS_REJECT,
                        "REJECT  profile claims integrity=%u "
                        "confidentiality=%u but suite 0x%04x (%s) "
                        "gives %u/%u",
                        d->profile.integrity, d->profile.confidentiality,
                        d->profile.cipher_suite,
                        darts_suite_iana (d->profile.cipher_suite), si, sc);
          goto out;
        }
    }
  if (d->profile.group != DARTS_GROUP_ANY
      && d->profile.protocol != DARTS_PROTO_NONE)
    {
      uint8_t gk = 0;

      // A group the client cannot grade leaves the kex claim unverified, so
      // the client falls back as for an unknown suite.
      if (darts_group_kex (d->profile.group, &gk) != 0)
        {
          rc = verdict (d, DARTS_FALLBACK,
                        "FALLBACK group 0x%04x is unknown here "
                        "-> full TLS",
                        d->profile.group);
          goto out;
        }
      if (gk != d->profile.kex)
        {
          rc = verdict (d, DARTS_REJECT,
                        "REJECT  profile claims kex=%u but group "
                        "0x%04x (%s) gives %u",
                        d->profile.kex, d->profile.group,
                        darts_group_iana (d->profile.group), gk);
          goto out;
        }
    }

  // every dimension must clear its own floor
  static const struct
  {
    const char *name;
    size_t off;   // into darts_prefix_t
    size_t floor; // into darts_decide_cfg_t
  } dims[] = {
    { "integrity", offsetof (darts_prefix_t, integrity),
      offsetof (darts_decide_cfg_t, min_integrity) },
    { "confidentiality", offsetof (darts_prefix_t, confidentiality),
      offsetof (darts_decide_cfg_t, min_confidentiality) },
    { "kex", offsetof (darts_prefix_t, kex),
      offsetof (darts_decide_cfg_t, min_kex) },
  };

  for (size_t i = 0; i < sizeof (dims) / sizeof (dims[0]); i++)
    {
      unsigned have
          = *(const uint8_t *)((const char *)&d->profile + dims[i].off);
      int floor = *(const int *)((const char *)cfg + dims[i].floor);

      if ((int)have < floor)
        {
          rc = verdict (d, DARTS_REJECT,
                        "REJECT  %s %u below the required "
                        "floor %d",
                        dims[i].name, have, floor);
          goto out;
        }
    }

  d->revalidate
      = (d->ans.ttl < DARTS_MIN_REVALIDATE) ? DARTS_MIN_REVALIDATE : d->ans.ttl;
  rc = verdict (d, DARTS_ACCEPT,
                "ACCEPT  %s suite=0x%04x group=0x%04x ttl=%u "
                "revalidate=%us ad=%d %s anchor=%s (%zu octets)",
                darts_proto_name (d->profile.protocol), d->profile.cipher_suite,
                d->profile.group, d->ans.ttl, d->revalidate, d->ans.ad,
                d->ans.used_tcp ? "tcp" : "udp", d->anchor_state,
                d->ans.answer_len);

out:
  darts_key_free (dartskey);
  darts_key_free (certkey);
  d->t_total_ns = darts_now_ns () - t0;
  return rc;
}
