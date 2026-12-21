/**
 * @file
 *
 * @brief
 *     Canonical wire encoding of the DARTS secprofile SvcParam.  It has no
 *     wolfSSL dependency, so it can be unit-tested without the crypto library.
 */

#include "darts_wire.h"

#include <string.h>

/**
 * @brief
 *     Store a 16-bit value in network byte order.
 *
 * @param p
 *     Destination of at least 2 octets.
 * @param v
 *     Value to store.
 */
static void
put_u16 (uint8_t *p, uint16_t v);

/**
 * @brief
 *     Store a 64-bit value in network byte order.
 *
 * @param p
 *     Destination of at least 8 octets.
 * @param v
 *     Value to store.
 */
static void
put_u64 (uint8_t *p, uint64_t v);

/**
 * @brief
 *     Load a 16-bit value stored in network byte order.
 *
 * @param p
 *     Source of at least 2 octets.
 * @return
 *     The decoded value.
 */
static uint16_t
get_u16 (const uint8_t *p);

/**
 * @brief
 *     Load a 64-bit value stored in network byte order.
 *
 * @param p
 *     Source of at least 8 octets.
 * @return
 *     The decoded value.
 */
static uint64_t
get_u64 (const uint8_t *p);

/**
 * @brief
 *     Lowercase an ASCII letter for canonical name form; other octets are
 *     returned unchanged.
 *
 * @param c
 *     Octet to convert.
 * @return
 *     The lowercased octet.
 */
static uint8_t
lower (uint8_t c);

static void
put_u16 (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v);
}

static void
put_u64 (uint8_t *p, uint64_t v)
{
  for (int i = 0; i < 8; i++)
    {
      p[i] = (uint8_t)(v >> (56 - 8 * i));
    }
}

static uint16_t
get_u16 (const uint8_t *p)
{
  return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static uint64_t
get_u64 (const uint8_t *p)
{
  uint64_t v = 0;
  for (int i = 0; i < 8; i++)
    {
      v = (v << 8) | p[i];
    }
  return v;
}

static uint8_t
lower (uint8_t c)
{
  return (c >= 'A' && c <= 'Z') ? (uint8_t)(c - 'A' + 'a') : c;
}

int
darts_name_to_wire (const char *name, uint8_t *out, size_t outlen,
                    size_t *wirelen)
{
  size_t pos = 0;
  const char *p = name;

  if (name == NULL || out == NULL)
    {
      return -1;
    }

  // The root name is a single zero octet.
  if (p[0] == '\0' || (p[0] == '.' && p[1] == '\0'))
    {
      if (outlen < 1)
        {
          return -1;
        }
      out[0] = 0;
      if (wirelen != NULL)
        {
          *wirelen = 1;
        }
      return 0;
    }

  while (*p != '\0')
    {
      const char *dot = strchr (p, '.');
      size_t labellen = (dot != NULL) ? (size_t)(dot - p) : strlen (p);

      // Empty labels are malformed except after the trailing dot, which
      // strchr leaves as a zero-length final component.
      if (labellen == 0)
        {
          if (dot != NULL && dot[1] == '\0')
            {
              break;
            }
          return -1;
        }
      if (labellen > 63)
        {
          return -1;
        }
      if (pos + 1 + labellen + 1 > outlen)
        {
          return -1;
        }
      if (pos + 1 + labellen + 1 > DARTS_NAME_WIRE_MAX)
        {
          return -1;
        }

      out[pos++] = (uint8_t)labellen;
      for (size_t i = 0; i < labellen; i++)
        {
          out[pos++] = lower ((uint8_t)p[i]);
        }

      if (dot == NULL)
        {
          break;
        }
      p = dot + 1;
    }

  if (pos + 1 > outlen)
    {
      return -1;
    }
  out[pos++] = 0; // root label

  if (wirelen != NULL)
    {
      *wirelen = pos;
    }
  return 0;
}

void
darts_prefix_pack (const darts_prefix_t *p, uint8_t out[DARTS_PREFIX_LEN])
{
  // The protocol follows the version because it selects the binding that
  // fixes the rest of the layout.
  out[0] = p->version;
  put_u16 (out + 1, p->protocol);
  out[3] = p->integrity;
  out[4] = p->confidentiality;
  out[5] = p->kex;
  put_u16 (out + 6, p->cipher_suite);
  put_u16 (out + 8, p->group);
  put_u64 (out + 10, p->not_before);
  put_u64 (out + 18, p->not_after);
  put_u16 (out + 26, p->sig_alg);
}

int
darts_prefix_unpack (const uint8_t *in, size_t inlen, darts_prefix_t *p)
{
  if (inlen < DARTS_PREFIX_LEN)
    {
      return -1;
    }
  p->version = in[0];
  p->protocol = get_u16 (in + 1);
  p->integrity = in[3];
  p->confidentiality = in[4];
  p->kex = in[5];
  p->cipher_suite = get_u16 (in + 6);
  p->group = get_u16 (in + 8);
  p->not_before = get_u64 (in + 10);
  p->not_after = get_u64 (in + 18);
  p->sig_alg = get_u16 (in + 26);
  return 0;
}

int
darts_profile_msg (const char *owner, const darts_prefix_t *p, uint8_t *out,
                   size_t outlen, size_t *msglen)
{
  // context string including its terminating NUL
  const size_t ctxlen = sizeof (DARTS_CTX_PROFILE);
  uint8_t wire[DARTS_NAME_WIRE_MAX];
  size_t wirelen = 0;
  size_t need;

  if (darts_name_to_wire (owner, wire, sizeof (wire), &wirelen) != 0)
    {
      return -1;
    }

  need = ctxlen + wirelen + DARTS_PREFIX_LEN;
  if (need > outlen)
    {
      return -1;
    }

  memcpy (out, DARTS_CTX_PROFILE, ctxlen);
  memcpy (out + ctxlen, wire, wirelen);
  darts_prefix_pack (p, out + ctxlen + wirelen);

  if (msglen != NULL)
    {
      *msglen = need;
    }
  return 0;
}

int
darts_anchor_msg (const char *owner, uint64_t not_before, uint64_t not_after,
                  uint16_t sig_alg, const uint8_t *spki, size_t spki_len,
                  uint8_t *out, size_t outlen, size_t *msglen)
{
  const size_t ctxlen = sizeof (DARTS_CTX_ANCHOR);
  uint8_t wire[DARTS_NAME_WIRE_MAX];
  size_t wirelen = 0;
  size_t need, pos;

  if (spki_len > 0xFFFF)
    {
      return -1;
    }
  if (darts_name_to_wire (owner, wire, sizeof (wire), &wirelen) != 0)
    {
      return -1;
    }

  need = ctxlen + wirelen + 8 + 8 + 2 + 2 + spki_len;
  if (need > outlen)
    {
      return -1;
    }

  pos = 0;
  memcpy (out + pos, DARTS_CTX_ANCHOR, ctxlen);
  pos += ctxlen;
  memcpy (out + pos, wire, wirelen);
  pos += wirelen;
  put_u64 (out + pos, not_before);
  pos += 8;
  put_u64 (out + pos, not_after);
  pos += 8;
  put_u16 (out + pos, sig_alg);
  pos += 2;
  put_u16 (out + pos, (uint16_t)spki_len);
  pos += 2;
  memcpy (out + pos, spki, spki_len);
  pos += spki_len;

  if (msglen != NULL)
    {
      *msglen = pos;
    }
  return 0;
}

size_t
darts_sig_len (uint16_t sig_alg)
{
  switch (sig_alg)
    {
    case DARTS_SIG_ECDSA_P256:
      return 64; // raw r||s, fixed width
    case DARTS_SIG_ECDSA_P384:
      return 96; // raw r||s, fixed width
    case DARTS_SIG_MLDSA44:
      return 2420;
    case DARTS_SIG_MLDSA65:
      return 3309;
    case DARTS_SIG_MLDSA87:
      return 4627;
    default:
      return 0;
    }
}

bool
darts_proto_supported (uint16_t protocol)
{
  return protocol == DARTS_PROTO_TLS13 || protocol == DARTS_PROTO_DTLS13;
}

const char *
darts_proto_name (uint16_t protocol)
{
  switch (protocol)
    {
    case DARTS_PROTO_TLS13:
      return "TLS1.3";
    case DARTS_PROTO_DTLS13:
      return "DTLS1.3";
    case DARTS_PROTO_NONE:
      return "none";
    case DARTS_PROTO_QUIC1:
      return "QUICv1";
    default:
      return "unknown";
    }
}

const char *
darts_sig_name (uint16_t sig_alg)
{
  switch (sig_alg)
    {
    case DARTS_SIG_ECDSA_P256:
      return "ECDSA-P256";
    case DARTS_SIG_ECDSA_P384:
      return "ECDSA-P384";
    case DARTS_SIG_MLDSA44:
      return "ML-DSA-44";
    case DARTS_SIG_MLDSA65:
      return "ML-DSA-65";
    case DARTS_SIG_MLDSA87:
      return "ML-DSA-87";
    default:
      return "unknown";
    }
}
