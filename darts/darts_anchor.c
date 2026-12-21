/**
 * @file
 *
 * @brief
 *     Parsing and verification of anchor files and certificate keys.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "darts_anchor.h"

/**
 * @brief
 *     Length of each u32 length field in the anchor container that genzone
 *     writes: u32 bloblen, blob, u32 siglen, signature.
 */
#define HDR 4

/**
 * @brief
 *     Read a big-endian 32-bit integer.
 *
 * @param p
 *     Pointer to four octets.
 * @return
 *     The decoded value.
 */
static uint32_t
get_u32 (const uint8_t *p);

/**
 * @brief
 *     Read a big-endian 64-bit integer.
 *
 * @param p
 *     Pointer to eight octets.
 * @return
 *     The decoded value.
 */
static uint64_t
get_u64 (const uint8_t *p);

/**
 * @brief
 *     Read a whole file into a newly allocated buffer, which has one spare
 *     byte at the end.
 *
 * @param path
 *     File to read.
 * @param len
 *     Receives the file length on success.
 * @return
 *     The buffer, which the caller frees, or NULL on failure.
 */
static uint8_t *
read_file (const char *path, size_t *len);

static uint32_t
get_u32 (const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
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

static uint8_t *
read_file (const char *path, size_t *len)
{
  FILE *f = fopen (path, "rb");
  uint8_t *buf;
  long sz;

  if (f == NULL)
    {
      return NULL;
    }
  if (fseek (f, 0, SEEK_END) != 0 || (sz = ftell (f)) < 0
      || fseek (f, 0, SEEK_SET) != 0)
    {
      fclose (f);
      return NULL;
    }
  buf = malloc ((size_t)sz + 1);
  if (buf == NULL)
    {
      fclose (f);
      return NULL;
    }
  if (fread (buf, 1, (size_t)sz, f) != (size_t)sz)
    {
      free (buf);
      fclose (f);
      return NULL;
    }
  fclose (f);
  *len = (size_t)sz;
  return buf;
}

int
darts_anchor_load (const char *path, const char *owner, darts_key_t *certkey,
                   darts_anchor_t *out)
{
  uint8_t *file = NULL;
  size_t filelen = 0;
  const uint8_t *blob, *sig;
  size_t bloblen, siglen, off, ctxlen;
  uint8_t rebuilt[4096];
  size_t rebuiltlen = 0;
  uint16_t spki_len;
  uint8_t namewire[DARTS_NAME_WIRE_MAX];
  size_t namelen = 0;
  int v, ret = -1;

  memset (out, 0, sizeof (*out));

  file = read_file (path, &filelen);
  if (file == NULL)
    {
      fprintf (stderr, "darts: cannot read %s\n", path);
      return -1;
    }
  if (filelen < HDR)
    {
      goto malformed;
    }
  bloblen = get_u32 (file);
  if (bloblen > filelen || filelen - HDR < bloblen
      || filelen - HDR - bloblen < HDR)
    {
      goto malformed;
    }
  blob = file + HDR;
  siglen = get_u32 (blob + bloblen);
  if (filelen - HDR - bloblen - HDR != siglen)
    {
      goto malformed;
    }
  sig = blob + bloblen + HDR;

  // the owner name comes from the caller, never from the file
  if (darts_name_to_wire (owner, namewire, sizeof (namewire), &namelen) != 0)
    {
      fprintf (stderr, "darts: malformed owner name %s\n", owner);
      goto out;
    }
  ctxlen = strlen (DARTS_CTX_ANCHOR) + 1;
  if (bloblen < ctxlen + namelen + 8 + 8 + 2 + 2)
    {
      goto malformed;
    }
  if (memcmp (blob, DARTS_CTX_ANCHOR, ctxlen) != 0
      || memcmp (blob + ctxlen, namewire, namelen) != 0)
    {
      ret = 1; // well-formed, but not for this endpoint
      goto out;
    }

  off = ctxlen + namelen;
  out->not_before = get_u64 (blob + off);
  out->not_after = get_u64 (blob + off + 8);
  out->sig_alg = (uint16_t)((blob[off + 16] << 8) | blob[off + 17]);
  spki_len = (uint16_t)((blob[off + 18] << 8) | blob[off + 19]);
  off += 20;

  if (bloblen - off != spki_len || spki_len > sizeof (out->spki))
    {
      goto malformed;
    }
  memcpy (out->spki, blob + off, spki_len);
  out->spki_len = spki_len;

  // a mismatch between genzone's builder and this parser would otherwise
  // look like an attack, with every anchor failing to verify
  if (darts_anchor_msg (owner, out->not_before, out->not_after, out->sig_alg,
                        out->spki, out->spki_len, rebuilt, sizeof (rebuilt),
                        &rebuiltlen)
      != 0)
    {
      goto malformed;
    }
  if (rebuiltlen != bloblen || memcmp (rebuilt, blob, bloblen) != 0)
    {
      goto malformed;
    }

  v = darts_verify (certkey, blob, bloblen, sig, siglen);
  if (v < 0)
    {
      goto out;
    }
  ret = (v == 0) ? 0 : 1;
  goto out;

malformed:
  fprintf (stderr, "darts: %s is not a well-formed anchor\n", path);
  ret = -1;
out:
  free (file);
  if (ret != 0)
    {
      memset (out, 0, sizeof (*out));
    }
  return ret;
}

int
darts_anchor_valid_now (const darts_anchor_t *a, uint64_t now, int skew)
{
  if (now + (uint64_t)skew < a->not_before)
    {
      return 0;
    }
  if (now > a->not_after + (uint64_t)skew)
    {
      return 0;
    }
  return 1;
}

darts_key_t *
darts_anchor_key (const darts_anchor_t *a)
{
  return darts_key_from_spki (a->sig_alg, a->spki, a->spki_len);
}

darts_key_t *
darts_cert_key_load (const char *path)
{
  uint8_t *buf;
  size_t len = 0;
  darts_key_t *k;

  buf = read_file (path, &len);
  if (buf == NULL)
    {
      fprintf (stderr, "darts: cannot read %s\n", path);
      return NULL;
    }
  // ECDSA P-384 by default, P-256 for the reference, ML-DSA-87 for the
  // fully post-quantum endpoint
  k = darts_key_from_spki_any (buf, len);
  if (k == NULL)
    {
      fprintf (stderr,
               "darts: %s is not an ECDSA P-256/P-384 or ML-DSA "
               "SubjectPublicKeyInfo (openssl pkey -pubout -outform DER)\n",
               path);
    }
  free (buf);
  return k;
}
