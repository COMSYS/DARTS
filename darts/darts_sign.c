/**
 * @file
 *
 * @brief
 *     wolfSSL-backed keys, signing and verification for DARTS, and the key
 *     container format of darts_key_save.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>

#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "darts_sign.h"

/**
 * @brief
 *     Magic and format version of the key container written by
 *     darts_key_save.
 */
#define KEYFILE_MAGIC "DKEY" /**< First four octets of a key file. */
#define KEYFILE_VERSION 1    /**< Container format version. */

/**
 * @brief
 *     Largest SPKI emitted: the 2592-octet ML-DSA-87 public key plus ASN.1
 *     overhead.
 */
#define SPKI_MAX 2700

/**
 * @brief
 *     Key handle behind darts_key_t.  Exactly one of ecc and mldsa is in use,
 *     selected by is_mldsa.
 */
struct darts_key
{
  uint16_t sig_alg;  /**< DARTS signature algorithm. */
  int is_mldsa;      /**< Nonzero for ML-DSA, zero for ECDSA. */
  ecc_key ecc;       /**< ECDSA key. */
  wc_MlDsaKey mldsa; /**< ML-DSA key. */
  int have_key;      /**< A public key is loaded. */
  int have_private;  /**< The private key is loaded as well. */
  WC_RNG rng;        /**< Random number generator for keys and signing. */
  int have_rng;      /**< rng is initialized. */
};

/**
 * @brief
 *     Map a DARTS sig_alg to the wolfSSL ML-DSA level.  The mapping is a
 *     table because wolfSSL uses WC_ML_DSA_44 = 2, WC_ML_DSA_65 = 3 and
 *     WC_ML_DSA_87 = 5.  Arithmetic on the DARTS 2/3/4 encoding would
 *     select ML-DSA-65 where ML-DSA-87 was meant, and the only symptom
 *     would be a signature of the wrong length.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     The wolfSSL ML-DSA level, or -1 if sig_alg is not ML-DSA.
 */
static int
mldsa_level (uint16_t sig_alg);

/**
 * @brief
 *     Report the ECDSA field size, which is also the width of each half of
 *     a raw r||s signature.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     32 for P-256, 48 for P-384, 0 for any other algorithm.
 */
static int
ec_half (uint16_t sig_alg);

/**
 * @brief
 *     Report the wolfSSL curve identifier for an ECDSA algorithm.
 *
 * @param sig_alg
 *     DARTS signature algorithm.
 * @return
 *     ECC_SECP384R1 for P-384, ECC_SECP256R1 for any other value.
 */
static int
ec_curve (uint16_t sig_alg);

/**
 * @brief
 *     Hash msg with the digest paired with the curve (FIPS 186-5): SHA-256
 *     for P-256 and SHA-384 for P-384.
 *
 * @param sig_alg
 *     DARTS signature algorithm; any value other than P-384 uses SHA-256.
 * @param msg
 *     Message to hash.
 * @param msglen
 *     Length of msg in octets.
 * @param hash
 *     Output buffer of WC_SHA384_DIGEST_SIZE octets.
 * @return
 *     The digest length in octets, or -1 on a hashing failure.
 */
static int
ec_digest (uint16_t sig_alg, const uint8_t *msg, size_t msglen,
           uint8_t hash[WC_SHA384_DIGEST_SIZE]);

/**
 * @brief
 *     Determine the DARTS sig_alg of an initialized ECC key from its field
 *     size.
 *
 * @param ecc
 *     Initialized ECC key.
 * @return
 *     DARTS_SIG_ECDSA_P256 or DARTS_SIG_ECDSA_P384, or 0 for another curve.
 */
static uint16_t
ec_alg_of (ecc_key *ecc);

/**
 * @brief
 *     Store a 32-bit value in network byte order.
 *
 * @param p
 *     Destination of at least 4 octets.
 * @param v
 *     Value to store.
 */
static void
put_u32 (uint8_t *p, uint32_t v);

/**
 * @brief
 *     Load a 32-bit value stored in network byte order.
 *
 * @param p
 *     Source of at least 4 octets.
 * @return
 *     The decoded value.
 */
static uint32_t
get_u32 (const uint8_t *p);

/**
 * @brief
 *     Read a whole file into a newly allocated buffer.  The caller frees
 *     the buffer.
 *
 * @param path
 *     File to read.
 * @param len
 *     Receives the file length in octets.
 * @return
 *     The buffer, or NULL if the file cannot be opened, sized or read.
 */
static uint8_t *
read_file (const char *path, size_t *len);

static int
mldsa_level (uint16_t sig_alg)
{
  switch (sig_alg)
    {
    case DARTS_SIG_MLDSA44:
      return WC_ML_DSA_44;
    case DARTS_SIG_MLDSA65:
      return WC_ML_DSA_65;
    case DARTS_SIG_MLDSA87:
      return WC_ML_DSA_87;
    default:
      return -1;
    }
}

static int
ec_half (uint16_t sig_alg)
{
  switch (sig_alg)
    {
    case DARTS_SIG_ECDSA_P256:
      return 32;
    case DARTS_SIG_ECDSA_P384:
      return 48;
    default:
      return 0;
    }
}

static int
ec_curve (uint16_t sig_alg)
{
  return sig_alg == DARTS_SIG_ECDSA_P384 ? ECC_SECP384R1 : ECC_SECP256R1;
}

static int
ec_digest (uint16_t sig_alg, const uint8_t *msg, size_t msglen,
           uint8_t hash[WC_SHA384_DIGEST_SIZE])
{
  if (sig_alg == DARTS_SIG_ECDSA_P384)
    {
      return wc_Sha384Hash (msg, (word32)msglen, hash) == 0
                 ? WC_SHA384_DIGEST_SIZE
                 : -1;
    }
  return wc_Sha256Hash (msg, (word32)msglen, hash) == 0 ? WC_SHA256_DIGEST_SIZE
                                                        : -1;
}

static uint16_t
ec_alg_of (ecc_key *ecc)
{
  switch (wc_ecc_size (ecc))
    {
    case 32:
      return DARTS_SIG_ECDSA_P256;
    case 48:
      return DARTS_SIG_ECDSA_P384;
    default:
      return 0;
    }
}

static void
put_u32 (uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v);
}

static uint32_t
get_u32 (const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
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

darts_key_t *
darts_key_new (uint16_t sig_alg)
{
  darts_key_t *k;

  if (darts_sig_len (sig_alg) == 0)
    {
      return NULL;
    }

  k = calloc (1, sizeof (*k));
  if (k == NULL)
    {
      return NULL;
    }
  k->sig_alg = sig_alg;
  k->is_mldsa = (mldsa_level (sig_alg) > 0);

  if (wc_InitRng (&k->rng) != 0)
    {
      free (k);
      return NULL;
    }
  k->have_rng = 1;

  if (k->is_mldsa)
    {
      if (wc_MlDsaKey_Init (&k->mldsa, NULL, INVALID_DEVID) != 0)
        {
          goto fail;
        }
      if (wc_MlDsaKey_SetParams (&k->mldsa, (byte)mldsa_level (sig_alg)) != 0)
        {
          goto fail;
        }
    }
  else
    {
      if (wc_ecc_init (&k->ecc) != 0)
        {
          goto fail;
        }
    }
  return k;

fail:
  wc_FreeRng (&k->rng);
  free (k);
  return NULL;
}

void
darts_key_free (darts_key_t *k)
{
  if (k == NULL)
    {
      return;
    }
  if (k->is_mldsa)
    {
      wc_MlDsaKey_Free (&k->mldsa);
    }
  else
    {
      wc_ecc_free (&k->ecc);
    }
  if (k->have_rng)
    {
      wc_FreeRng (&k->rng);
    }
  free (k);
}

uint16_t
darts_key_sig_alg (const darts_key_t *k)
{
  return k->sig_alg;
}

int
darts_key_generate (darts_key_t *k)
{
  int ret;

  if (k->is_mldsa)
    {
      ret = wc_MlDsaKey_MakeKey (&k->mldsa, &k->rng);
    }
  else
    {
      ret = wc_ecc_make_key_ex (&k->rng, ec_half (k->sig_alg), &k->ecc,
                                ec_curve (k->sig_alg));
    }
  if (ret != 0)
    {
      fprintf (stderr, "darts: key generation failed for %s (%d)\n",
               darts_sig_name (k->sig_alg), ret);
      return -1;
    }
  k->have_key = 1;
  k->have_private = 1;
  return 0;
}

int
darts_key_save (darts_key_t *k, const char *path)
{
  uint8_t hdr[16];
  uint8_t *priv = NULL, *pub = NULL;
  word32 privSz = 0, pubSz = 0;
  FILE *f = NULL;
  int ret = -1;

  if (!k->have_key)
    {
      return -1;
    }

  if (k->is_mldsa)
    {
      int plen = 0, publen = 0;

      if (wc_MlDsaKey_GetPrivLen (&k->mldsa, &plen) != 0
          || wc_MlDsaKey_GetPubLen (&k->mldsa, &publen) != 0)
        {
          return -1;
        }
      privSz = (word32)plen;
      pubSz = (word32)publen;
      priv = malloc (privSz);
      pub = malloc (pubSz);
      if (priv == NULL || pub == NULL)
        {
          goto out;
        }
      if (wc_MlDsaKey_ExportKey (&k->mldsa, priv, &privSz, pub, &pubSz) != 0)
        {
          goto out;
        }
    }
  else
    {
      // SEC1 DER carries both halves, so pub stays empty.  The size comes
      // from wc_EccKeyDerSize because wc_EccKeyToDer has no size query.
      int der = wc_EccKeyDerSize (&k->ecc, 1);

      if (der <= 0)
        {
          goto out;
        }
      priv = malloc ((size_t)der);
      if (priv == NULL)
        {
          goto out;
        }
      der = wc_EccKeyToDer (&k->ecc, priv, (word32)der);
      if (der <= 0)
        {
          goto out;
        }
      privSz = (word32)der;
    }

  memcpy (hdr, KEYFILE_MAGIC, 4);
  hdr[4] = KEYFILE_VERSION;
  hdr[5] = (uint8_t)(k->sig_alg >> 8);
  hdr[6] = (uint8_t)(k->sig_alg);
  hdr[7] = 0;
  put_u32 (hdr + 8, privSz);
  put_u32 (hdr + 12, pubSz);

  f = fopen (path, "wb");
  if (f == NULL)
    {
      goto out;
    }
  if (fwrite (hdr, 1, sizeof (hdr), f) != sizeof (hdr)
      || fwrite (priv, 1, privSz, f) != privSz
      || (pubSz > 0 && fwrite (pub, 1, pubSz, f) != pubSz))
    {
      goto out;
    }
  ret = 0;

out:
  if (f != NULL)
    {
      fclose (f);
    }
  free (priv);
  free (pub);
  return ret;
}

darts_key_t *
darts_key_load (const char *path)
{
  uint8_t *buf;
  size_t len = 0;
  darts_key_t *k = NULL;
  uint16_t sig_alg;
  uint32_t privSz, pubSz;

  buf = read_file (path, &len);
  if (buf == NULL)
    {
      fprintf (stderr, "darts: cannot read key file %s\n", path);
      return NULL;
    }
  if (len < 16 || memcmp (buf, KEYFILE_MAGIC, 4) != 0
      || buf[4] != KEYFILE_VERSION)
    {
      fprintf (stderr, "darts: %s is not a DARTS key file\n", path);
      goto out;
    }

  sig_alg = (uint16_t)((uint16_t)buf[5] << 8 | buf[6]);
  privSz = get_u32 (buf + 8);
  pubSz = get_u32 (buf + 12);
  if ((size_t)16 + privSz + pubSz > len)
    {
      fprintf (stderr, "darts: %s is truncated\n", path);
      goto out;
    }

  k = darts_key_new (sig_alg);
  if (k == NULL)
    {
      goto out;
    }

  if (k->is_mldsa)
    {
      if (wc_MlDsaKey_ImportKey (&k->mldsa, buf + 16, privSz, buf + 16 + privSz,
                                 pubSz)
          != 0)
        {
          fprintf (stderr, "darts: %s: ML-DSA import failed\n", path);
          darts_key_free (k);
          k = NULL;
          goto out;
        }
    }
  else
    {
      word32 idx = 0;

      if (wc_EccPrivateKeyDecode (buf + 16, &idx, &k->ecc, privSz) != 0
          || ec_alg_of (&k->ecc) != sig_alg)
        {
          fprintf (stderr, "darts: %s: ECC import failed\n", path);
          darts_key_free (k);
          k = NULL;
          goto out;
        }
    }
  k->have_key = 1;
  k->have_private = 1;

out:
  free (buf);
  return k;
}

darts_key_t *
darts_key_load_ec_der (const char *path)
{
  return darts_key_load_cert_der (path);
}

darts_key_t *
darts_key_load_cert_der (const char *path)
{
  static const uint16_t mldsa[]
      = { DARTS_SIG_MLDSA44, DARTS_SIG_MLDSA65, DARTS_SIG_MLDSA87 };
  uint8_t *buf;
  size_t len = 0;
  darts_key_t *k;
  word32 idx = 0;
  uint16_t alg;

  buf = read_file (path, &len);
  if (buf == NULL)
    {
      fprintf (stderr, "darts: cannot read %s\n", path);
      return NULL;
    }

  k = darts_key_new (DARTS_SIG_ECDSA_P256);
  if (k != NULL && wc_EccPrivateKeyDecode (buf, &idx, &k->ecc, (word32)len) == 0
      && (alg = ec_alg_of (&k->ecc)) != 0)
    {
      k->sig_alg = alg;
      k->have_key = 1;
      k->have_private = 1;
      free (buf);
      return k;
    }
  darts_key_free (k);

  for (size_t i = 0; i < sizeof (mldsa) / sizeof (mldsa[0]); i++)
    {
      k = darts_key_new (mldsa[i]);
      idx = 0;
      if (k != NULL
          && wc_MlDsaKey_PrivateKeyDecode (&k->mldsa, buf, (word32)len, &idx)
                 == 0)
        {
          k->have_key = 1;
          k->have_private = 1;
          free (buf);
          return k;
        }
      darts_key_free (k);
    }

  fprintf (stderr,
           "darts: %s is neither a DER EC private key (P-256/P-384) nor a "
           "DER ML-DSA private key\n",
           path);
  free (buf);
  return NULL;
}

darts_key_t *
darts_key_from_spki_any (const uint8_t *spki, size_t spkilen)
{
  static const uint16_t algs[]
      = { DARTS_SIG_ECDSA_P256, DARTS_SIG_ECDSA_P384, DARTS_SIG_MLDSA44,
          DARTS_SIG_MLDSA65, DARTS_SIG_MLDSA87 };

  for (size_t i = 0; i < sizeof (algs) / sizeof (algs[0]); i++)
    {
      darts_key_t *k = darts_key_from_spki (algs[i], spki, spkilen);

      if (k != NULL)
        {
          return k;
        }
    }
  return NULL;
}

darts_key_t *
darts_key_from_spki (uint16_t sig_alg, const uint8_t *spki, size_t spkilen)
{
  darts_key_t *k;
  word32 idx = 0;

  k = darts_key_new (sig_alg);
  if (k == NULL)
    {
      return NULL;
    }

  // darts_key_new has set the ML-DSA parameter set, so a key of another set
  // fails here.  At verification time it would look like a forged record.
  if (k->is_mldsa)
    {
      if (wc_MlDsaKey_PublicKeyDecode (&k->mldsa, spki, (word32)spkilen, &idx)
          != 0)
        {
          goto fail;
        }
    }
  else
    {
      if (wc_EccPublicKeyDecode (spki, &idx, &k->ecc, (word32)spkilen) != 0
          || ec_alg_of (&k->ecc) != sig_alg)
        {
          goto fail;
        }
    }

  // public only: have_private stays 0, so darts_sign refuses
  k->have_key = 1;
  return k;

fail:
  darts_key_free (k);
  return NULL;
}

int
darts_key_spki (darts_key_t *k, uint8_t *out, size_t outlen, size_t *spkilen)
{
  int ret;

  if (!k->have_key)
    {
      return -1;
    }
  if (k->is_mldsa)
    {
      // 1 selects the SubjectPublicKeyInfo form
      ret = wc_MlDsaKey_PublicKeyToDer (&k->mldsa, out, (word32)outlen, 1);
    }
  else
    {
      // 1 adds the AlgorithmIdentifier, giving a SubjectPublicKeyInfo
      ret = wc_EccPublicKeyToDer (&k->ecc, out, (word32)outlen, 1);
    }
  if (ret <= 0)
    {
      fprintf (stderr, "darts: SPKI export failed for %s (%d)\n",
               darts_sig_name (k->sig_alg), ret);
      return -1;
    }
  if (spkilen != NULL)
    {
      *spkilen = (size_t)ret;
    }
  return 0;
}

int
darts_sign (darts_key_t *k, const uint8_t *msg, size_t msglen, uint8_t *sig,
            size_t siglen, size_t *outlen)
{
  size_t want = darts_sig_len (k->sig_alg);

  if (!k->have_private || siglen < want)
    {
      return -1;
    }

  if (k->is_mldsa)
    {
      word32 slen = (word32)siglen;

      // wc_MlDsaKey_Sign exists only under WOLFSSL_MLDSA_NO_CTX.  The empty
      // context keeps the signed input equal to the ECDSA one, since the
      // message already carries the domain separation.
      if (wc_MlDsaKey_SignCtx (&k->mldsa, NULL, 0, sig, &slen, msg,
                               (word32)msglen, &k->rng)
          != 0)
        {
          return -1;
        }
      if (slen != want)
        {
          fprintf (stderr, "darts: %s produced %u octets, expected %zu\n",
                   darts_sig_name (k->sig_alg), (unsigned)slen, want);
          return -1;
        }
      if (outlen != NULL)
        {
          *outlen = slen;
        }
      return 0;
    }
  else
    {
      uint8_t hash[WC_SHA384_DIGEST_SIZE];
      uint8_t der[ECC_MAX_SIG_SIZE];
      uint8_t r[48], s[48];
      word32 derLen = sizeof (der), rLen = sizeof (r), sLen = sizeof (s);
      int half = ec_half (k->sig_alg);
      int hlen = ec_digest (k->sig_alg, msg, msglen, hash);

      if (hlen < 0 || half == 0)
        {
          return -1;
        }
      // The raw r/s entry point needs SP math symbols the shared library
      // does not export, so we sign to DER and split it into r and s.
      if (wc_ecc_sign_hash (hash, (word32)hlen, der, &derLen, &k->rng, &k->ecc)
          != 0)
        {
          return -1;
        }
      if (wc_ecc_sig_to_rs (der, derLen, r, &rLen, s, &sLen) != 0)
        {
          return -1;
        }
      if (rLen > (word32)half || sLen > (word32)half)
        {
          return -1;
        }

      // Left-pad to fixed-width halves, because wc_ecc_sig_to_rs strips
      // leading zeros and about one signature in 256 comes back short.
      memset (sig, 0, (size_t)(2 * half));
      memcpy (sig + (half - rLen), r, rLen);
      memcpy (sig + half + (half - sLen), s, sLen);

      if (outlen != NULL)
        {
          *outlen = (size_t)(2 * half);
        }
      return 0;
    }
}

int
darts_verify (darts_key_t *k, const uint8_t *msg, size_t msglen,
              const uint8_t *sig, size_t siglen)
{
  int res = 0;

  if (!k->have_key)
    {
      return -1;
    }
  if (siglen != darts_sig_len (k->sig_alg))
    {
      return 1; // a wrong length is a rejection
    }

  if (k->is_mldsa)
    {
      if (wc_MlDsaKey_VerifyCtx (&k->mldsa, sig, (word32)siglen, NULL, 0, msg,
                                 (word32)msglen, &res)
          != 0)
        {
          return 1;
        }
      return res ? 0 : 1;
    }
  else
    {
      uint8_t hash[WC_SHA384_DIGEST_SIZE];
      uint8_t der[ECC_MAX_SIG_SIZE];
      word32 derLen = sizeof (der);
      word32 half = (word32)ec_half (k->sig_alg);
      int hlen = ec_digest (k->sig_alg, msg, msglen, hash);

      if (hlen < 0 || half == 0)
        {
          return -1;
        }
      // re-encode the fixed-width halves as DER for the verifier
      if (wc_ecc_rs_raw_to_sig (sig, half, sig + half, half, der, &derLen) != 0)
        {
          return 1;
        }
      if (wc_ecc_verify_hash (der, derLen, hash, (word32)hlen, &res, &k->ecc)
          != 0)
        {
          return 1;
        }
      return res ? 0 : 1;
    }
}
