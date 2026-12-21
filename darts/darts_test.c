/**
 * @file
 *
 * @brief
 *     Self-tests for the wire encoding, the signing path and the anchor blob,
 *     with the signed message checked against hand-computed byte strings.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "darts_anchor.h"
#include "darts_sign.h"
#include "darts_wire.h"

/**
 * @brief
 *     Number of failed checks.
 */
static int failures = 0;

/**
 * @brief
 *     Number of checks run.
 */
static int checks = 0;

/**
 * @brief
 *     Record one check, print it as "ok" or "FAIL" with its description, and
 *     count failures.
 *
 * @param cond
 *     Nonzero if the check passed.
 * @param what
 *     Description of the check.
 */
static void
ok (int cond, const char *what);

/**
 * @brief
 *     Compare an octet string with a hexadecimal string.
 *
 * @param got
 *     Octets to compare.
 * @param gotlen
 *     Length of got in octets.
 * @param hex
 *     Expected value as lowercase or uppercase hex digits, two per octet.
 * @return
 *     1 if the lengths and all octets match, 0 otherwise.
 */
static int
hexeq (const uint8_t *got, size_t gotlen, const char *hex);

/**
 * @brief
 *     Test owner-name conversion to canonical wire form against hand-encoded
 *     names: trailing dot, lowercasing, underscore labels, the separation of
 *     _tcp and _udp, the root name, and the rejection of empty and 64-octet
 *     labels.
 */
static void
test_name_wire (void);

/**
 * @brief
 *     Build the sample prefix used by the wire and signing tests: TLS 1.3,
 *     standard integrity, 128-bit confidentiality, classical key exchange,
 *     suite 0x1301, group 0x0017 and ECDSA P-256.
 *
 * @return
 *     The sample prefix.
 */
static darts_prefix_t
sample_prefix (void);

/**
 * @brief
 *     Test packing and unpacking of the fixed prefix: byte-exact encodings of
 *     the sample prefix and of a prefix that pins no suite and no group,
 *     the round trip, the protocol support and naming rules, and the
 *     rejection of short input.
 */
static void
test_prefix (void);

/**
 * @brief
 *     Test the signed message against a hand-computed byte string: context
 *     string with its NUL, owner name in wire form and prefix, the
 *     separation from a TLS CertificateVerify input, and the binding to the
 *     owner name.
 */
static void
test_profile_msg (void);

/**
 * @brief
 *     For every signature algorithm, test key generation, signing to the
 *     declared length, verification, rejection of a tampered message, a
 *     tampered signature and a cross-endpoint replay, SPKI export, and
 *     verification with a key saved to disk and loaded again.
 */
static void
test_sign_verify (void);

/**
 * @brief
 *     For every signature algorithm, test the client's direction: export the
 *     public key as an SPKI, import it, verify with the imported key, reject
 *     a tampered message, refuse to sign with a public-only handle, and
 *     reject the SPKI when imported under the wrong algorithm.  The client
 *     never sees a private key, because it learns the DARTS public key as an
 *     SPKI from the anchor blob.
 */
static void
test_spki_roundtrip (void);

/**
 * @brief
 *     Build an anchor file the way genzone does and read it back the way
 *     the client does, with an ML-DSA-44 DARTS key.  The test covers
 *     algorithm detection of the certificate key, binding verification, the
 *     window, rejection for a different port or transport, and rejection of
 *     a tampered blob.  The container format is written in one place and
 *     parsed in another, and a disagreement between them would appear as
 *     "every anchor is invalid", which in deployment cannot be told apart
 *     from an attack.
 *
 * @param certalg
 *     Signature algorithm of the certificate key that signs the binding.
 */
static void
test_anchor_with (uint16_t certalg);

/**
 * @brief
 *     Test the declared signature length of every algorithm and the zero
 *     length of an unknown one.
 */
static void
test_sig_lengths (void);

static void
ok (int cond, const char *what)
{
  checks++;
  if (!cond)
    {
      failures++;
      printf ("  FAIL  %s\n", what);
    }
  else
    {
      printf ("  ok    %s\n", what);
    }
}

static int
hexeq (const uint8_t *got, size_t gotlen, const char *hex)
{
  size_t want = strlen (hex) / 2;

  if (gotlen != want)
    {
      return 0;
    }
  for (size_t i = 0; i < want; i++)
    {
      char b[3] = { hex[2 * i], hex[2 * i + 1], 0 };
      if (got[i] != (uint8_t)strtoul (b, NULL, 16))
        {
          return 0;
        }
    }
  return 1;
}

static void
test_name_wire (void)
{
  uint8_t w[DARTS_NAME_WIRE_MAX];
  size_t n = 0;

  puts ("name -> canonical wire form");

  ok (darts_name_to_wire ("example.com", w, sizeof (w), &n) == 0
          && hexeq (w, n, "076578616d706c6503636f6d00"),
      "example.com");

  ok (darts_name_to_wire ("example.com.", w, sizeof (w), &n) == 0
          && hexeq (w, n, "076578616d706c6503636f6d00"),
      "trailing dot is equivalent");

  ok (darts_name_to_wire ("EXAMPLE.CoM", w, sizeof (w), &n) == 0
          && hexeq (w, n, "076578616d706c6503636f6d00"),
      "lowercased (RFC 4034 6.2)");

  ok (darts_name_to_wire ("_8443._tcp.example.com", w, sizeof (w), &n) == 0
          && hexeq (w, n, "055f38343433045f746370076578616d706c6503636f6d00"),
      "_8443._tcp.example.com");

  // the name binds a profile, so the two transports must not collide
  {
    uint8_t a[DARTS_NAME_WIRE_MAX], b[DARTS_NAME_WIRE_MAX];
    size_t la = 0, lb = 0;
    darts_name_to_wire ("_8443._tcp.example.com", a, sizeof (a), &la);
    darts_name_to_wire ("_8443._udp.example.com", b, sizeof (b), &lb);
    ok (la == lb && memcmp (a, b, la) != 0, "_tcp and _udp differ");
  }

  ok (darts_name_to_wire (".", w, sizeof (w), &n) == 0 && n == 1 && w[0] == 0,
      "root name");
  ok (darts_name_to_wire ("a..b", w, sizeof (w), &n) == -1,
      "empty interior label rejected");

  {
    char longlabel[70];
    memset (longlabel, 'a', 64);
    longlabel[64] = '\0';
    ok (darts_name_to_wire (longlabel, w, sizeof (w), &n) == -1,
        "64-octet label rejected");
  }
}

static darts_prefix_t
sample_prefix (void)
{
  darts_prefix_t p = { .version = DARTS_VERSION,
                       .integrity = DARTS_INTEG_STANDARD,
                       .confidentiality = DARTS_CONF_128,
                       .kex = DARTS_KEX_CLASSICAL,
                       .protocol = DARTS_PROTO_TLS13,
                       .cipher_suite = 0x1301,
                       .group = 0x0017,
                       .sig_alg = DARTS_SIG_ECDSA_P256,
                       .not_before = 1790812800,
                       .not_after = 1791417600 };
  return p;
}

static void
test_prefix (void)
{
  darts_prefix_t p = sample_prefix (), q;
  uint8_t buf[DARTS_PREFIX_LEN];

  puts ("fixed prefix");

  darts_prefix_pack (&p, buf);
  ok (hexeq (buf, sizeof (buf),
             "01000102010113010017000000006abda280000000006ac6dd000001"),
      "packs as V || P || levels || c1 || c2 || t_nb || t_na || A");

  // a prefix that pins no suite and no group, byte for byte
  {
    darts_prefix_t f = { .version = DARTS_VERSION,
                         .protocol = DARTS_PROTO_TLS13,
                         .integrity = DARTS_INTEG_STANDARD,
                         .confidentiality = DARTS_CONF_128,
                         .kex = DARTS_KEX_CLASSICAL,
                         .cipher_suite = DARTS_SUITE_ANY,
                         .group = DARTS_GROUP_ANY,
                         .sig_alg = DARTS_SIG_ECDSA_P256,
                         .not_before = 0x6BB3BEEF,
                         .not_after = 0x6BB94242 };
    uint8_t fb[DARTS_PREFIX_LEN];

    darts_prefix_pack (&f, fb);
    ok (hexeq (fb, sizeof (fb),
               "010001020101ffffffff000000006bb3beef000000006bb942420001"),
        "packs a prefix without a pinned suite or group");
  }

  ok (darts_prefix_unpack (buf, sizeof (buf), &q) == 0 && q.version == p.version
          && q.integrity == p.integrity
          && q.confidentiality == p.confidentiality && q.kex == p.kex
          && q.protocol == p.protocol && q.cipher_suite == p.cipher_suite
          && q.group == p.group && q.sig_alg == p.sig_alg
          && q.not_before == p.not_before && q.not_after == p.not_after,
      "round-trips");

  // Supported means darts_suite can configure a binding: not QUIC, which is
  // not implemented, and not zero, which names no security protocol.
  ok (!darts_proto_supported (DARTS_PROTO_NONE)
          && !darts_proto_supported (DARTS_PROTO_QUIC1),
      "unspoken protocols are not supported");
  ok (darts_proto_supported (DARTS_PROTO_TLS13)
          && darts_proto_supported (DARTS_PROTO_DTLS13),
      "the two implemented bindings are");
  // a generator refuses to emit an unnamed codepoint, so zero needs a name
  ok (strcmp (darts_proto_name (DARTS_PROTO_NONE), "unknown") != 0,
      "no-protocol is named, so a generator can emit it");

  ok (darts_prefix_unpack (buf, DARTS_PREFIX_LEN - 1, &q) == -1,
      "short input rejected");
}

static void
test_profile_msg (void)
{
  darts_prefix_t p = sample_prefix ();
  uint8_t msg[512];
  size_t len = 0;

  puts ("signed message");

  ok (darts_profile_msg ("_8443._tcp.example.com", &p, msg, sizeof (msg), &len)
          == 0,
      "builds");

  // "DARTSv1-profile" + NUL, then the name, then the prefix
  ok (len == 16 + 24 + DARTS_PREFIX_LEN, "length = ctx + name + prefix");
  ok (memcmp (msg, "DARTSv1-profile", 16) == 0, "context string with its NUL");
  ok (hexeq (msg, len,
             "444152545376312d70726f66696c6500"
             "055f38343433045f746370076578616d706c6503636f6d00"
             "01000102010113010017000000006abda280000000006ac6dd000001"),
      "byte-exact against the record layout");

  // A CertificateVerify input starts with 64 octets of 0x20 (RFC 8446
  // 4.4.3), so the two messages cannot be confused.
  ok (msg[0] != 0x20, "does not start with the TLS 0x20 padding");

  // endpoint binding: a different owner must change the signed bytes
  {
    uint8_t other[512];
    size_t olen = 0;
    darts_profile_msg ("_9443._tcp.example.com", &p, other, sizeof (other),
                       &olen);
    ok (olen == len && memcmp (msg, other, len) != 0,
        "different port changes the message");
  }
}

static void
test_sign_verify (void)
{
  static const uint16_t algs[]
      = { DARTS_SIG_ECDSA_P256, DARTS_SIG_ECDSA_P384, DARTS_SIG_MLDSA44,
          DARTS_SIG_MLDSA65, DARTS_SIG_MLDSA87 };
  darts_prefix_t p = sample_prefix ();

  puts ("sign / verify, all algorithms");

  for (size_t i = 0; i < sizeof (algs) / sizeof (algs[0]); i++)
    {
      uint16_t alg = algs[i];
      size_t want = darts_sig_len (alg);
      uint8_t msg[512], *sig, spki[2800];
      size_t msglen = 0, siglen = 0, spkilen = 0;
      darts_key_t *k;
      char label[128];

      p.sig_alg = alg;
      darts_profile_msg ("_8443._tcp.example.com", &p, msg, sizeof (msg),
                         &msglen);

      k = darts_key_new (alg);
      snprintf (label, sizeof (label), "%s: key handle", darts_sig_name (alg));
      ok (k != NULL, label);
      if (k == NULL)
        {
          continue;
        }

      snprintf (label, sizeof (label), "%s: keygen", darts_sig_name (alg));
      ok (darts_key_generate (k) == 0, label);

      sig = malloc (want);
      snprintf (label, sizeof (label), "%s: sign -> %zu octets",
                darts_sig_name (alg), want);
      ok (darts_sign (k, msg, msglen, sig, want, &siglen) == 0
              && siglen == want,
          label);

      snprintf (label, sizeof (label), "%s: verifies", darts_sig_name (alg));
      ok (darts_verify (k, msg, msglen, sig, siglen) == 0, label);

      // a single flipped bit in the message must fail
      msg[msglen - 1] ^= 0x01;
      snprintf (label, sizeof (label), "%s: tampered message rejected",
                darts_sig_name (alg));
      ok (darts_verify (k, msg, msglen, sig, siglen) == 1, label);
      msg[msglen - 1] ^= 0x01;

      // a flipped bit in the signature must fail
      sig[0] ^= 0x01;
      snprintf (label, sizeof (label), "%s: tampered signature rejected",
                darts_sig_name (alg));
      ok (darts_verify (k, msg, msglen, sig, siglen) == 1, label);
      sig[0] ^= 0x01;

      // cross-endpoint replay: same key, different owner name
      {
        uint8_t other[512];
        size_t olen = 0;
        darts_profile_msg ("_9443._tcp.example.com", &p, other, sizeof (other),
                           &olen);
        snprintf (label, sizeof (label), "%s: cross-endpoint replay rejected",
                  darts_sig_name (alg));
        ok (darts_verify (k, other, olen, sig, siglen) == 1, label);
      }

      snprintf (label, sizeof (label), "%s: SPKI export", darts_sig_name (alg));
      ok (darts_key_spki (k, spki, sizeof (spki), &spkilen) == 0 && spkilen > 0,
          label);

      // persist and reload, then verify the old signature
      {
        const char *path = "/tmp/darts_test.key";
        darts_key_t *k2;

        snprintf (label, sizeof (label), "%s: save", darts_sig_name (alg));
        ok (darts_key_save (k, path) == 0, label);

        k2 = darts_key_load (path);
        snprintf (label, sizeof (label), "%s: load", darts_sig_name (alg));
        ok (k2 != NULL, label);
        if (k2 != NULL)
          {
            snprintf (label, sizeof (label), "%s: reloaded key verifies",
                      darts_sig_name (alg));
            ok (darts_verify (k2, msg, msglen, sig, siglen) == 0, label);
            darts_key_free (k2);
          }
        remove (path);
      }

      free (sig);
      darts_key_free (k);
    }
}

static void
test_spki_roundtrip (void)
{
  static const uint16_t algs[]
      = { DARTS_SIG_ECDSA_P256, DARTS_SIG_ECDSA_P384, DARTS_SIG_MLDSA44,
          DARTS_SIG_MLDSA65, DARTS_SIG_MLDSA87 };
  const char *owner = "_8443._tcp.example.com";
  // designated initializers keep field order changes from going unnoticed
  darts_prefix_t p = { .version = DARTS_VERSION,
                       .integrity = DARTS_INTEG_STANDARD,
                       .confidentiality = DARTS_CONF_128,
                       .kex = DARTS_KEX_CLASSICAL,
                       .protocol = DARTS_PROTO_TLS13,
                       .cipher_suite = 0x1301,
                       .group = 0x0017,
                       .sig_alg = 0,
                       .not_before = 1000,
                       .not_after = 2000 };
  uint8_t msg[512], spki[3000];
  size_t msglen = 0, spkilen = 0;

  puts ("SPKI export -> import (the client's direction)");

  for (size_t i = 0; i < sizeof (algs) / sizeof (algs[0]); i++)
    {
      uint16_t alg = algs[i];
      darts_key_t *k, *pub;
      uint8_t *sig;
      size_t siglen = 0;
      char label[96];

      p.sig_alg = alg;
      if (darts_profile_msg (owner, &p, msg, sizeof (msg), &msglen) != 0)
        {
          ok (0, "profile message");
          continue;
        }

      k = darts_key_new (alg);
      if (k == NULL || darts_key_generate (k) != 0)
        {
          ok (0, "keygen");
          darts_key_free (k);
          continue;
        }

      sig = malloc (darts_sig_len (alg));
      if (sig == NULL
          || darts_sign (k, msg, msglen, sig, darts_sig_len (alg), &siglen)
                 != 0)
        {
          ok (0, "sign");
          free (sig);
          darts_key_free (k);
          continue;
        }

      snprintf (label, sizeof (label), "%s: SPKI export", darts_sig_name (alg));
      ok (darts_key_spki (k, spki, sizeof (spki), &spkilen) == 0, label);

      pub = darts_key_from_spki (alg, spki, spkilen);
      snprintf (label, sizeof (label), "%s: SPKI import", darts_sig_name (alg));
      ok (pub != NULL, label);

      if (pub != NULL)
        {
          snprintf (label, sizeof (label), "%s: imported public key verifies",
                    darts_sig_name (alg));
          ok (darts_verify (pub, msg, msglen, sig, siglen) == 0, label);

          // one bit flipped in the message must not verify
          msg[msglen - 1] ^= 0x01;
          snprintf (label, sizeof (label), "%s: rejects a tampered message",
                    darts_sig_name (alg));
          ok (darts_verify (pub, msg, msglen, sig, siglen) == 1, label);
          msg[msglen - 1] ^= 0x01;

          snprintf (label, sizeof (label),
                    "%s: public-only handle refuses to sign",
                    darts_sig_name (alg));
          ok (darts_sign (pub, msg, msglen, sig, darts_sig_len (alg), &siglen)
                  == -1,
              label);

          darts_key_free (pub);
        }

      // A wrong algorithm must fail at import; otherwise it would surface as a
      // verification failure and look like a forged record.
      if (alg != DARTS_SIG_MLDSA87)
        {
          darts_key_t *wrong
              = darts_key_from_spki (DARTS_SIG_MLDSA87, spki, spkilen);
          snprintf (label, sizeof (label),
                    "%s: SPKI rejected when imported as ML-DSA-87",
                    darts_sig_name (alg));
          ok (wrong == NULL, label);
          darts_key_free (wrong);
        }

      free (sig);
      darts_key_free (k);
    }
}

static void
test_anchor_with (uint16_t certalg)
{
  const char *owner = "_8443._tcp.example.com";
  const char *path = "darts_test_anchor.tmp";
  darts_key_t *certkey = NULL, *dartskey = NULL, *certpub = NULL;
  darts_anchor_t a;
  uint8_t spki[3000], blob[4096], sig[5000], certspki[3000];
  size_t spkilen = 0, bloblen = 0, siglen = 0, certspkilen = 0;
  uint64_t nb = 1000, na = 1000 + 7 * 24 * 60 * 60;
  FILE *f;
  uint8_t hdr[4];
  int v;

  printf ("anchor binding blob, certificate key %s\n",
          darts_sig_name (certalg));

  certkey = darts_key_new (certalg);
  dartskey = darts_key_new (DARTS_SIG_MLDSA44);
  if (certkey == NULL || dartskey == NULL || darts_key_generate (certkey) != 0
      || darts_key_generate (dartskey) != 0)
    {
      ok (0, "keygen");
      goto out;
    }

  ok (darts_key_spki (dartskey, spki, sizeof (spki), &spkilen) == 0,
      "DARTS SPKI export");
  ok (darts_anchor_msg (owner, nb, na, DARTS_SIG_MLDSA44, spki, spkilen, blob,
                        sizeof (blob), &bloblen)
          == 0,
      "blob built");
  ok (darts_sign (certkey, blob, bloblen, sig, sizeof (sig), &siglen) == 0,
      "binding signed with the certificate key");

  f = fopen (path, "wb");
  if (f == NULL)
    {
      ok (0, "write anchor file");
      goto out;
    }
  for (int i = 0; i < 4; i++)
    {
      hdr[i] = (uint8_t)(bloblen >> (24 - 8 * i));
    }
  fwrite (hdr, 1, 4, f);
  fwrite (blob, 1, bloblen, f);
  for (int i = 0; i < 4; i++)
    {
      hdr[i] = (uint8_t)(siglen >> (24 - 8 * i));
    }
  fwrite (hdr, 1, 4, f);
  fwrite (sig, 1, siglen, f);
  fclose (f);

  // the client has the certificate public key, never the private one
  ok (darts_key_spki (certkey, certspki, sizeof (certspki), &certspkilen) == 0,
      "certificate SPKI export");
  // the client does not know the certificate's algorithm in advance
  certpub = darts_key_from_spki_any (certspki, certspkilen);
  ok (certpub != NULL && darts_key_sig_alg (certpub) == certalg,
      "certificate public key import detects the algorithm");

  v = darts_anchor_load (path, owner, certpub, &a);
  ok (v == 0, "anchor loads and the binding verifies");
  ok (a.sig_alg == DARTS_SIG_MLDSA44, "anchor reports the DARTS algorithm");
  ok (a.not_before == nb && a.not_after == na, "anchor window round-trips");
  ok (a.spki_len == spkilen && memcmp (a.spki, spki, spkilen) == 0,
      "anchor carries the DARTS SPKI unchanged");
  ok (darts_anchor_valid_now (&a, nb + 10, 300) == 1, "in window");
  ok (darts_anchor_valid_now (&a, na + 1000, 300) == 0, "past the window");

  // an anchor for one endpoint must not authorize another
  ok (darts_anchor_load (path, "_8444._tcp.example.com", certpub, &a) == 1,
      "rejected for a different endpoint");
  ok (darts_anchor_load (path, "_8443._udp.example.com", certpub, &a) == 1,
      "rejected for a different transport");

  // tamper with one octet of the blob
  {
    uint8_t *buf;
    long sz;
    FILE *g = fopen (path, "r+b");

    if (g != NULL)
      {
        fseek (g, 0, SEEK_END);
        sz = ftell (g);
        buf = malloc ((size_t)sz);
        fseek (g, 0, SEEK_SET);
        if (buf != NULL && fread (buf, 1, (size_t)sz, g) == (size_t)sz)
          {
            // flip a byte inside the SPKI
            buf[sz - (long)siglen - 8] ^= 0x01;
            fseek (g, 0, SEEK_SET);
            fwrite (buf, 1, (size_t)sz, g);
          }
        free (buf);
        fclose (g);
      }
  }
  ok (darts_anchor_load (path, owner, certpub, &a) == 1,
      "tampered blob rejected");

out:
  remove (path);
  darts_key_free (certpub);
  darts_key_free (dartskey);
  darts_key_free (certkey);
}

static void
test_sig_lengths (void)
{
  puts ("declared signature lengths");
  ok (darts_sig_len (DARTS_SIG_ECDSA_P256) == 64, "ECDSA P-256 = 64");
  ok (darts_sig_len (DARTS_SIG_ECDSA_P384) == 96, "ECDSA P-384 = 96");
  ok (darts_sig_len (DARTS_SIG_MLDSA44) == 2420, "ML-DSA-44 = 2420");
  ok (darts_sig_len (DARTS_SIG_MLDSA65) == 3309, "ML-DSA-65 = 3309");
  ok (darts_sig_len (DARTS_SIG_MLDSA87) == 4627, "ML-DSA-87 = 4627");
  ok (darts_sig_len (99) == 0, "unknown algorithm = 0");
}

/**
 * @brief
 *     Run all self-tests and print a summary with the number of checks and
 *     failures.  The program takes no arguments.
 *
 * @return
 *     0 if every check passed, 1 otherwise.
 */
int
main (void)
{
  test_name_wire ();
  test_prefix ();
  test_profile_msg ();
  test_sig_lengths ();
  test_sign_verify ();
  test_spki_roundtrip ();
  test_anchor_with (DARTS_SIG_ECDSA_P256);
  test_anchor_with (DARTS_SIG_ECDSA_P384);
  test_anchor_with (DARTS_SIG_MLDSA87);

  printf ("\n%d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
