/**
 * @file
 *
 * @brief
 *     Builds the measurement schedule for run.sh: the samples of all
 *     configurations shuffled together with a seeded, portable PRNG.
 */

#include <unistd.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/**
 * @brief
 *     Maximum number of configurations in the table.
 */
#define MAX_CONFIGS 64

/**
 * @brief
 *     Maximum number of samples in one schedule.
 */
#define MAX_SAMPLES 200000

/**
 * @brief
 *     Size of a configuration name buffer, including the NUL.
 */
#define MAX_NAME 64

/**
 * @brief
 *     One configuration, a row of the configuration table.
 */
typedef struct
{
  char name[MAX_NAME]; /**< Service name. */
  int port;            /**< Service port. */
  char proto[8];       /**< "tcp" or "udp". */
  long payload;        /**< Payload size in bytes. */
  char mode[16];       /**< "darts" or "baseline". */
  char dns[8];         /**< "cold" or "warm". */
  char anchor[16];     /**< "cold", "warm", "pre" or "n/a". */
} config_t;

/**
 * @brief
 *     One scheduled sample.
 */
typedef struct
{
  int config; /**< Index into configs. */
  int rep;    /**< Ordinal within its configuration, from 1. */
} slot_t;

/**
 * @brief
 *     Configuration table loaded by load_configs().
 */
static config_t configs[MAX_CONFIGS];

/**
 * @brief
 *     Number of entries in configs.
 */
static int nconfigs = 0;

/**
 * @brief
 *     State of the xorshift64* generator, which produces the same sequence on
 *     every platform, unlike rand() on macOS and glibc.
 */
static uint64_t rng_state;

/**
 * @brief
 *     Seed the generator.  A zero seed is replaced by a fixed nonzero
 *     constant, because zero is a fixed point of xorshift.
 *
 * @param s
 *     Seed.
 */
static void
rng_seed (uint64_t s);

/**
 * @brief
 *     Advance the xorshift64* generator by one step.
 *
 * @return
 *     The next 64-bit pseudorandom value.
 */
static uint64_t
rng_next (void);

/**
 * @brief
 *     Draw a uniform value in [0, n).  Values from the biased tail of the
 *     64-bit range are rejected and redrawn, so the result has no modulo
 *     bias.
 *
 * @param n
 *     Upper bound, exclusive.
 * @return
 *     A value in [0, n); 0 if n is 0 or 1.
 */
static uint64_t
rng_below (uint64_t n);

/**
 * @brief
 *     Print the command-line synopsis and option descriptions to stderr and
 *     exit with status 1.
 */
static void
usage (void);

/**
 * @brief
 *     Read the configuration table from a CSV file into configs.  After the
 *     header line, each non-empty line holds
 *     name,port,proto,payload,mode,dns,anchor; dns and anchor are optional
 *     and default to "warm".
 *
 * @param path
 *     CSV file, for example configs.csv.
 * @return
 *     The number of configurations loaded, or -1 if the file cannot be
 *     opened, a line is malformed, or there are more than MAX_CONFIGS
 *     configurations.
 */
static int
load_configs (const char *path);

static void
rng_seed (uint64_t s)
{
  // zero is a fixed point of xorshift
  rng_state = (s == 0) ? 0x9e3779b97f4a7c15ULL : s;
}

static uint64_t
rng_next (void)
{
  uint64_t x = rng_state;

  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  rng_state = x;
  return x * 0x2545f4914f6cdd1dULL;
}

static uint64_t
rng_below (uint64_t n)
{
  uint64_t limit, r;

  if (n <= 1)
    {
      return 0;
    }
  limit = UINT64_MAX - (UINT64_MAX % n) - 1;
  do
    {
      r = rng_next ();
    }
  while (r > limit);
  return r % n;
}

static void
usage (void)
{
  fprintf (stderr,
           "usage: darts_run --configs FILE [--n N] [--seed S] [--out FILE]\n"
           "                 [--no-shuffle]\n"
           "\n"
           "  --configs FILE  configuration table: "
           "name,port,proto,payload,mode,dns,anchor\n"
           "  --n N           samples per configuration (default 300)\n"
           "  --seed S        PRNG seed; 0 or absent takes one from the "
           "clock\n"
           "                  and prints it, so the run stays reproducible\n"
           "  --no-shuffle    emit in configuration order; for debugging only, "
           "it gives\n"
           "                  up the drift control that makes the pairing "
           "valid\n");
  exit (1);
}

static int
load_configs (const char *path)
{
  FILE *f = fopen (path, "r");
  char line[512];
  int lineno = 0;

  if (f == NULL)
    {
      fprintf (stderr, "darts_run: cannot open %s: %s\n", path,
               strerror (errno));
      return -1;
    }
  while (fgets (line, sizeof (line), f) != NULL)
    {
      config_t *c;
      char *nl = strpbrk (line, "\r\n");
      char *tok, *save = NULL;
      int field = 0;

      lineno++;
      if (nl != NULL)
        {
          *nl = '\0';
        }
      if (lineno == 1 || line[0] == '\0')
        {
          continue;
        }
      if (nconfigs >= MAX_CONFIGS)
        {
          fprintf (stderr, "darts_run: too many configurations (max %d)\n",
                   MAX_CONFIGS);
          fclose (f);
          return -1;
        }
      c = &configs[nconfigs];
      memset (c, 0, sizeof (*c));
      snprintf (c->anchor, sizeof (c->anchor), "warm");
      snprintf (c->dns, sizeof (c->dns), "warm");

      for (tok = strtok_r (line, ",", &save); tok != NULL;
           tok = strtok_r (NULL, ",", &save), field++)
        {
          switch (field)
            {
            case 0:
              snprintf (c->name, sizeof (c->name), "%s", tok);
              break;
            case 1:
              c->port = atoi (tok);
              break;
            case 2:
              snprintf (c->proto, sizeof (c->proto), "%s", tok);
              break;
            case 3:
              c->payload = atol (tok);
              break;
            case 4:
              snprintf (c->mode, sizeof (c->mode), "%s", tok);
              break;
            case 5:
              snprintf (c->dns, sizeof (c->dns), "%s", tok);
              break;
            case 6:
              snprintf (c->anchor, sizeof (c->anchor), "%s", tok);
              break;
            default:
              break;
            }
        }
      if (field < 5 || c->name[0] == '\0' || c->port <= 0)
        {
          fprintf (stderr, "darts_run: %s:%d: malformed configuration\n", path,
                   lineno);
          fclose (f);
          return -1;
        }
      nconfigs++;
    }
  fclose (f);
  return nconfigs;
}

/**
 * @brief
 *     Build the measurement schedule: n samples for every configuration in
 *     the table, shuffled with a seeded Fisher-Yates shuffle, and write it
 *     with a header that records the seed.  Each output line holds the
 *     sequence number, name, port, proto, payload, mode, dns and anchor.
 *
 * @param argc
 *     Number of arguments.
 * @param argv
 *     Arguments: --configs FILE (required) with the configuration table;
 *     --n N samples per configuration (default 300); --seed S (0 or absent
 *     derives a seed from the clock and the process ID); --out FILE
 *     (default stdout); --no-shuffle to emit in table order, for debugging.
 * @return
 *     0 on success; 1 on a usage error, an unreadable or empty table, too
 *     many samples, or an output file that cannot be written.
 */
int
main (int argc, char **argv)
{
  const char *configfile = NULL, *outpath = NULL;
  FILE *out = stdout;
  slot_t *slots = NULL;
  uint64_t seed = 0;
  long n = 300;
  long total;
  bool shuffle = true;
  int rc = 1;

  for (int i = 1; i < argc; i++)
    {
      if (strcmp (argv[i], "--configs") == 0 && i + 1 < argc)
        {
          configfile = argv[++i];
        }
      else if (strcmp (argv[i], "--n") == 0 && i + 1 < argc)
        {
          n = atol (argv[++i]);
        }
      else if (strcmp (argv[i], "--seed") == 0 && i + 1 < argc)
        {
          seed = strtoull (argv[++i], NULL, 0);
        }
      else if (strcmp (argv[i], "--out") == 0 && i + 1 < argc)
        {
          outpath = argv[++i];
        }
      else if (strcmp (argv[i], "--no-shuffle") == 0)
        {
          shuffle = false;
        }
      else
        {
          usage ();
        }
    }
  if (configfile == NULL || n <= 0)
    {
      usage ();
    }
  if (load_configs (configfile) <= 0)
    {
      return 1;
    }

  total = (long)nconfigs * n;
  if (total > MAX_SAMPLES)
    {
      fprintf (stderr, "darts_run: %ld samples exceeds the %d maximum\n", total,
               MAX_SAMPLES);
      return 1;
    }

  if (seed == 0)
    {
      seed = (uint64_t)time (NULL) ^ ((uint64_t)getpid () << 32);
    }
  rng_seed (seed);

  slots = calloc ((size_t)total, sizeof (*slots));
  if (slots == NULL)
    {
      fprintf (stderr, "darts_run: out of memory\n");
      return 1;
    }
  for (long i = 0; i < total; i++)
    {
      slots[i].config = (int)(i / n);
      slots[i].rep = (int)(i % n) + 1;
    }

  // Fisher-Yates, downward
  if (shuffle)
    {
      for (long i = total - 1; i > 0; i--)
        {
          long j = (long)rng_below ((uint64_t)i + 1);
          slot_t t = slots[i];

          slots[i] = slots[j];
          slots[j] = t;
        }
    }

  if (outpath != NULL)
    {
      out = fopen (outpath, "w");
      if (out == NULL)
        {
          fprintf (stderr, "darts_run: cannot write %s: %s\n", outpath,
                   strerror (errno));
          goto done;
        }
    }

  // the seed in the header makes the schedule reproducible
  fprintf (out, "# darts_run schedule\n");
  fprintf (out, "# seed %llu\n", (unsigned long long)seed);
  fprintf (out, "# configs %d samples-per-config %ld total %ld%s\n", nconfigs,
           n, total, shuffle ? "" : " (UNSHUFFLED)");
  fprintf (out, "# seq config port proto payload mode dns anchor\n");

  for (long i = 0; i < total; i++)
    {
      const config_t *c = &configs[slots[i].config];

      fprintf (out, "%ld %s %d %s %ld %s %s %s\n", i + 1, c->name, c->port,
               c->proto, c->payload, c->mode, c->dns, c->anchor);
    }
  rc = 0;

  fprintf (stderr, "darts_run: %ld samples over %d configurations, seed %llu\n",
           total, nconfigs, (unsigned long long)seed);

done:
  if (out != stdout && out != NULL)
    {
      fclose (out);
    }
  free (slots);
  return rc;
}
