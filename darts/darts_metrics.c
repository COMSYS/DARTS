/**
 * @file
 *
 * @brief
 *     Clock reads in nanoseconds for the measurement harness.
 */

#include <time.h>

#include "darts_metrics.h"

/**
 * @brief
 *     Nanoseconds per second.
 */
#define NS_PER_S 1000000000ULL

/**
 * @brief
 *     Read a clock in nanoseconds.
 *
 * @param which
 *     Clock to read.
 * @return
 *     The clock value in nanoseconds, or 0 if the clock cannot be read.
 */
static uint64_t
now (clockid_t which);

static uint64_t
now (clockid_t which)
{
  struct timespec ts;

  if (clock_gettime (which, &ts) != 0)
    {
      return 0;
    }
  return (uint64_t)ts.tv_sec * NS_PER_S + (uint64_t)ts.tv_nsec;
}

uint64_t
darts_now_ns (void)
{
  return now (CLOCK_MONOTONIC);
}

uint64_t
darts_cpu_ns (void)
{
  return now (CLOCK_PROCESS_CPUTIME_ID);
}
