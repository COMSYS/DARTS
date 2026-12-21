/**
 * @file
 *
 * @brief
 *     Monotonic wall-clock and process CPU-time reads for the measurement
 *     harness.  Neither clock is affected by NTP stepping the wall clock.
 */

#ifndef DARTS_METRICS_H
#define DARTS_METRICS_H

#include <stdint.h>

/**
 * @brief
 *     Read CLOCK_MONOTONIC, for elapsed wall time.
 *
 * @return
 *     Monotonic time in nanoseconds, or 0 if the clock cannot be read.
 */
uint64_t
darts_now_ns (void);

/**
 * @brief
 *     Read CLOCK_PROCESS_CPUTIME_ID, for CPU time consumed by the process.
 *
 * @return
 *     Process CPU time in nanoseconds, or 0 if the clock cannot be read.
 */
uint64_t
darts_cpu_ns (void);

#endif // DARTS_METRICS_H
