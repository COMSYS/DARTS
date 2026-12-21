/**
 * @file
 *
 * @brief
 *     Begin and end marks of a measurement window for an external energy
 *     instrument.  A window covers a batch of operations, because a single
 *     handshake is too short for the instrument to resolve.
 */

#ifndef DARTS_MARKER_H
#define DARTS_MARKER_H

#include <stdint.h>

/**
 * @brief
 *     Configure the marker backend.  A NULL or empty cmd selects the no-op
 *     backend, which is the default.  Otherwise cmd is run through
 *     system(3) as `cmd begin` and `cmd end`, and it must return quickly
 *     because it runs inside the window it delimits.  Commands longer than
 *     511 characters are truncated.
 *
 * @param cmd
 *     Marker command, or NULL.
 */
void
darts_marker_init (const char *cmd);

/**
 * @brief
 *     Mark the beginning of a measurement window.  With a command backend
 *     the timestamp is taken after the command runs, so the recorded
 *     window does not include the command.
 *
 *     The run driver records the returned timestamp so the external trace
 *     can be aligned offline.  It uses CLOCK_REALTIME and not the monotonic
 *     clock used for latency, because only a wall-clock stamp is comparable
 *     across two machines.
 *
 * @return
 *     CLOCK_REALTIME timestamp of the edge in nanoseconds, or 0 if the
 *     clock cannot be read.
 */
uint64_t
darts_marker_begin (void);

/**
 * @brief
 *     Mark the end of a measurement window.  With a command backend the
 *     timestamp is taken before the command runs, so the recorded window
 *     does not include the command.  The timestamp uses CLOCK_REALTIME for
 *     the reason given at darts_marker_begin().
 *
 * @return
 *     CLOCK_REALTIME timestamp of the edge in nanoseconds, or 0 if the
 *     clock cannot be read.
 */
uint64_t
darts_marker_end (void);

#endif // DARTS_MARKER_H
