/**
 * @file
 *
 * @brief
 *     Marker backends: a no-op default and an external command run at each
 *     window edge.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "darts_marker.h"

/**
 * @brief
 *     Nanoseconds per second.
 */
#define NS_PER_S 1000000000ULL

/**
 * @brief
 *     Marker command set by darts_marker_init; empty for the no-op backend.
 */
static char marker_cmd[512];

/**
 * @brief
 *     Nonzero when a marker command is configured.
 */
static int have_cmd = 0;

/**
 * @brief
 *     Read CLOCK_REALTIME in nanoseconds.
 *
 * @return
 *     Nanoseconds since the epoch, or 0 if the clock cannot be read.
 */
static uint64_t
realtime_ns (void);

/**
 * @brief
 *     Take the timestamp of one window edge and, with a command backend,
 *     run the marker command for it.  The timestamp is taken as close to
 *     the edge as possible: after the command for "begin" and before it
 *     for "end", so the recorded window is never larger than the work it
 *     contains.  An over-wide window would fold idle draw into the
 *     measurement and understate the per-operation energy.  A failing
 *     command is reported on stderr and does not stop the run.
 *
 * @param which
 *     "begin" or "end"; any value other than "begin" is treated as "end".
 * @return
 *     CLOCK_REALTIME timestamp of the edge in nanoseconds, or 0 if the
 *     clock cannot be read.
 */
static uint64_t
edge (const char *which);

void
darts_marker_init (const char *cmd)
{
  if (cmd == NULL || cmd[0] == '\0')
    {
      have_cmd = 0;
      marker_cmd[0] = '\0';
      return;
    }
  snprintf (marker_cmd, sizeof (marker_cmd), "%s", cmd);
  have_cmd = 1;
}

static uint64_t
realtime_ns (void)
{
  struct timespec ts;

  if (clock_gettime (CLOCK_REALTIME, &ts) != 0)
    {
      return 0;
    }
  return (uint64_t)ts.tv_sec * NS_PER_S + (uint64_t)ts.tv_nsec;
}

static uint64_t
edge (const char *which)
{
  uint64_t now;
  char line[600];

  if (have_cmd && strcmp (which, "begin") == 0)
    {
      snprintf (line, sizeof (line), "%s begin", marker_cmd);
      if (system (line) != 0)
        {
          fprintf (stderr, "darts: marker command failed: %s\n", line);
        }
      return realtime_ns ();
    }

  now = realtime_ns ();
  if (have_cmd)
    {
      snprintf (line, sizeof (line), "%s end", marker_cmd);
      if (system (line) != 0)
        {
          fprintf (stderr, "darts: marker command failed: %s\n", line);
        }
    }
  return now;
}

uint64_t
darts_marker_begin (void)
{
  return edge ("begin");
}

uint64_t
darts_marker_end (void)
{
  return edge ("end");
}
