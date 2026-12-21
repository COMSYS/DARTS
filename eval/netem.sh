#!/bin/sh
#
# netem.sh: emulate RTT for the RTT sweep.
#
# Applies the delay per direction: a round trip of R ms puts R/2 on each node's
# egress.  Needs root; run it on the hosts, which share the containers' network.
#
# Usage:
#   ./netem.sh apply  <iface> <rtt_ms>    # R/2 on this node's egress
#   ./netem.sh clear  <iface>
#   ./netem.sh show   <iface>
#   ./netem.sh verify <peer-ip> <rtt_ms>  # measure, and refuse if it is wrong
#
# Example, 10 ms RTT across four hosts:
#   sudo ./netem.sh apply eth0 10          # on every node
#   ./netem.sh verify 10.0.0.2 10          # from the client

set -eu

LC_ALL=C
export LC_ALL

TC=${TC:-tc}
PING=${PING:-ping}

# verify tolerance: absolute (LAN floor) plus relative (jitter).
TOL_ABS=${TOL_ABS:-1.5}
TOL_REL=${TOL_REL:-0.15}

usage() {
	awk 'NR > 1 && !/^#/ { exit } NR > 1' "$0" | sed 's/^# \{0,1\}//'
	exit 1
}

need_root() {
	if [ "$(id -u)" != 0 ]; then
		echo "netem: $1 needs root (CAP_NET_ADMIN); re-run with sudo" >&2
		exit 1
	fi
}

half() {
	awk -v r="$1" 'BEGIN { printf "%.1f", r / 2 }'
}

cmd=${1:-}
[ -n "$cmd" ] || usage

case "$cmd" in
apply)
	[ $# -eq 3 ] || usage
	iface=$2
	rtt=$3
	need_root apply
	delay=$(half "$rtt")
	# replace: re-applying is idempotent.
	"$TC" qdisc replace dev "$iface" root netem delay "${delay}ms"
	echo "netem: ${delay}ms egress on $iface (target RTT ${rtt}ms," \
		"assuming the peer is configured the same)"
	;;

clear)
	[ $# -eq 2 ] || usage
	iface=$2
	need_root clear
	"$TC" qdisc del dev "$iface" root 2>/dev/null ||
		echo "netem: no qdisc on $iface"
	echo "netem: cleared $iface"
	;;

show)
	[ $# -eq 2 ] || usage
	"$TC" qdisc show dev "$2"
	;;

verify)
	[ $# -eq 3 ] || usage
	peer=$2
	target=$3

	# 0.2 s is the shortest interval allowed without root.
	out=$("$PING" -c "${PING_COUNT:-25}" -i "${PING_INTERVAL:-0.2}" "$peer" \
		2>/dev/null) || {
		echo "netem: cannot ping $peer" >&2
		exit 1
	}
	# Field 5 is the average in both iputils and BSD ping output.
	avg=$(printf '%s\n' "$out" |
		awk -F'/' '/min\/avg/ { print $5; exit }')
	if [ -z "$avg" ]; then
		echo "netem: could not parse the ping summary:" >&2
		printf '%s\n' "$out" >&2
		exit 1
	fi

	verdict=$(awk -v a="$avg" -v t="$target" -v ta="$TOL_ABS" -v tr="$TOL_REL" \
		'BEGIN {
			tol = ta + tr * t;
			d = a - t; if (d < 0) d = -d;
			printf "%s diff %.3f ms, tolerance %.3f ms",
				(d <= tol ? "ok" : "BAD"), d, tol;
		}')
	state=${verdict%% *}
	rest=${verdict#* }

	printf "netem: %s -> measured %.3f ms, target %s ms (%s)\n" \
		"$peer" "$avg" "$target" "$rest"

	if [ "$state" != ok ]; then
		echo "netem: measured RTT is not the target." >&2
		echo "       Roughly double means the delay was applied as the" >&2
		echo "       full RTT on each node instead of half." >&2
		echo "       Roughly half means only one node has a qdisc." >&2
		exit 1
	fi
	;;

*)
	usage
	;;
esac
