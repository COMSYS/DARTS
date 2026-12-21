#!/bin/sh
#
# servers.sh: start, stop and inspect the authoritative server (port 5300)
# and the resolver (port 5301) configured by mkzone.sh.
#
# Usage: ./servers.sh {start|stop|restart|status|flush [name]|query [name]|
#                      querylog [on|off]}
#
# Processes are tracked by pid file, never by name, since a system named may
# run as well.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HERE/out}
ORIGIN=${ORIGIN:-example.com}
BIND=${BIND:-$HERE/../depends/bind9}

RES_PORT=${RES_PORT:-5301}
AUTH_PORT=${AUTH_PORT:-5300}
RNDC_PORT=${RNDC_PORT:-8953}
AUTH_RNDC_PORT=${AUTH_RNDC_PORT:-8952}

NAMED="$BIND/bin/named/named"
RNDC="$BIND/bin/rndc/rndc"
DIG="$BIND/bin/dig/dig"

AUTH_CONF="$OUT/named.conf"
AUTH_PID="$OUT/auth/named.pid"
RES_CONF="$OUT/resolver/named.conf"
RES_PID="$OUT/resolver/named.pid"

die() {
	echo "servers: $*" >&2
	exit 1
}

running() {
	# $1 pid file; prints the pid if the process is alive.
	[ -f "$1" ] || return 1
	pid=$(cat "$1" 2>/dev/null) || return 1
	[ -n "$pid" ] || return 1
	kill -0 "$pid" 2>/dev/null || return 1
	echo "$pid"
}

start_one() {
	# $1 label, $2 config, $3 pid file, $4 log file
	if pid=$(running "$3"); then
		echo "   $1 already running (pid $pid)"
		return 0
	fi
	[ -f "$2" ] || die "$2 missing; run ./mkzone.sh first"
	rm -f "$3"
	"$NAMED" -c "$2" -L "$4"
	# named daemonizes before writing the pid file.
	i=0
	while [ $i -lt 50 ]; do
		if pid=$(running "$3"); then
			echo "   $1 started (pid $pid)"
			return 0
		fi
		i=$((i + 1))
		/bin/sleep 0.1
	done
	echo "servers: $1 did not come up; last log lines:" >&2
	tail -5 "$4" >&2 || true
	exit 1
}

stop_one() {
	# $1 label, $2 pid file
	if ! pid=$(running "$2"); then
		echo "   $1 not running"
		rm -f "$2"
		return 0
	fi
	kill "$pid"
	i=0
	while [ $i -lt 50 ]; do
		running "$2" >/dev/null || break
		i=$((i + 1))
		/bin/sleep 0.1
	done
	if running "$2" >/dev/null; then
		echo "   $1 still alive after SIGTERM (pid $pid)" >&2
	else
		echo "   $1 stopped"
	fi
	rm -f "$2"
}

status_one() {
	# $1 label, $2 pid file, $3 port
	if pid=$(running "$2"); then
		printf "   %-9s running  pid %-7s port %s\n" "$1" "$pid" "$3"
	else
		printf "   %-9s stopped           port %s\n" "$1" "$3"
	fi
}

[ -x "$NAMED" ] || die "$NAMED not built; run make in $BIND first"

cmd=${1:-status}
case "$cmd" in
start)
	echo "== starting"
	start_one auth "$AUTH_CONF" "$AUTH_PID" "$OUT/auth.log"
	start_one resolver "$RES_CONF" "$RES_PID" "$OUT/resolver.log"
	echo
	echo "query the resolver:"
	echo "  $DIG @127.0.0.1 -p $RES_PORT +nocookie _8443._tcp.$ORIGIN SVCB"
	;;
stop)
	echo "== stopping"
	stop_one resolver "$RES_PID"
	stop_one auth "$AUTH_PID"
	;;
restart)
	"$0" stop
	"$0" start
	;;
status)
	echo "== status"
	status_one auth "$AUTH_PID" "$AUTH_PORT"
	status_one resolver "$RES_PID" "$RES_PORT"
	;;
flush)
	# Whole cache, or only the given name.
	running "$RES_PID" >/dev/null || die "resolver not running"
	if [ $# -ge 2 ]; then
		"$RNDC" -s 127.0.0.1 -p "$RNDC_PORT" -k "$OUT/rndc.key" \
			flushname "$2"
		echo "   flushed $2"
	else
		"$RNDC" -s 127.0.0.1 -p "$RNDC_PORT" -k "$OUT/rndc.key" \
			flush
		echo "   flushed the whole cache"
	fi
	;;
query)
	name=${2:-_8443._tcp.$ORIGIN}
	"$DIG" @127.0.0.1 -p "$RES_PORT" +nocookie +dnssec "$name" SVCB
	;;
querylog)
	# On the authoritative server, to observe the resolver's chain walk.
	running "$AUTH_PID" >/dev/null || die "auth not running"
	"$RNDC" -s 127.0.0.1 -p "$AUTH_RNDC_PORT" -k "$OUT/rndc.key" querylog \
		${2:+"$2"}
	;;
*)
	echo "usage: $0 {start|stop|restart|status|flush [name]|query [name]|querylog [on|off]}" >&2
	exit 1
	;;
esac
