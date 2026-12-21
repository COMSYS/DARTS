#!/bin/sh
#
# run.sh: execute a measurement run.
#
# Runs the schedule from darts_run and sets the service, DNS cache and anchor
# cache state for each sample.  Results go to <out>/run.csv and <out>/run.meta.
#
# Usage: ./run.sh [options]
#
#   --role R            all (default, single host), services, or client
#   --n N               samples per configuration (default 300)
#   --seed S            schedule seed (0: from the clock)
#   --configs FILE      configuration table (default configs.csv)
#   --out DIR           output directory
#   --rtt LABEL         RTT label stamped on every row
#   --prewarm K         discarded warm-up samples per configuration (default 5)
#   --warm-target       cache the SVCB target address (default)
#   --flush-target      flush the SVCB target address
#   --netem RTT         apply and verify an emulated RTT first
#   --netem-iface IF    interface for --netem (default eth0)
#   --resolver IP       resolver address (default 127.0.0.1)
#   --resolver-port N   resolver port (default 5301)
#   --rndc-port N       resolver control port (default 8953)
#   --wolfssl-dir DIR   wolfSSL tree whose build is recorded
#   --build LABEL       build label, overriding the one derived from the tree
#   --dry-run           write the schedule and stop

set -eu

# A comma decimal separator would shift CSV columns.
LC_ALL=C
export LC_ALL

HERE=$(cd "$(dirname "$0")" && pwd)
DARTS=${DARTS:-$HERE/../darts}
ORIGIN=${ORIGIN:-example.com}
BIND=${BIND:-$HERE/../depends/bind9}
OUTROOT=${OUTROOT:-$HERE/out}

RES_IP=${RES_IP:-127.0.0.1}
RES_PORT=${RES_PORT:-5301}
RNDC_PORT=${RNDC_PORT:-8953}

N=300
SEED=0
CONFIGS="$HERE/configs.csv"
RUNDIR=""
RTT_LABEL=${RTT_LABEL:-lan}
PREWARM=5
DRYRUN=0
ROLE=all
NETEM_RTT=""
NETEM_IF=${NETEM_IF:-eth0}
ADDITIONAL=warm # warm-target | flush-target: the +123-octet control
WOLFSSL_DIR=${WOLFSSL_DIR:-$(cd "$(dirname "$0")/../depends/wolfssl" 2>/dev/null && pwd)}
BUILD_LABEL="" # blank: derive it from the linked library

while [ $# -gt 0 ]; do
	case "$1" in
	--n) N=$2; shift 2 ;;
	--seed) SEED=$2; shift 2 ;;
	--configs) CONFIGS=$2; shift 2 ;;
	--out) RUNDIR=$2; shift 2 ;;
	--rtt) RTT_LABEL=$2; shift 2 ;;
	--prewarm) PREWARM=$2; shift 2 ;;
	--warm-target) ADDITIONAL=warm; shift ;;
	--flush-target) ADDITIONAL=flush; shift ;;
	--dry-run) DRYRUN=1; shift ;;
	--role) ROLE=$2; shift 2 ;;
	--netem) NETEM_RTT=$2; shift 2 ;;
	--netem-iface) NETEM_IF=$2; shift 2 ;;
	--resolver) RES_IP=$2; shift 2 ;;
	--resolver-port) RES_PORT=$2; shift 2 ;;
	--rndc-port) RNDC_PORT=$2; shift 2 ;;
	--build) BUILD_LABEL=$2; shift 2 ;;
	--wolfssl-dir) WOLFSSL_DIR=$2; shift 2 ;;
	*) echo "run: unknown option $1" >&2; exit 1 ;;
	esac
done

case "$ROLE" in
all | services | client) ;;
*) echo "run: --role wants all, services or client" >&2; exit 1 ;;
esac

[ -n "$RUNDIR" ] || RUNDIR="$OUTROOT/run-$(date +%Y%m%d-%H%M%S)"

RNDC="$BIND/bin/rndc/rndc"
DIG="$BIND/bin/dig/dig"
CACHE="$OUTROOT/anchor-cache"
ANCHORS="$OUTROOT/anchors"

for t in "$HERE/darts_run" "$DARTS/darts_client" "$DARTS/darts_server" \
	"$HERE/profiles.csv" "$CONFIGS"; do
	if [ ! -e "$t" ]; then
		echo "run: $t missing; run make and ./mkzone.sh first" >&2
		exit 1
	fi
done

srv_pids=""

stop_servers() {
	for pid in $srv_pids; do
		kill "$pid" 2>/dev/null || true
	done
	for pid in $srv_pids; do
		i=0
		while [ $i -lt 60 ]; do
			kill -0 "$pid" 2>/dev/null || break
			i=$((i + 1))
			/bin/sleep 0.05
		done
	done
	srv_pids=""
}
netem_clear() {
	[ -n "$NETEM_RTT" ] || return 0
	"$HERE/netem.sh" clear "$NETEM_IF" >/dev/null 2>&1 || true
}

trap 'stop_servers; netem_clear' EXIT INT TERM

# Emulated RTT on this container's own interface: each run has a fresh network
# namespace, so a qdisc from an earlier invocation is gone.
if [ -n "$NETEM_RTT" ]; then
	echo "== netem ${NETEM_RTT}ms on $NETEM_IF"
	"$HERE/netem.sh" apply "$NETEM_IF" "$NETEM_RTT" ||
		{ echo "run: cannot apply netem (NET_ADMIN?)" >&2; exit 1; }
	"$HERE/netem.sh" verify "$RES_IP" "$NETEM_RTT" ||
		{ echo "run: emulated RTT is not the target; refusing" >&2; exit 1; }
fi

mkdir -p "$RUNDIR"
RAW="$RUNDIR/raw.csv"
META="$RUNDIR/run.meta"
SCHED="$RUNDIR/schedule.txt"
rm -f "$RAW"

# What every endpoint publishes, from profiles.csv; written for every role,
# because `sample` reads it too.  Suite and group are $7/$8, protocol $3
# (0: plaintext), certificate label $12 ("-": the default P-256 one).
write_endpoints() {
	awk -F, '/^[0-9]/ {
		c = $12; sub(/[ \r]+$/, "", c); if (c == "") c = "-"
		print $1, $2, $7, $8, $3, c
	}' "$HERE/profiles.csv" > "$RUNDIR/endpoints.txt"
}

# Certificate, key, CA and certificate SPKI of a label from endpoints.txt.
pki_file() {
	# $1 = label or "-", $2 = cert.pem | key.pem | pub.der | ca
	if [ "$1" = - ]; then sfx=""; else sfx="-$1"; fi
	case "$2" in
	ca) echo "$HERE/pki/ca$sfx.cert.pem" ;;
	*) echo "$HERE/pki/server$sfx.$2" ;;
	esac
}


start_servers() {
	echo "== services"
	while read -r port proto suite group sproto cert; do
		if [ "$sproto" = "0" ]; then
			"$DARTS/darts_server" --port "$port" --proto "$proto" \
				--origin "$ORIGIN" --plaintext --quiet \
				>>"$RUNDIR/server.log" 2>&1 &
			srv_pids="$srv_pids $!"
			printf "   %s/%-4s plaintext\n" "$port" "$proto"
			continue
		fi
		"$DARTS/darts_server" --port "$port" --proto "$proto" \
			--origin "$ORIGIN" --suite "$suite" --group "$group" \
			--anchor-dir "$ANCHORS" \
			--cert "$(pki_file "$cert" cert.pem)" \
			--key "$(pki_file "$cert" key.pem)" --quiet \
			>>"$RUNDIR/server.log" 2>&1 &
		srv_pids="$srv_pids $!"
		printf "   %s/%-4s suite=%s group=%s cert=%s\n" "$port" "$proto" \
			"$suite" "$group" "$cert"
	done < "$RUNDIR/endpoints.txt"

	/bin/sleep 1
}

flush_name() {
	"$RNDC" -s "$RES_IP" -p "$RNDC_PORT" -k "$OUTROOT/rndc.key" \
		flushname "$1" >/dev/null 2>&1 || true
}

# Pins the additional section (+123 octets).  BIND adds the target address
# only to a cached SVCB answer that was cached before the address, so: flush
# both, cache the SVCB, then cache the address.
pin_additional() {
	# $1 = the SVCB owner for this sample
	flush_name "$1"
	flush_name "$ORIGIN"
	"$DIG" @"$RES_IP" -p "$RES_PORT" +dnssec +nocookie "$1" SVCB \
		>/dev/null 2>&1 || true
	if [ "$ADDITIONAL" = warm ]; then
		"$DIG" @"$RES_IP" -p "$RES_PORT" +dnssec +nocookie \
			"$ORIGIN" A >/dev/null 2>&1 || true
	fi
}

sample() {
	# $1..$7 = seq config port proto payload mode dns anchor  (seq unused here)
	config=$2; port=$3; proto=$4; payload=$5; mode=$6; dns=$7; anchor=$8
	owner="_${port}._${proto}.${ORIGIN}"

	if [ "$dns" = cold ]; then
		flush_name "$owner"
	else
		pin_additional "$owner"
	fi

	set -- --name "$ORIGIN" --svcport "$port" --proto "$proto" \
		--payload "$payload" --server "$RES_IP" --port "$RES_PORT" \
		--csv "$RAW" --label "$config" --quiet

	case "$mode" in
	baseline) set -- "$@" --baseline ;;
	esac

	# From profiles.csv, so a configuration row alone cannot enable plaintext.
	if [ "$(awk -v p="$port" -v t="$proto" \
		'$1 == p && $2 == t {print $5}' "$RUNDIR/endpoints.txt")" \
		= 0 ]
	then
		set -- "$@" --allow-plaintext
	fi

	cert=$(awk -v p="$port" -v t="$proto" '$1 == p && $2 == t {print $6}' \
		"$RUNDIR/endpoints.txt")
	set -- "$@" --ca "$(pki_file "${cert:--}" ca)" \
		--cert-key "$(pki_file "${cert:--}" pub.der)"

	case "$anchor" in
	pre) set -- "$@" --anchor-dir "$ANCHORS" ;;
	warm) set -- "$@" --anchor-fetch --cache-dir "$CACHE" ;;
	cold)
		rm -f "$CACHE/$owner.anchor" "$CACHE/$owner.fp"
		set -- "$@" --anchor-fetch --cache-dir "$CACHE"
		;;
	esac

	"$DARTS/darts_client" "$@" >/dev/null 2>>"$RUNDIR/client.log" || true
}

# The wolfSSL build, read from the tree's generated options.h; the AES-NI
# define separates the accelerated and software builds.
wolfssl_options() {
	opts="$WOLFSSL_DIR/wolfssl/options.h"
	[ -r "$opts" ] || { echo "unknown"; return; }
	grep -o '\bWOLFSSL_[A-Z0-9_]*\|\bUSE_INTEL_SPEEDUP[A-Z0-9_]*\|\bHAVE_[A-Z0-9_]*' \
		"$opts" | sort -u | tr '\n' ',' | sed 's/,$//'
}

wolfssl_accelerated() {
	opts="$WOLFSSL_DIR/wolfssl/options.h"
	if [ -r "$opts" ] && grep -q "define WOLFSSL_AESNI" "$opts"; then
		echo yes
	elif [ -r "$opts" ]; then
		echo no
	else
		echo unknown
	fi
}

build_label() {
	if [ -n "$BUILD_LABEL" ]; then
		echo "$BUILD_LABEL"
		return
	fi
	case "$(wolfssl_accelerated)" in
	yes) echo accelerated ;;
	no) echo software ;;
	*) echo unknown ;;
	esac
}

write_meta() {
	{
		echo "run_id=$(basename "$RUNDIR")"
		echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
		echo "host=$(hostname)"
		echo "kernel=$(uname -sr | tr ' ' '_')"
		echo "arch=$(uname -m)"
		echo "seed=$SEED_USED"
		echo "n_per_config=$N"
		echo "rtt=$RTT_LABEL"
		echo "additional_section=$ADDITIONAL"
		echo "role=$ROLE"
		echo "resolver=$RES_IP:$RES_PORT"
		echo "bind9=$("$DIG" -v 2>&1 | head -1 | tr ' ' '_')"
		echo "build=$BUILD_USED"
		echo "wolfssl_dir=$WOLFSSL_DIR"
		echo "wolfssl_aesni=$(wolfssl_accelerated)"
		echo "wolfssl_options=$(wolfssl_options)"
		echo "edns_buffer=1232"
	} > "$META"
}

if [ "$ROLE" = services ]; then
	mkdir -p "$RUNDIR"
	write_endpoints
	start_servers
	echo
	echo "   services up; Ctrl-C or SIGTERM to stop"
	while :; do
		/bin/sleep 3600 &
		wait $!
	done
fi

echo "== schedule"
"$HERE/darts_run" --configs "$CONFIGS" --n "$N" --seed "$SEED" --out "$SCHED"
SEED_USED=$(awk '/^# seed/ {print $3}' "$SCHED")
TOTAL=$(grep -vc '^#' "$SCHED")

BUILD_USED=$(build_label)
write_meta
echo "   $TOTAL samples, seed $SEED_USED -> $SCHED"

if [ "$DRYRUN" = 1 ]; then
	echo "   dry run; stopping here"
	exit 0
fi

write_endpoints

if [ "$ROLE" != client ]; then
	start_servers
else
	echo "== services: remote (role=client)"
fi

# Discarded warm-up: a process's first connection includes lazy initialization.
if [ "$PREWARM" -gt 0 ]; then
	echo "== pre-warm ($PREWARM per configuration, discarded)"
	RAW_REAL=$RAW
	RAW=/dev/null
	tail -n +2 "$CONFIGS" | while IFS=, read -r name port proto payload mode dns anchor; do
		[ -n "${name:-}" ] || continue
		i=0
		while [ "$i" -lt "$PREWARM" ]; do
			sample 0 "$name" "$port" "$proto" "$payload" "$mode" \
				warm "$anchor"
			i=$((i + 1))
		done
	done
	RAW=$RAW_REAL
fi

echo "== run"
done_n=0
grep -v '^#' "$SCHED" | while read -r seq config port proto payload mode dns anchor; do
	sample "$seq" "$config" "$port" "$proto" "$payload" "$mode" "$dns" \
		"$anchor"
	done_n=$((done_n + 1))
	if [ $((done_n % 50)) = 0 ]; then
		printf "\r   %s/%s" "$done_n" "$TOTAL"
	fi
done
printf "\r   %s/%s\n" "$TOTAL" "$TOTAL"

stop_servers

# Prepend the run's environment columns to every row.
if [ -s "$RAW" ]; then
	RUN_ID=$(basename "$RUNDIR")
	KERNEL=$(uname -sr | tr ' ' '_')
	HOSTN=$(hostname)
	awk -v run="$RUN_ID" -v host="$HOSTN" -v kern="$KERNEL" \
		-v bld="$BUILD_USED" \
		-v seed="$SEED_USED" -v rtt="$RTT_LABEL" -v addl="$ADDITIONAL" \
		'NR == 1 { print "run_id,host,kernel,build,seed,rtt,additional," $0; next }
		 { print run "," host "," kern "," bld "," seed "," rtt "," addl "," $0 }' \
		"$RAW" > "$RUNDIR/run.csv"
	rows=$(($(wc -l < "$RUNDIR/run.csv") - 1))
	echo
	echo "   $rows rows -> $RUNDIR/run.csv"
	echo "   meta      -> $META"
else
	echo "run: no rows were produced; see $RUNDIR/client.log" >&2
	exit 1
fi
