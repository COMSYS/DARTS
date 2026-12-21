#!/bin/sh
#
# zonescale.sh: sweep the number of endpoints against the record signature
# algorithm and measure zone size, signing time, named RSS and AXFR bytes.
#
# Usage: ./zonescale.sh [outdir]
#
# Writes <outdir>/zonescale.csv and prints a table.

set -eu

# A comma decimal separator would shift the CSV columns.
LC_ALL=C
export LC_ALL

HERE=$(cd "$(dirname "$0")" && pwd)
DARTS=${DARTS:-$HERE/../darts}
OUT=${1:-$HERE/out}/zonescale
ORIGIN=${ORIGIN:-example.com}
BIND=${BIND:-$HERE/../depends/bind9}
PORT=${ZONESCALE_PORT:-5399}

COUNTS=${COUNTS:-"10 100 1000"}
# 0: the same SVCB records without secprofile; 1 ECDSA P-256, 5 ECDSA P-384,
# 4 ML-DSA-87.
SIGS=${SIGS:-"0 1 5 4"}

KEYGEN="$BIND/bin/dnssec/dnssec-keygen"
SIGNZONE="$BIND/bin/dnssec/dnssec-signzone"
NAMED="$BIND/bin/named/named"
DIG="$BIND/bin/dig/dig"
CHECKZONE="$BIND/bin/check/named-checkzone"

# Signing timer: GNU date %N, else /usr/bin/time (BSD date has no %N), else
# a blank column.
if [ "$(date +%s%N 2>/dev/null | tr -dc 'N')" != "N" ] &&
	[ -n "$(date +%s%N 2>/dev/null)" ]; then
	TIMER=ns
elif [ -x /usr/bin/time ]; then
	TIMER=usrbin
else
	TIMER=none
	echo "zonescale: no usable timer; sign_seconds will be blank" >&2
fi

TSHARK=${TSHARK:-/Applications/Wireshark.app/Contents/MacOS/tshark}
[ -x "$TSHARK" ] || TSHARK=$(command -v tshark 2>/dev/null || echo "")

# Loopback interface: `lo` on Linux, `lo0` on BSD and macOS.
LOIF=${LOIF:-lo}
[ -d /sys/class/net/lo ] || LOIF=lo0

# The DARTS signing keys from mkzone.sh, generated below if missing.
KEYDIR=${KEYDIR:-$(dirname "$OUT")/keys}

CSV="$OUT/zonescale.csv"
named_pid=""

cleanup() {
	if [ -n "$named_pid" ]; then
		kill "$named_pid" 2>/dev/null || true
		i=0
		while [ $i -lt 60 ]; do
			kill -0 "$named_pid" 2>/dev/null || break
			i=$((i + 1))
			/bin/sleep 0.05
		done
		named_pid=""
	fi
}
trap cleanup EXIT INT TERM

for t in "$KEYGEN" "$SIGNZONE" "$NAMED" "$DIG" "$CHECKZONE" "$DARTS/genzone"; do
	if [ ! -x "$t" ]; then
		echo "zonescale: $t missing; run make in $BIND and in this directory first" >&2
		exit 1
	fi
done

sig_name() {
	case "$1" in
	0) echo "none" ;;
	1) echo "ECDSA-P256" ;;
	2) echo "ML-DSA-44" ;;
	3) echo "ML-DSA-65" ;;
	4) echo "ML-DSA-87" ;;
	5) echo "ECDSA-P384" ;;
	*) echo "sig$1" ;;
	esac
}

filesize() {
	wc -c < "$1" | tr -d ' '
}

mkdir -p "$OUT/keys" "$KEYDIR"

if [ ! -f "$KEYDIR/darts-1.key" ] || [ ! -f "$KEYDIR/darts-5.key" ]; then
	"$DARTS/genzone" --keygen --keydir "$KEYDIR" >/dev/null
	echo "   generated DARTS signing keys in $KEYDIR"
fi

# One DNSSEC keypair for all configurations, so only the record signature
# varies.
if ! ls "$OUT"/keys/K"$ORIGIN".*.key >/dev/null 2>&1; then
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/keys" -f KSK "$ORIGIN" >/dev/null
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/keys" "$ORIGIN" >/dev/null
fi

echo "n,sig_alg,sig_name,zone_bytes,signed_bytes,sign_seconds,named_rss_kb,axfr_wire_bytes" \
	> "$CSV"

printf "zone scaling (%s)\n\n" "$ORIGIN"
printf "  %6s %-11s %12s %12s %9s %10s %12s\n" \
	n algorithm "zone B" "signed B" "sign s" "RSS kB" "AXFR B"

for sig in $SIGS; do
	name=$(sig_name "$sig")
	# The configuration without DARTS needs a valid but unused sig_alg.
	{
		head -n 1 "$HERE/profiles.csv"
		printf '8443,tcp,1,2,1,1,0x1301,0x0017,%s,h2,,\n' \
			"$([ "$sig" = 0 ] && echo 1 || echo "$sig")"
	} > "$OUT/one.csv"
	absent=""
	[ "$sig" = 0 ] && absent="--attack absent"

	for n in $COUNTS; do
		work="$OUT/n$n-s$sig"
		rm -rf "$work"
		mkdir -p "$work"
		cp "$OUT"/keys/K"$ORIGIN".* "$work/"

		# shellcheck disable=SC2086
		"$DARTS/genzone" --profiles "$OUT/one.csv" --keydir "$KEYDIR" \
			--origin "$ORIGIN" --ttl 300 --count "$n" $absent \
			--out "$work/$ORIGIN.zone" 2>/dev/null

		zone_bytes=$(filesize "$work/$ORIGIN.zone")

		case "$TIMER" in
		ns)
			t0=$(date +%s%N)
			( cd "$work" && "$SIGNZONE" -o "$ORIGIN" -K . \
				-S "$ORIGIN.zone" >/dev/null )
			t1=$(date +%s%N)
			# Subtract first: a nanosecond epoch loses precision as a double.
			sign_seconds=$(awk -v n="$((t1 - t0))" \
				'BEGIN { printf "%.3f", n / 1000000000 }')
			;;
		usrbin)
			( cd "$work" && /usr/bin/time -p "$SIGNZONE" -o "$ORIGIN" \
				-K . -S "$ORIGIN.zone" >/dev/null ) \
				2>"$work/time.txt"
			sign_seconds=$(awk '/^real/ {print $2}' "$work/time.txt")
			;;
		*)
			( cd "$work" && "$SIGNZONE" -o "$ORIGIN" -K . \
				-S "$ORIGIN.zone" >/dev/null )
			sign_seconds=""
			;;
		esac
		signed_bytes=$(filesize "$work/$ORIGIN.zone.signed")

		"$CHECKZONE" -q "$ORIGIN" "$work/$ORIGIN.zone.signed" \
			>/dev/null 2>&1 ||
			echo "zonescale: WARNING n=$n $name failed checkzone" >&2

		cat > "$work/named.conf" <<EOF
options {
    directory "$work";
    listen-on port $PORT { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    pid-file "named.pid";
    allow-transfer { 127.0.0.1; };
};
zone "$ORIGIN" { type primary; file "$ORIGIN.zone.signed"; };
EOF

		cleanup
		rm -f "$work/named.pid"
		"$NAMED" -c "$work/named.conf" -L "$work/named.log"
		i=0
		while [ $i -lt 100 ]; do
			[ -s "$work/named.pid" ] && break
			i=$((i + 1))
			/bin/sleep 0.05
		done
		named_pid=$(cat "$work/named.pid" 2>/dev/null || echo "")
		if [ -z "$named_pid" ]; then
			echo "zonescale: named did not start for n=$n $name" >&2
			tail -3 "$work/named.log" >&2 || true
			continue
		fi

		# Let the zone finish loading.
		/bin/sleep 1
		named_rss_kb=$(ps -o rss= -p "$named_pid" | tr -d ' ')

		axfr_wire_bytes=""
		if [ -n "$TSHARK" ]; then
			"$TSHARK" -i "$LOIF" -f "tcp port $PORT" -a duration:20 \
				-w "$work/axfr.pcap" >/dev/null 2>&1 &
			cap=$!
			/bin/sleep 1.2
			"$DIG" @127.0.0.1 -p "$PORT" +noall "$ORIGIN" AXFR \
				>/dev/null 2>&1 || true
			/bin/sleep 0.5
			kill "$cap" 2>/dev/null || true
			wait "$cap" 2>/dev/null || true
			axfr_wire_bytes=$("$TSHARK" -r "$work/axfr.pcap" \
				-T fields -e tcp.len 2>/dev/null |
				awk '{s += $1} END {print s + 0}')
			# Zero means the capture failed; leave the column blank.
			if [ "${axfr_wire_bytes:-0}" -eq 0 ] 2>/dev/null; then
				echo "zonescale: AXFR capture on $LOIF produced no" \
					"bytes for n=$n $name; leaving the column" \
					"blank" >&2
				axfr_wire_bytes=""
			fi
		fi

		cleanup

		printf "  %6s %-11s %12s %12s %9s %10s %12s\n" \
			"$n" "$name" "$zone_bytes" "$signed_bytes" \
			"$sign_seconds" "$named_rss_kb" \
			"${axfr_wire_bytes:--}"
		printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
			"$n" "$sig" "$name" "$zone_bytes" "$signed_bytes" \
			"$sign_seconds" "$named_rss_kb" \
			"${axfr_wire_bytes:-}" >> "$CSV"
	done
done

echo
echo "  wrote $CSV"
