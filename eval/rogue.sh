#!/bin/sh
#
# rogue.sh: run the rogue-resolver table.  Each row serves a variant zone
# through rogued and passes only on the expected verdict and reason.
#
# Usage: ./rogue.sh [outdir]

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DARTS=${DARTS:-$HERE/../darts}
OUT=${1:-$HERE/out}
ORIGIN=${ORIGIN:-example.com}
PORT=${ROGUE_PORT:-5399}

# Rows 10 and 11 test the handshake, so they need the real resolver.
RES_ADDR=${RES_ADDR:-127.0.0.1}
RES_PORT=${RES_PORT:-5301}
SRV_PORT=${SRV_PORT:-18443}
CERT="$HERE/pki/server.cert.pem"
KEY="$HERE/pki/server.key.pem"

ENDPOINT_PORT=8443
ENDPOINT_PROTO=tcp
OWNER="_${ENDPOINT_PORT}._${ENDPOINT_PROTO}.${ORIGIN}"
ANCHOR="$OUT/anchors/$OWNER.anchor"

pass=0
fail=0
skip=0
rogue_pid=""
READY=${TMPDIR:-/tmp}/rogued.$$.ready

# Wait for rogued to exit, so the next row never gets the previous zone.
cleanup() {
	if [ -n "$rogue_pid" ]; then
		kill "$rogue_pid" 2>/dev/null || true
		j=0
		while [ $j -lt 60 ]; do
			kill -0 "$rogue_pid" 2>/dev/null || break
			j=$((j + 1))
			/bin/sleep 0.05
		done
		wait "$rogue_pid" 2>/dev/null || true
		rogue_pid=""
	fi
	rm -f "$READY"
}

srv_pid=""
stop_srv() {
	if [ -n "$srv_pid" ]; then
		kill "$srv_pid" 2>/dev/null || true
		j=0
		while [ $j -lt 60 ]; do
			kill -0 "$srv_pid" 2>/dev/null || break
			j=$((j + 1))
			/bin/sleep 0.05
		done
		wait "$srv_pid" 2>/dev/null || true
		srv_pid=""
	fi
}
trap 'cleanup; stop_srv' EXIT INT TERM

for f in "$HERE/rogued" "$DARTS/dartsc" "$ANCHOR"; do
	if [ ! -e "$f" ]; then
		echo "rogue: $f missing; run make and ./mkzone.sh first" >&2
		exit 1
	fi
done

# row <n> <zone> <exit> <expected-text> <description> [rogued args...]
CLIENT_ARGS=

row() {
	n=$1
	zone=$2
	want_exit=$3
	want_text=$4
	desc=$5
	shift 5

	cleanup
	: > "$READY"
	"$HERE/rogued" --zone "$zone" --origin "$ORIGIN" --port "$PORT" "$@" \
		2>"$READY" &
	rogue_pid=$!

	# rogued prints a ready line after binding.
	i=0
	while [ $i -lt 100 ]; do
		[ -s "$READY" ] && break
		i=$((i + 1))
		/bin/sleep 0.02
	done

	set +e
	# CLIENT_ARGS: extra client flags, unquoted on purpose; "$@" goes to rogued.
	got=$("$DARTS/dartsc" --server 127.0.0.1 --port "$PORT" \
		--name "$ORIGIN" --svcport "$ENDPOINT_PORT" \
		--proto "$ENDPOINT_PROTO" --anchor-file "$ANCHOR" \
		$CLIENT_ARGS 2>&1)
	got_exit=$?
	set -e
	CLIENT_ARGS=
	cleanup

	reason=$(printf '%s' "$got" | sed 's/^[^ ]*  *//')

	if [ "$got_exit" = "$want_exit" ] &&
		printf '%s' "$got" | grep -q -- "$want_text"; then
		printf "  %-4s %2s  %-34s %s\n" PASS "$n" "$desc" "$reason"
		pass=$((pass + 1))
	else
		printf "  %-4s %2s  %-34s\n" FAIL "$n" "$desc"
		printf "        wanted exit %s containing '%s'\n" "$want_exit" \
			"$want_text"
		printf "        got    exit %s: %s\n" "$got_exit" "$got"
		fail=$((fail + 1))
	fi
}

skiprow() {
	printf "  %-4s %2s  %-34s %s\n" SKIP "$1" "$2" "$3"
	skip=$((skip + 1))
}

echo "rogue-resolver table"
echo "  client: dartsc      rogue resolver: rogued on 127.0.0.1:$PORT"
echo "  endpoint under test: $OWNER"
echo

#            n  zone                              exit  expected reason
row 1 "$OUT/$ORIGIN.zone" 0 "ACCEPT" "well-formed profile"
row 2 "$OUT/rogue/downgrade.zone" 2 "bad signature" "dimensions zeroed in transit"
row 3 "$OUT/rogue/forge.zone" 2 "bad signature" "signature bytes corrupted"
row 4 "$OUT/rogue/expired.zone" 2 "expired" "not_after in the past"
row 5 "$OUT/rogue/future.zone" 2 "not yet valid" "not_before in the future"
row 6 "$OUT/rogue/replay-endpoint.zone" 2 "bad signature" "cross-endpoint replay"
row 7 "$OUT/rogue/replay-transport.zone" 2 "bad signature" "cross-transport replay"
row 8 "$OUT/rogue/badversion.zone" 3 "unknown version" "unknown version"
row 9 "$OUT/rogue/absent.zone" 3 "without secprofile" "secprofile absent"

# tlsrow <n> <endpoint-port> <server-suite> <expected-exit> <expected-text>
#        <description> [extra client args...]
# Runs a server on SRV_PORT whose suite differs from the published profile.
tlsrow() {
	n=$1
	ep=$2
	srv_suite=$3
	want_exit=$4
	want_text=$5
	desc=$6
	shift 6

	stop_srv
	"$DARTS/darts_server" --port "$SRV_PORT" --origin "$ORIGIN" \
		--suite "$srv_suite" --group 0x0017 \
		--cert "$CERT" --key "$KEY" --quiet >/dev/null 2>&1 &
	srv_pid=$!
	i=0
	while [ $i -lt 100 ]; do
		if command -v nc >/dev/null 2>&1 &&
			nc -z 127.0.0.1 "$SRV_PORT" 2>/dev/null; then
			break
		fi
		i=$((i + 1))
		/bin/sleep 0.02
	done

	set +e
	# The test server runs here, not at the zone's service address.
	got=$("$DARTS/darts_client" --server "$RES_ADDR" --port "$RES_PORT" \
		--name "$ORIGIN" --svcport "$ep" --proto tcp \
		--service-ip 127.0.0.1 --service-port "$SRV_PORT" --payload 256 \
		--anchor-dir "$OUT/anchors" "$@" 2>&1)
	got_exit=$?
	set -e
	stop_srv

	if [ "$got_exit" = "$want_exit" ] &&
		printf '%s' "$got" | grep -q -- "$want_text"; then
		printf "  %-4s %2s  %-34s %s\n" PASS "$n" "$desc" "$want_text"
		pass=$((pass + 1))
	else
		printf "  %-4s %2s  %-34s\n" FAIL "$n" "$desc"
		printf "        wanted exit %s containing '%s'\n" "$want_exit" \
			"$want_text"
		printf "        got    exit %s: %s\n" "$got_exit" "$got"
		fail=$((fail + 1))
	fi
}

if [ -x "$DARTS/darts_server" ] && [ -x "$DARTS/darts_client" ] &&
	"$DARTS/dartsc" --server "$RES_ADDR" --port "$RES_PORT" \
		--name "$ORIGIN" --svcport "$ENDPOINT_PORT" --proto tcp \
		--anchor-file "$ANCHOR" >/dev/null 2>&1
then
	# 10: profile says 0x1303, server offers 0x1301; --offer-any lets the
	# handshake succeed so the readback must catch it.
	tlsrow 10 8452 0x1301 1 "SUITE-MISMATCH" \
		"server below the advertised suite" --offer-any

	# 11: client offers only integrity-only, below the server's floor.
	tlsrow 11 8443 0x1301 1 "HANDSHAKE-FAILED" \
		"client below the per-SNI floor" --force-suite 0xC0B4
else
	skiprow 10 "server below the advertised suite" \
		"needs darts_server and a running resolver"
	skiprow 11 "client below the per-SNI floor" \
		"needs darts_server and a running resolver"
fi

# 12: a zero TTL must not collapse the re-validation interval.
row 12 "$OUT/$ORIGIN.zone" 0 "revalidate=60s" "TTL rewritten to 0" --ttl 0

# 13: an unsupported protocol (QUIC) falls back, like an unknown version.
row 13 "$OUT/rogue/badproto.zone" 3 "not spoken here" \
	"profile for a protocol we do not speak"

# 14: DTLS 1.3 under a `_tcp` owner name; fails if the client does not narrow
# its speakable set to the transport.
row 14 "$OUT/rogue/crossproto.zone" 3 "not spoken here" \
	"profile for the other transport's protocol"

# 15: levels stronger than the pinned suite delivers; the record is
# inconsistent, so it is rejected.
row 15 "$OUT/rogue/liedlevel.zone" 2 "but suite" \
	"claimed strength exceeds its suite"

# 16: no suite pinned, so there is nothing to cross-check.
row 16 "$OUT/rogue/unpinned.zone" 0 "ACCEPT" \
	"no codepoint pinned, levels only"

# 17 and 18: the same plaintext record; only a client that opts in accepts.
row 17 "$OUT/rogue/protonone.zone" 3 "not spoken here" \
	"plaintext declared, client does not speak it"

CLIENT_ARGS="--allow-plaintext" \
	row 18 "$OUT/rogue/protonone.zone" 0 "ACCEPT" \
	"plaintext declared, client opted in"

# 19: a zero profile under TLS is well formed; only the floor refuses it.
CLIENT_ARGS="--min-integrity 1" \
	row 19 "$OUT/rogue/zerovec.zone" 2 "below the required" \
	"zero profile under TLS, below floor"

echo
echo "  $pass pass, $fail fail, $skip skipped"
[ "$fail" -eq 0 ]
