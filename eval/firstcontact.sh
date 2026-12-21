#!/bin/sh
#
# firstcontact.sh: check the cold and warm anchor paths and the re-bootstrap
# rule.  Needs a generated zone and running servers (./servers.sh start).
#
# Usage: ./firstcontact.sh [outdir]

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DARTS=${DARTS:-$HERE/../darts}
OUT=${1:-$HERE/out}
ORIGIN=${ORIGIN:-example.com}
SVCPORT=${SVCPORT:-8443}

CACHE="$OUT/anchor-cache"
OWNER="_${SVCPORT}._tcp.${ORIGIN}"
TMP=$(mktemp -d)

pass=0
fail=0
anchord_pid=""

cleanup() {
	if [ -n "$anchord_pid" ]; then
		kill "$anchord_pid" 2>/dev/null || true
		j=0
		while [ $j -lt 60 ]; do
			kill -0 "$anchord_pid" 2>/dev/null || break
			j=$((j + 1))
			/bin/sleep 0.05
		done
		wait "$anchord_pid" 2>/dev/null || true
		anchord_pid=""
	fi
}
trap 'cleanup; rm -rf "$TMP"' EXIT INT TERM

chk() {
	if [ "$1" = ok ]; then
		printf "  %-4s %s\n" PASS "$2"
		pass=$((pass + 1))
	else
		printf "  %-4s %s\n" FAIL "$2"
		[ $# -ge 3 ] && printf "        %s\n" "$3"
		fail=$((fail + 1))
	fi
}

start_anchord() {
	# $1 = cert, $2 = key, $3 = port
	cleanup
	: > "$TMP/ready"
	"$DARTS/anchord" --anchor-dir "$OUT/anchors" --name "$ORIGIN" \
		--port "$3" --cert "$1" --key "$2" >/dev/null 2>"$TMP/ready" &
	anchord_pid=$!
	i=0
	while [ $i -lt 100 ]; do
		[ -s "$TMP/ready" ] && break
		i=$((i + 1))
		/bin/sleep 0.02
	done
}

fetch() {
	set +e
	"$DARTS/dartsc" --name "$ORIGIN" --svcport "$SVCPORT" --proto tcp \
		--anchor-fetch --cache-dir "$CACHE" "$@" \
		>"$TMP/out" 2>"$TMP/err"
	rc=$?
	set -e
	return $rc
}

echo "First contact: cold anchor over TLS 1.3"
echo

# 1. cold: no cache, fetch over TLS
rm -rf "$CACHE"
start_anchord "$HERE/pki/server.cert.pem" "$HERE/pki/server.key.pem" "$SVCPORT"
if fetch && grep -q 'anchor=cold' "$TMP/out"; then
	chk ok "cold: fetched over TLS and accepted"
else
	chk no "cold: fetched over TLS and accepted" "$(cat "$TMP/out" "$TMP/err")"
fi

# 2. the fetched anchor is the real one
if cmp -s "$CACHE/$OWNER.anchor" "$OUT/anchors/$OWNER.anchor"; then
	chk ok "fetched anchor is byte-identical to the pre-provisioned one"
else
	chk no "fetched anchor is byte-identical to the pre-provisioned one"
fi

# 3. warm: served from the cache, no handshake
if fetch && grep -q 'anchor=warm' "$TMP/out"; then
	chk ok "warm: served from the cache"
else
	chk no "warm: served from the cache" "$(cat "$TMP/out")"
fi

# 4. a different CA must not be trusted
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/other.key" 2>/dev/null
openssl req -x509 -new -key "$TMP/other.key" -sha256 -days 1 \
	-subj "/CN=Some Other CA" -out "$TMP/other.crt" 2>/dev/null
rm -rf "$CACHE"
if fetch --ca "$TMP/other.crt"; then
	chk no "unknown CA rejected" "first contact succeeded against a CA we do not trust"
elif [ -e "$CACHE/$OWNER.anchor" ]; then
	chk no "unknown CA rejected" "an anchor was cached despite the failure"
else
	chk ok "unknown CA rejected, nothing cached"
fi

# 5. right CA, wrong name: only wolfSSL_check_domain_name catches this
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/wn.key" 2>/dev/null
openssl req -new -key "$TMP/wn.key" -subj "/CN=wrong.example.net" \
	-out "$TMP/wn.csr" 2>/dev/null
printf 'subjectAltName=DNS:wrong.example.net\n' > "$TMP/wn.ext"
openssl x509 -req -in "$TMP/wn.csr" -CA "$HERE/pki/ca.cert.pem" \
	-CAkey "$HERE/pki/ca.key.pem" -CAcreateserial -sha256 -days 1 \
	-extfile "$TMP/wn.ext" -out "$TMP/wn.crt" 2>/dev/null

start_anchord "$TMP/wn.crt" "$TMP/wn.key" "$SVCPORT"
rm -rf "$CACHE"
if fetch; then
	chk no "wrong name rejected" "first contact succeeded against the wrong name"
elif [ -e "$CACHE/$OWNER.anchor" ]; then
	chk no "wrong name rejected" "an anchor was cached despite the failure"
else
	chk ok "right CA but wrong name rejected, nothing cached"
fi

# 6 to 8: re-bootstrap only with DNSSEC validation, and only once.  The stale
# anchor binds a different DARTS key.
mkdir -p "$TMP/keys" "$TMP/anchors"
"$DARTS/genzone" --keygen --keydir "$TMP/keys" >/dev/null 2>&1
"$DARTS/genzone" --profiles "$HERE/profiles.csv" --keydir "$TMP/keys" \
	--origin "$ORIGIN" --ttl 300 --anchor-dir "$TMP/anchors" \
	--cert-key "$HERE/pki/server.key.der" --out "$TMP/other.zone" \
	>/dev/null 2>&1

stale_cache() {
	rm -rf "$CACHE"
	mkdir -p "$CACHE"
	cp "$TMP/anchors/$OWNER.anchor" "$CACHE/"
}

start_anchord "$HERE/pki/server.cert.pem" "$HERE/pki/server.key.pem" "$SVCPORT"

stale_cache
if fetch && grep -q 'anchor=cold' "$TMP/out"; then
	chk ok "stale anchor + AD: re-bootstrapped once and accepted"
else
	chk no "stale anchor + AD: re-bootstrapped once and accepted" \
		"$(cat "$TMP/out" "$TMP/err")"
fi

stale_cache
set +e
"$DARTS/dartsc" --name "$ORIGIN" --svcport "$SVCPORT" --proto tcp \
	--anchor-fetch --cache-dir "$CACHE" --no-dnssec \
	>"$TMP/out" 2>"$TMP/err"
rc=$?
set -e
if [ "$rc" = 2 ] && ! grep -q 're-bootstrapping' "$TMP/err"; then
	chk ok "stale anchor without AD: refused, no re-bootstrap (no oracle)"
else
	chk no "stale anchor without AD: refused, no re-bootstrap (no oracle)" \
		"exit $rc: $(cat "$TMP/out" "$TMP/err")"
fi

# The server now serves the stale anchor too, so re-bootstrapping cannot help.
start_anchord "$HERE/pki/server.cert.pem" "$HERE/pki/server.key.pem" "$SVCPORT"
cleanup
"$DARTS/anchord" --anchor-dir "$TMP/anchors" --name "$ORIGIN" \
	--port "$SVCPORT" --cert "$HERE/pki/server.cert.pem" \
	--key "$HERE/pki/server.key.pem" >/dev/null 2>"$TMP/ready" &
anchord_pid=$!
i=0
while [ $i -lt 100 ]; do
	[ -s "$TMP/ready" ] && break
	i=$((i + 1))
	/bin/sleep 0.02
done

stale_cache
set +e
"$DARTS/dartsc" --name "$ORIGIN" --svcport "$SVCPORT" --proto tcp \
	--anchor-fetch --cache-dir "$CACHE" >"$TMP/out" 2>"$TMP/err"
rc=$?
set -e
if [ "$rc" = 2 ]; then
	chk ok "re-bootstrap that does not help: refused, tried once"
else
	chk no "re-bootstrap that does not help: refused, tried once" \
		"exit $rc: $(cat "$TMP/out" "$TMP/err")"
fi

cleanup

# Leave a usable cache behind, so a later run starts warm.
start_anchord "$HERE/pki/server.cert.pem" "$HERE/pki/server.key.pem" "$SVCPORT"
rm -rf "$CACHE"
fetch || true
cleanup

echo
echo "  $pass pass, $fail fail"
[ "$fail" -eq 0 ]
