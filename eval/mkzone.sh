#!/bin/sh
#
# mkzone.sh: generate the evaluation zone: test PKI, DARTS keys, signed
# records, anchors, rogue-resolver variants, DNSSEC and both named.conf files.
#
# Usage: ./mkzone.sh [outdir] [options]
#
#   --auth-address A      authoritative server, also ns.<origin> and ns.root
#   --service-address A   zone apex A record, where clients connect
#   --resolver-address A  resolver listen address
#   --allow "a; b;"       who may query and use rndc (BIND address-match list)
#   --auth-port N         default 5300
#   --resolver-port N     default 5301
#
# Addresses default to 127.0.0.1.  Requires the patched BIND.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DARTS=${DARTS:-$HERE/../darts}
OUT=""
ORIGIN=${ORIGIN:-example.com}
BIND=${BIND:-$HERE/../depends/bind9}
TTL=${TTL:-300}

# Keys live with the generated state, which outlives the container.
KEYDIR=${KEYDIR:-}

AUTH_ADDR=${AUTH_ADDR:-127.0.0.1}
SVC_ADDR=${SVC_ADDR:-127.0.0.1}
RES_ADDR=${RES_ADDR:-127.0.0.1}
ALLOW=${ALLOW:-127.0.0.1}
AUTH_PORT=${AUTH_PORT:-5300}
RES_PORT=${RES_PORT:-5301}
AUTH_RNDC_PORT=${AUTH_RNDC_PORT:-8952}

while [ $# -gt 0 ]; do
	case "$1" in
	--auth-address) AUTH_ADDR=$2; shift 2 ;;
	--service-address) SVC_ADDR=$2; shift 2 ;;
	--resolver-address) RES_ADDR=$2; shift 2 ;;
	--allow) ALLOW=$2; shift 2 ;;
	--auth-port) AUTH_PORT=$2; shift 2 ;;
	--resolver-port) RES_PORT=$2; shift 2 ;;
	-*) echo "mkzone: unknown option $1" >&2; exit 1 ;;
	*) OUT=$1; shift ;;
	esac
done
[ -n "$OUT" ] || OUT="$HERE/out"
[ -n "$KEYDIR" ] || KEYDIR="$OUT/keys"

KEYGEN="$BIND/bin/dnssec/dnssec-keygen"
SIGNZONE="$BIND/bin/dnssec/dnssec-signzone"
DSFROMKEY="$BIND/bin/dnssec/dnssec-dsfromkey"
CONFGEN="$BIND/bin/confgen/rndc-confgen"

for t in "$KEYGEN" "$SIGNZONE" "$DSFROMKEY" "$CONFGEN"; do
	if [ ! -x "$t" ]; then
		echo "mkzone: $t not built; run make in $BIND first" >&2
		exit 1
	fi
done

mkdir -p "$OUT" "$OUT/anchors" "$OUT/rogue" "$OUT/dnssec"

echo "== test PKI"
if [ ! -f "$HERE/pki/server.key.der" ]; then
	"$HERE/pki/mkpki.sh" "$HERE/pki" "$ORIGIN"
else
	echo "   reusing $HERE/pki"
fi

echo "== DARTS signing keys"
if [ ! -f "$KEYDIR/darts-1.key" ] || [ ! -f "$KEYDIR/darts-5.key" ]; then
	mkdir -p "$KEYDIR"
	"$DARTS/genzone" --keygen --keydir "$KEYDIR"
	# Cached anchors bind the old keys.
	rm -rf "$OUT/anchor-cache"
else
	echo "   reusing $KEYDIR"
fi

echo "== zone + anchor binding blobs"
"$DARTS/genzone" --profiles "$HERE/profiles.csv" --keydir "$KEYDIR" \
	--origin "$ORIGIN" --ttl "$TTL" \
	--service-address "$SVC_ADDR" --ns-address "$AUTH_ADDR" \
	--anchor-dir "$OUT/anchors" --cert-key "$HERE/pki/server.key.der" \
	--out "$OUT/$ORIGIN.zone"

echo "== rogue-resolver variant zones"
for a in downgrade forge expired future replay-endpoint replay-transport \
	badversion absent badproto crossproto liedlevel unpinned \
	protonone zerovec; do
	"$DARTS/genzone" --profiles "$HERE/profiles.csv" --keydir "$KEYDIR" \
		--origin "$ORIGIN" --ttl "$TTL" --attack "$a" \
		--service-address "$SVC_ADDR" --ns-address "$AUTH_ADDR" \
		--out "$OUT/rogue/$a.zone" 2>/dev/null
done
echo "   wrote $(ls "$OUT"/rogue/*.zone | wc -l | tr -d ' ') variant zones"

echo "== self-check: every honest record must verify"
"$DARTS/checkzone" --zone "$OUT/$ORIGIN.zone" --origin "$ORIGIN" \
	--keydir "$KEYDIR" | tail -2

echo "== DNSSEC"
if [ ! -f "$OUT/dnssec/K$ORIGIN."*.key ] 2>/dev/null; then :; fi
if ! ls "$OUT"/dnssec/K"$ORIGIN".*.key >/dev/null 2>&1; then
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/dnssec" -f KSK "$ORIGIN" >/dev/null
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/dnssec" "$ORIGIN" >/dev/null
	echo "   generated KSK + ZSK"
else
	echo "   reusing keys in $OUT/dnssec"
fi

cp "$OUT/$ORIGIN.zone" "$OUT/dnssec/$ORIGIN.zone"
(cd "$OUT/dnssec" && "$SIGNZONE" -o "$ORIGIN" -K . -S "$ORIGIN.zone" >/dev/null)
cp "$OUT/dnssec/$ORIGIN.zone.signed" "$OUT/$ORIGIN.zone.signed"

ZONE_KSK=$(grep -l 'This is a key-signing key' "$OUT"/dnssec/K"$ORIGIN".*.key |
	head -1)

# Signed root with delegation and DS, served by the same named: hints and glue
# carry no port, so the whole chain must share one address and port.
echo "== root zone"
mkdir -p "$OUT/root"
if ! ls "$OUT"/root/K.+*.key >/dev/null 2>&1; then
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/root" -f KSK . >/dev/null
	"$KEYGEN" -a ECDSAP256SHA256 -K "$OUT/root" . >/dev/null
	echo "   generated root KSK + ZSK"
else
	echo "   reusing keys in $OUT/root"
fi

{
	echo "\$TTL 300"
	echo ".               IN  SOA   ns.root. hostmaster.root. ("
	echo "                          $(date +%Y%m%d%H) 3600 900 604800 300 )"
	echo ".               IN  NS    ns.root."
	echo "ns.root.        IN  A     $AUTH_ADDR"
	echo ""
	echo "; delegation to the test zone, with a real DS"
	echo "$ORIGIN.    IN  NS    ns.$ORIGIN."
	echo "ns.$ORIGIN. IN  A     $AUTH_ADDR"
	"$DSFROMKEY" -2 "$ZONE_KSK"
} > "$OUT/root/root.zone"

(cd "$OUT/root" && "$SIGNZONE" -o . -K . -S root.zone >/dev/null)

cat > "$OUT/root.hint" <<EOF
.               3600000  IN  NS  ns.root.
ns.root.        3600000  IN  A   $AUTH_ADDR
EOF

# Trust anchors: root for the resolver, zone for delv against auth alone.
mk_anchor() {
	# $1 KSK .key file, $2 zone name with trailing dot, $3 output
	awk -v zone="$2" '
		/^;/ { next }
		NF > 0 {
			for (i = 1; i <= NF; i++) if ($i == "DNSKEY") break
			printf "trust-anchors {\n    %s static-key %s %s %s \"", \
				zone, $(i+1), $(i+2), $(i+3)
			for (j = i + 4; j <= NF; j++) printf "%s", $j
			printf "\";\n};\n"
			exit
		}' "$1" > "$3"
}

ROOT_KSK=$(grep -l 'This is a key-signing key' "$OUT"/root/K.+*.key | head -1)
mk_anchor "$ROOT_KSK" "." "$OUT/root.anchor.key"
mk_anchor "$ZONE_KSK" "$ORIGIN." "$OUT/zone.anchor.key"

# One rndc key for both servers.
if [ ! -f "$OUT/rndc.key" ]; then
	"$CONFGEN" -a -q -c "$OUT/rndc.key" -k rndc-key
	echo "   generated $OUT/rndc.key"
fi

# named cannot write to a host-owned $OUT in a container; a fresh subdirectory
# is writable.
mkdir -p "$OUT/auth"

cat > "$OUT/named.conf" <<EOF
# Generated by mkzone.sh; edits are overwritten.
#   authoritative  $AUTH_ADDR:$AUTH_PORT   rndc :$AUTH_RNDC_PORT
#   service (apex) $SVC_ADDR
#   allow          $ALLOW
include "$OUT/rndc.key";
controls {
    inet $AUTH_ADDR port $AUTH_RNDC_PORT allow { $ALLOW; } keys { "rndc-key"; };
};
options {
    directory "$OUT/auth";
    # A specific address, never the wildcard: on a systemd host
    # systemd-resolved already holds 127.0.0.53:53.
    listen-on port $AUTH_PORT { $AUTH_ADDR; };
    listen-on-v6 { none; };
    recursion no;
    pid-file "named.pid";
    session-keyfile "session.key";
    dnssec-validation no;
};
zone "." { type primary; file "$OUT/root/root.zone.signed"; };
zone "$ORIGIN" { type primary; file "$OUT/$ORIGIN.zone.signed"; };
EOF

echo "== recursive resolver"
ORIGIN="$ORIGIN" BIND="$BIND" "$HERE/mkresolver.sh" "$OUT" \
	--listen-address "$RES_ADDR" --auth-address "$AUTH_ADDR" \
	--allow "$ALLOW" --auth-port "$AUTH_PORT" --listen-port "$RES_PORT"

echo
echo "mkzone: done."
echo "  zone     $OUT/$ORIGIN.zone.signed"
echo "  anchors  $OUT/anchors/"
echo "  rogue    $OUT/rogue/"
echo "  root     $OUT/root/root.zone.signed (delegation + DS)"
echo "  resolver $OUT/resolver/named.conf"
echo
echo "start both:  $HERE/servers.sh start"
echo "query:       $BIND/bin/dig/dig @127.0.0.1 -p 5301 +dnssec +nocookie \\"
echo "                 _8443._tcp.$ORIGIN SVCB"
echo "cold cache:  $HERE/servers.sh flush _8443._tcp.$ORIGIN"
echo
echo "the authoritative server alone, without the resolver:"
echo "  serve:     $BIND/bin/named/named -g -c $OUT/named.conf"
echo "  query:     $BIND/bin/dig/dig @127.0.0.1 -p 5300 +dnssec +nocookie \\"
echo "                 _8443._tcp.$ORIGIN SVCB"
echo "  validate:  $BIND/bin/delv/delv @127.0.0.1 -p 5300 -a $OUT/zone.anchor.key \\"
echo "                 +root=$ORIGIN _8443._tcp.$ORIGIN SVCB"
