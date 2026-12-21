#!/bin/sh
#
# mkpki.sh: test CAs and server certificates, which stand in for the web PKI
# at first contact.  The certificate key signs only anchor binding blobs.
#
#   (default)  ECDSA P-256   ca.*            server.*
#   p384       ECDSA P-384   ca-p384.*       server-p384.*
#   mldsa87    ML-DSA-87     ca-mldsa87.*    server-mldsa87.*
#
# An endpoint selects a variant through the `cert` column of profiles.csv.
# Existing server keys are kept.  ML-DSA needs OpenSSL 3.5 or later.
#
# Usage: ./mkpki.sh [outdir] [domain]

set -eu

OUT=${1:-.}
DOMAIN=${2:-example.com}
DAYS=${DAYS:-365}

mkdir -p "$OUT"
cd "$OUT"

# $1 label ("" for the default), $2 p256 | p384 | mldsa87
make_variant() {
	label=$1
	alg=$2
	sfx=${label:+-$label}
	ca=ca$sfx
	srv=server$sfx

	if [ -f "$srv.key.der" ]; then
		echo "mkpki: $alg ($srv.*) exists, keeping it"
		return 0
	fi

	umask 077
	case "$alg" in
	p256 | p384)
		curve=$([ "$alg" = p256 ] && echo prime256v1 || echo secp384r1)
		md=$([ "$alg" = p256 ] && echo -sha256 || echo -sha384)
		genkey() { openssl ecparam -name "$curve" -genkey -noout -out "$1"; }
		;;
	mldsa87)
		# ML-DSA signs the message itself; OpenSSL refuses a digest option.
		md=""
		genkey() { openssl genpkey -algorithm ML-DSA-87 -out "$1"; }
		if ! openssl list -signature-algorithms 2>/dev/null |
			grep -qi "ML-DSA-87"; then
			echo "mkpki: this OpenSSL ($(openssl version)) has no ML-DSA-87;" >&2
			echo "       generate the mldsa87 variant with OpenSSL >= 3.5" >&2
			exit 1
		fi
		;;
	esac

	echo "mkpki: $alg test CA ($ca.*)"
	genkey "$ca.key.pem"
	# shellcheck disable=SC2086
	openssl req -x509 -new -key "$ca.key.pem" $md -days "$DAYS" \
		-subj "/CN=DARTS\\+ test CA ($alg)/O=DARTS\\+ evaluation" \
		-addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-out "$ca.cert.pem"

	echo "mkpki: $alg server key and certificate for $DOMAIN ($srv.*)"
	genkey "$srv.key.pem"
	# shellcheck disable=SC2086
	openssl req -new -key "$srv.key.pem" $md \
		-subj "/CN=$DOMAIN" -out "$srv.csr.pem"

	cat > "$srv.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,DNS:*.$DOMAIN,IP:127.0.0.1
EOF

	# shellcheck disable=SC2086
	openssl x509 -req -in "$srv.csr.pem" -CA "$ca.cert.pem" \
		-CAkey "$ca.key.pem" -CAcreateserial $md -days "$DAYS" \
		-extfile "$srv.ext" -out "$srv.cert.pem"

	# DER for genzone: SEC1 for ECDSA, PKCS#8 for ML-DSA.
	case "$alg" in
	mldsa87)
		openssl pkey -in "$srv.key.pem" -outform DER -out "$srv.key.der"
		;;
	*)
		openssl ec -in "$srv.key.pem" -outform DER -out "$srv.key.der"
		;;
	esac

	# SPKI for verifying pre-provisioned anchors without a handshake.
	openssl pkey -in "$srv.key.pem" -pubout -outform DER -out "$srv.pub.der"

	rm -f "$srv.csr.pem" "$srv.ext"

	umask 022
	chmod 644 "$ca.cert.pem" "$srv.cert.pem"

	echo "mkpki: verifying the $alg chain"
	openssl verify -CAfile "$ca.cert.pem" "$srv.cert.pem"
}

make_variant "" p256
make_variant p384 p384
make_variant mldsa87 mldsa87

echo
echo "mkpki: wrote in $(pwd)"
echo "  ca[-L].cert.pem      client trust anchor (wolfSSL_CTX_load_verify_locations)"
echo "  server[-L].cert.pem  server certificate"
echo "  server[-L].key.pem   server key, for the TLS/DTLS server"
echo "  server[-L].key.der   same key as DER, for genzone (cert column L)"
echo "  server[-L].pub.der   matching SPKI, for verifying anchors offline"
