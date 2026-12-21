# DARTS

DARTS publishes a signed security profile for a service endpoint in its DNSSEC-signed SVCB record.
This repository contains the DARTS tools, a TLS 1.3 and DTLS 1.3 client and server built on wolfSSL, and the evaluation.

## Paper

This repository accompanies the paper

> David Heye, Felix Heidenreich, Klaus Wehrle, and Jan Pennekamp. 2027.
> DARTS: DNS-based Advertisements for Secure Communication.
> In *The 42nd ACM/SIGAPP Symposium on Applied Computing (SAC '27), April 05–09, 2027, Gwangju, Republic of Korea.*
> ACM, New York, NY, USA, 10 pages.
> <https://doi.org/10.1145/3863959.3873441>

If you use DARTS or this code, please cite the paper:

```bibtex
@inproceedings{heye2027darts,
  author    = {Heye, David and Heidenreich, Felix and Wehrle, Klaus and Pennekamp, Jan},
  title     = {{DARTS}: {DNS}-based Advertisements for Secure Communication},
  booktitle = {The 42nd ACM/SIGAPP Symposium on Applied Computing (SAC '27), April 05--09, 2027, Gwangju, Republic of Korea},
  year      = {2027},
  publisher = {ACM},
  address   = {New York, NY, USA},
  doi       = {10.1145/3863959.3873441},
  isbn      = {979-8-4007-3136-5},
  numpages  = {10},
}
```

## Status

DARTS is a research prototype.
The `secprofile` SvcParamKey uses the number 13, which IANA has not registered.
The PKI, keys and zones that the evaluation generates are test material only.
The code builds and runs on Linux and macOS.

## Prerequisites

BIND 9.20.29 and wolfSSL 5.9.2 are git submodules in `depends/`.
Both are built in place and not installed.
All commands run from the repository root.

Fetch the submodules:

```sh
git submodule update --init
```

Apply the BIND patch, which lets BIND parse and print the `secprofile` SvcParamKey (13) by name:

```sh
git -C depends/bind9 apply ../bind9-secprofile.patch
```

Build BIND:

```sh
pushd depends/bind9
autoreconf -fi
./configure --with-cmocka --disable-warn-error
make
popd
```

Build wolfSSL:

```sh
pushd depends/wolfssl
./autogen.sh
./configure CFLAGS="-DKEEP_PEER_CERT" \
    --enable-tls13 --enable-dtls --enable-dtls13 --enable-nullcipher --enable-aesccm \
    --enable-chacha --enable-poly1305 --enable-mlkem --enable-mldsa --enable-sha3 \
    --enable-keygen --enable-certgen --disable-tlsv12 --disable-oldtls
make
popd
```

## Build

```sh
make
```

- `make` builds the tools, the client and the server in `darts/`.
- `make check` runs the self-tests.
- `make format` formats the C sources with `clang-format`.
- `make clean` removes the binaries and objects.

`WOLFSSL_DIR` overrides the wolfSSL location.

## Evaluation

`eval/` holds the evaluation tools, scripts and configuration tables, and its Makefile builds `darts/` first.
A local run generates the zone, starts the name servers and runs the measurements:

```sh
make -C eval zone servers-start run
```

[`eval/README.md`](eval/README.md) describes the targets and scripts.

## Layout

- [`darts/`](darts/): the DARTS library, the zone and anchor tools, and the client and server.
- [`eval/`](eval/): the evaluation tools and scripts, and the endpoint and configuration tables.
- [`depends/`](depends/): the BIND and wolfSSL submodules and the BIND patch.

## License

Copyright 2026 David Heye, RWTH Aachen University.
The code in this repository is licensed under the Apache License, Version 2.0; see [`LICENSE`](LICENSE).
`depends/bind9-secprofile.patch` modifies BIND source files and is licensed under the Mozilla Public License 2.0, like the files it modifies.

DARTS uses wolfSSL, which is licensed under the GNU General Public License v3.0 or under a commercial license from wolfSSL Inc.
