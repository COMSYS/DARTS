# Evaluation

This directory holds the evaluation of DARTS.
Every command runs from here, and every target builds `../darts/` first.

## Make targets

- `make` builds `darts_run` and `rogued`.
- `make pki` generates the test CAs and server certificates.
- `make zone` generates the signed zone, the anchors, the rogue-resolver variant zones and both `named.conf` files.
- `make servers-start` and `make servers-stop` start and stop the authoritative server and the resolver.
- `make run` runs the measurements, with extra `run.sh` arguments in `RUN_ARGS`.
- `make rogue` runs the rogue-resolver table.
- `make zonescale` measures the zone-level overhead of signed profiles.
- `make firstcontact` checks the first-contact path.
- `make clean` removes the binaries and objects.
- `make distclean` also removes the generated state in `out/` and `keys/`.

`OUT` sets the directory for the generated state (default `out`).

## Scripts and files

- `mkzone.sh` runs the whole zone pipeline and calls `mkresolver.sh` for the resolver configuration.
- `servers.sh` starts, stops, flushes and queries the authoritative server (port 5300) and the resolver (port 5301).
- `run.sh` executes the schedule from `darts_run` and sets the DNS and anchor cache state for each sample.
- `netem.sh` applies and verifies an emulated RTT on a node.
- `rogue.sh` points the client at `rogued`, a hostile resolver, and checks each verdict and its reason.
- `firstcontact.sh` checks the cold and warm anchor paths and the re-bootstrap rule.
- `zonescale.sh` sweeps the number of endpoints against the record signature algorithm.
- `pki/mkpki.sh` generates the test PKI.
- `profiles.csv` lists the endpoints and the profiles they publish.
- `configs.csv`, `configs-rtt.csv` and `configs-payload.csv` list the measurement configurations.

## Tables

All tables are plain CSV with a header line.

### `configs*.csv`

`configs.csv` holds the full matrix, `configs-rtt.csv` the configurations of the RTT sweep, and `configs-payload.csv` the payload sweep.
Each row is one configuration, which `darts_run` expands to N samples.

| Column | Values |
|---|---|
| `name` | configuration name, recorded as `label` in every result row |
| `port` | endpoint port; must appear in `profiles.csv` |
| `proto` | `tcp` or `udp` |
| `payload` | response size in octets |
| `mode` | `darts`, or `baseline` for standard TLS without a profile |
| `dns` | `warm`, or `cold` to flush the resolver cache before each sample |
| `anchor` | `pre` (pre-provisioned), `warm` (cached), `cold` (first contact), `n/a` (baseline) |

### `profiles.csv`

Each row is one endpoint and the profile it publishes at `_<port>._<transport>.<origin>`.

| Column | Values |
|---|---|
| `port` | endpoint port |
| `transport` | layer-4 label in the owner name: `tcp`, `udp`, `sctp`, `dccp` |
| `protocol` | 0 none, 1 TLS 1.3, 2 DTLS 1.3, 3 QUIC v1 (reserved) |
| `integrity` | 0 none, 1 truncated tag, 2 128-bit tag, 3 beyond 128-bit |
| `confidentiality` | 0 none, 1 128-bit key, 2 256-bit key |
| `kex` | 0 none, 1 classical, 2 hybrid post-quantum |
| `cipher_suite` | TLS 1.3 cipher suite; `0xFFFF` pins none |
| `group` | `0x0017` secp256r1, `0x0018` secp384r1, `0x11EB` SecP256r1MLKEM768, `0x11ED` SecP384r1MLKEM1024; `0xFFFF` pins none |
| `sig_alg` | record signature: 1 ECDSA-P256, 2/3/4 ML-DSA-44/65/87, 5 ECDSA-P384 |
| `alpn` | ALPN value, empty for none |
| `target` | SVCB target name, empty for the origin |
| `cert` | test certificate label (`p384`, `mldsa87`), empty for the default P-256 one |

`genzone` does not derive the levels from the cipher suite, so the rogue-resolver table can publish a mismatch.
Every row pins its suite, so each configuration negotiates the same one in every sample.
The suites and their levels (integrity / confidentiality):

| Suite | Name | Levels |
|---|---|---|
| `0x1301` | TLS_AES_128_GCM_SHA256 | 2 / 1 |
| `0x1302` | TLS_AES_256_GCM_SHA384 | 2 / 2 |
| `0x1303` | TLS_CHACHA20_POLY1305_SHA256 | 2 / 2 |
| `0x1304` | TLS_AES_128_CCM_SHA256 | 2 / 1 |
| `0x1305` | TLS_AES_128_CCM_8_SHA256 | 1 / 1 |
| `0xC0B4` | TLS_SHA256_SHA256 (RFC 9150) | 2 / 0 |
| `0xC0B5` | TLS_SHA384_SHA384 (RFC 9150) | 3 / 0 |
