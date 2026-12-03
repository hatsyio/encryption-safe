# encryption-safe

encryption-safe rates how public services prove their identity to visitors over TLS. It gives each host a traffic-light color: green (good), yellow (partial), red (bad) or grey (not measured).

The question behind the tool: **can an attacker impersonate this site?** The tool also tracks readiness for post-quantum cryptography. A quantum computer could forge today's RSA and ECDSA signatures.

The seed list (`domains.csv`) covers Spanish banks, energy and water suppliers, telecoms and government portals.

## Scope

The tool measures only what any visitor can observe from outside: the TLS handshake, the certificate chain, HTTP headers and DNS. It does **not** measure back-end systems, payment networks (EMV, SEPA), HSMs or customer login methods. Each host gets the traffic of a browser visit: a few TLS handshakes, two HTTP requests and some DNS queries.

Issue tracker: [GitHub Issues](https://github.com/hatsyio/encryption-safe/issues). Reference the issue number in branches and commits.

## Quick start

Requirements: Docker with Compose v2.24 or later.

```sh
git clone git@github.com:hatsyio/encryption-safe.git && cd encryption-safe
cp .env.example .env    # optional: every variable has a default
make scan               # writes reports/report.html and reports/report.csv
open reports/report.html
```

To scan only some hosts from the list:

```sh
docker compose run --rm --build scanner scan --only www.bbva.es --only www.ing.es
```

Run the scan in Docker. The image pins OpenSSL 3.5, which the post-quantum probes need. The tool stops with an error if it finds an older OpenSSL.

## How to read the colors

| Check | Red | Yellow | Green |
|---|---|---|---|
| **Certificate chain** | Standard validation rejects it: expired, untrusted, self-signed or wrong hostname | Incomplete: the server omits its intermediate (desktop browsers usually recover; apps and strict clients fail) | Validates against public roots and the hostname matches |
| **Certificate key** (weakest certificate in the chain: leaf, intermediates, root) | RSA < 2048, EC < 256, or a SHA-1/MD5 signature on a non-root certificate | RSA-2048, ECDSA P-256 or EdDSA: below the CNSA baseline | RSA ≥ 3072, ECDSA P-384/P-521, or ML-DSA/SLH-DSA |
| **TLS versions** | Accepts TLS 1.0 or 1.1 | TLS 1.2 is the highest version | TLS 1.3 available, no legacy versions |
| **HTTPS + HSTS** | Serves content (2xx) over `http://` | No HSTS, or `max-age` under one year | HSTS for one year or more |
| **CAA record** | — | None: any CA can issue for the name | Present: limits which CAs can issue |
| **PQ authentication*** | — | Classical chain (today: every site) | ML-DSA / SLH-DSA in the whole chain |
| **PQ key exchange** | — | Classical only | Hybrid ML-KEM per RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`) |

**Grey** means that the tool could not measure the check. Each grey cell shows the reason, for example a timeout, or bot protection that answered HTTP 401, 403, 429 or 503 without an HSTS header. Other error statuses, such as 404, are real answers from the server, so the tool counts a missing header as missing. Bot protection blocks some hosts. The tool always identifies itself honestly and never imitates a browser to get past that protection.

**Overall color:** red if any counted check is red, otherwise grey if any counted check is grey, otherwise green if all counted checks are green, otherwise yellow.

\* **Post-quantum authentication does not count toward the overall color.** Public CAs do not issue ML-DSA certificates yet, so no site can have post-quantum authentication today. If this column counted, every site would be red, and the list would not tell the sites apart. The column changes when the ecosystem moves.

Post-quantum key exchange counts since 2026-12-03 (see [Decisions](#decisions)). It protects confidentiality against "harvest now, decrypt later", not identity, but the NSA advisory makes it the first TLS action.

### Why these checks resist impersonation

- **Certificate chain and key:** an attacker must forge or steal a certificate that browsers accept.
- **HSTS:** an attacker on the network can serve anything over plain `http://`. HSTS makes the browser refuse plain HTTP to the host, so the attacker cannot strip HTTPS.
- **CAA:** CAA limits which CAs can issue a certificate for the name. This reduces the risk of a certificate issued to the wrong party.
- **TLS 1.0/1.1:** these versions allow downgrade attacks and use weak handshake signatures.

## Published report

The report is published on GitHub Pages: <https://hatsyio.github.io/encryption-safe/>. The CSV is at [`report.csv`](https://hatsyio.github.io/encryption-safe/report.csv).

The `Publish report` workflow (`.github/workflows/pages.yml`) runs `make scan` and deploys `report.html` as the site index. It runs:

- every day at 06:00 UTC,
- after every push to `main`,
- on demand: `gh workflow run "Publish report"`.

The published scan runs from GitHub-hosted runners, which use cloud IP addresses. Bot protection blocks cloud IP addresses more often than home connections, so the published report can show more grey cells than a local `make scan`.

## Decisions

### 2026-12-03: CNSA baseline for keys, PQ key exchange counts

**Context.** NSA Cybersecurity Advisory PP-26-4956, ["Immediate Actions to Push Toward Post-Quantum"](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (December 2026, v1.0), with the [press release of 2026-12-02](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/). The advisory asks organizations to:

- inventory "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" (§1)
- use "RSA 3K or P-384 as the base size for roots", with "2K … for legacy support" (§3)
- move TLS to 1.3 with PQC enabled, and use hybrid key exchange "according to IETF RFC 10024" (§2)

The advisory targets US National Security Systems. It does not state that any algorithm is broken.

**Decision.**

1. Rate the certificate key on the weakest certificate in the chain, against the CNSA baseline: green needs RSA ≥ 3072, P-384/P-521 or a PQ key. RSA-2048, P-256 and EdDSA are yellow.
2. PQ key exchange counts toward the overall color.
3. PQ authentication stays informational: it is still not available in the public web PKI.

**Not adopted.**

- SHA-384 signatures (CNSA 1.0): the web PKI uses SHA-256 almost everywhere, and the advisory does not flag it.
- Strict CNSA 2.0 parameters (`SecP384r1MLKEM1024`, ML-DSA-87): these apply to National Security Systems, not to public services. The report still shows the negotiated group.

## Configuration

| Variable | Default | Effect |
|---|---|---|
| `ENCRYPTION_SAFE_TIMEOUT_SECONDS` | `10` | Timeout for one probe (connect, handshake, HTTP request, DNS query) |
| `ENCRYPTION_SAFE_DELAY_SECONDS` | `1` | Pause between hosts |

`.env.example` lists every variable. Compose loads `.env` if it exists. The tool rejects invalid values at startup.

## Development

```sh
make ci      # the full CI suite in Docker (see the stages below)
make check   # the same suite on the host through uv (needs OpenSSL >= 3.5, gitleaks, actionlint and shellcheck on PATH)
make fmt     # auto-fix formatting and lint findings
```

The CI suite (`scripts/check.sh`) runs these stages in order:

1. `ruff check` and `ruff format --check`
2. `shellcheck` on `scripts/*.sh`.
3. `actionlint`: syntax, expressions and permissions in `.github/workflows/`. actionlint also runs ShellCheck on the shell code in `run:` steps.
4. `mypy --strict`
5. `pytest`
6. `uv audit`: known vulnerabilities in the locked dependencies. This uv command is experimental, but the image pins the uv version.
7. `gitleaks dir`: secrets in the working tree.
8. `gitleaks git --all`: secrets in the commit history of all branches.

The `ci` image pins gitleaks, actionlint and ShellCheck and verifies their release checksums (`scripts/install_release_binary.py`). `.gitleaks.toml` excludes local caches and generated reports.

GitHub Actions runs `make ci` on every pull request and on every push to `main`. The checkout fetches the full history, so the history scan covers every commit.

The integration tests (`tests/test_probes_local_tls.py`) start a local `openssl s_server` with certificates that the tests generate. They test the real probes with no internet access.

### Layout

```
domains.csv                  hosts to scan: sector, organization, host, source
src/encryption_safe/
  probes/                    the only network I/O: chain, handshake (openssl CLI), https, caa
  observations.py            typed probe results
  rating.py                  traffic-light rules (pure functions)
  scanner.py                 runs the probes for each host; a failed probe becomes a grey check
  report.py                  CSV and HTML output
  cli.py, config.py          entry point; environment configuration
```

### Adding hosts

Add a row to `domains.csv`: `sector,organization,host,source`. Use the hostname a customer visits (often `www.` or `sede.`). In `source`, state where the entry comes from. `tests/test_domains.py` validates the file.
