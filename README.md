# `cbom_hlasm`

ANTLR4-based static analysis tool for generating schema-validated **CycloneDX 1.6 Cryptography Bills of Materials (CBOM)**, **SARIF 2.1.0** security alerts, and **post-quantum readiness reports** from IBM z/OS **HLASM** source code.

## Features

- **Mainframe HLASM Normalizer (`normalizer.py`):** Supports `auto`, `fixed` (80-column card images with columns 73–80 sequence numbers and column-72 continuations including quoted strings), and `free` layouts while preserving exact original line mappings and EBCDIC (`cp037`, `cp1047`) encodings.
- **Tolerant ANTLR4 Grammar (`grammar/HLASMCrypto.g4`):** Parses labels, mnemonics, parenthesized/bitwise expressions, address literals (`=V(...)`, `=A(...)`), keyword macro operands (`EP=...`), and inline remarks.
- **Deep Two-Pass HLASM Static Analysis (`listener.py`, `_expr.py`):**
  - Resolves forward-referenced and arithmetic `EQU` expressions, `CSECT`/`RSECT`/`START` ownership, `COPY` member includes (`-I`), and multi-register `R0`/`V-con` dataflow (`LA`, `LHI`, `LR`, `LGR`, `OILL`, `L`, `LOAD EP=`, `LINK EP=`, `BASR`/`BALR`).
  - Traces ICSF `RULEARY` `DC` definitions to resolve exact algorithms, modes, and NIST post-quantum algorithms (`ML-DSA-44/65/87`, `ML-KEM-512/768/1024`).
  - Extracts hardcoded key/IV/salt `DC` material with exact bit-length computation and low false-positive heuristics.
- **Complete IBM z/OS Cryptographic Catalog (`knowledge_base.py`):**
  - All 13 CPACF hardware instructions (`KM`, `KMC`, `KMCTR`, `KMF`, `KMO`, `KMA`, `KIMD`, `KLMD`, `KMAC`, `PRNO`, `KDSA`, `PCC`, `PCKMO`) including `R0` encrypt/decrypt modifier bit `0x80`, protected-key variants, SHA-3/SHAKE, HMAC, ECDSA/EdDSA, and ECDH/X25519/X448.
  - 31-bit & 64-bit ICSF CCA (`CSNB*`/`CSNE*`, `CSND*`/`CSNF*`) and PKCS#11 (`CSFP*`/`CSFP*6`) services, RACF (`IRRSDL*`, `IRRSEQ00`, `IRRSPX*`, `IRRSGS*`), and System SSL (`GSK*`) with TLS version/cipher-suite detection.
  - Populated OIDs, curves, `parameterSetIdentifier`, classical security levels, and NIST quantum security levels.
- **CycloneDX 1.6 Schema Compliance (`cbom_builder.py`, `validation.py`):** Offline validation against the bundled official CycloneDX 1.6 JSON Schema (`--validate`), with scan completeness telemetry in `metadata.properties`.
- **Enterprise Policy, Reporters & Scale (`policy.py`, `reporters.py`, `scanner.py`):**
  - Risk & PQC readiness policy engine with CI exit gating (`--fail-on {critical,high,medium}`).
  - Output formats: CycloneDX 1.6 JSON (`cyclonedx`), GitHub Code Scanning SARIF 2.1.0 (`sarif`), and executive audit `markdown`.
  - Parallel multi-file scanning (`-j/--jobs`), extensionless PDS member scanning (`--include-extensionless`), and multi-CBOM portfolio merging (`--merge`).

## Quickstart

Requires Python 3.11+, [`uv`](https://docs.astral.sh/uv/), and Java 21 (for ANTLR4 parser generation).

```bash
# Install dependencies and generate the ANTLR4 parser (runs make sync + make generate)
make setup

# Scan the sample HLASM program and validate against the CycloneDX 1.6 schema
make sample

# Emit SARIF 2.1.0 or Markdown PQC readiness reports for the sample program
make sample-sarif
make sample-markdown

# Run lint, format check, strict type check, and tests with coverage
make check
```

## CLI Usage Examples

```bash
# Scan a z/OS PDS directory with COPY libraries in parallel and gate CI on weak/hardcoded crypto
uv run cbom-hlasm ./pds_src -I ./maclib --include-extensionless -j 4 \
  --output-format sarif --fail-on critical -o cbom.sarif.json

# Merge multiple subsystem CBOMs into an enterprise CycloneDX 1.6 CBOM
uv run cbom-hlasm --merge --validate --app-name ENTERPRISE-ZOS \
  app1.cbom.json app2.cbom.json -o enterprise.cbom.json
```

## Make Targets

- `make setup` — Install dependencies (`make sync`) and generate the ANTLR4 parser (`make generate`)
- `make sync` — Sync dependencies from `uv.lock`
- `make generate` — Regenerate the ANTLR4 lexer/parser (`4.13.2`) into `src/cbom_hlasm/generated/`
- `make sample` — Scan `samples/paycrypt.hlasm` and validate the CycloneDX 1.6 CBOM output
- `make sample-sarif` — Emit a SARIF 2.1.0 report for `samples/paycrypt.hlasm`
- `make sample-markdown` — Emit a Markdown PQC readiness report for `samples/paycrypt.hlasm`
- `make format` — Auto-fix lint issues and format with Ruff
- `make lint` — Run `ruff check` and `ruff format --check`
- `make typecheck` — Run `mypy` in strict mode
- `make test` — Run `pytest` with coverage
- `make check` — Run `lint`, `typecheck`, and `test`
- `make clean` — Remove build, cache, and coverage artifacts

## License

Licensed under the [MIT License](LICENSE).

