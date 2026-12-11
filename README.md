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
# Install dependencies (including dev/validation tools)
uv sync

# Generate the ANTLR4 Python parser from grammar/HLASMCrypto.g4
make generate

# Scan a sample file and validate against the CycloneDX 1.6 schema
uv run cbom-hlasm samples/paycrypt.hlasm \
  --app-name PAYROLL-CRYPTO \
  --app-version 2.4.0 \
  --validate

# Scan a z/OS PDS directory with COPY libraries in parallel and gate CI on weak/hardcoded crypto
uv run cbom-hlasm ./pds_src -I ./maclib --include-extensionless -j 4 \
  --output-format sarif --fail-on critical -o cbom.sarif.json

# Generate a Markdown PQC readiness report
uv run cbom-hlasm samples/paycrypt.hlasm --output-format markdown -o cbom-report.md

# Merge multiple subsystem CBOMs into an enterprise CycloneDX 1.6 CBOM
uv run cbom-hlasm --merge --validate --app-name ENTERPRISE-ZOS \
  app1.cbom.json app2.cbom.json -o enterprise.cbom.json
```

## Development Commands

- `make sync` — Sync dependencies from `uv.lock`
- `make generate` — Regenerate the ANTLR4 lexer/parser (`4.13.2`) into `src/cbom_hlasm/generated/`
- `make format` — Auto-fix lint issues and format with Ruff
- `make lint` — Run `ruff check` and `ruff format --check`
- `make typecheck` — Run `mypy` in strict mode
- `make test` — Run `pytest` with coverage
- `make check` — Run `lint`, `typecheck`, and `test`

