# `cbom_hlasm`

ANTLR4-based static analysis tool for generating **CycloneDX 1.6 Cryptography Bills of Materials (CBOM)** from IBM z/OS **HLASM** source code.

## Features

- **Fixed-Column HLASM Pre-Lexer Normalizer (`normalizer.py`):** Strips columns 73–80 sequence numbers, filters `*` and `.*` comments, folds column-72 line continuations onto column 16, and preserves exact original source line mappings.
- **Tolerant ANTLR4 Grammar (`grammar/HLASMCrypto.g4`):** Parses labels, mnemonics, operands, and inline remarks cleanly without failing on complex macro bodies.
- **CPACF Hardware Instruction & `R0` Lookback (`listener.py`):** Detects `KM`, `KMC`, `KMCTR`, `KMA`, `KIMD`, `KLMD`, `KMAC`, `PCC`, and `PCKMO`, resolving the algorithm/mode from preceding `LA`/`LHI` instructions (including `EQU` symbolic constants) targeting Register `R0`.
- **ICSF, RACF & System SSL Detection:** Captures `CSNB*` / `CSND*` callable services, `IRRSEQ00` (`R_datalib`) keyring calls, `GSK*` System SSL entry points, and hardcoded key/IV `DC` constants.
- **CycloneDX 1.6 CBOM Output (`cbom_builder.py`):** Emits compliant `crypto-asset` components with `algorithmProperties`, `relatedCryptoMaterialProperties`, `protocolProperties`, and `detectionContext`.

## Quickstart

```bash
cd ~/Code/cbom_hlasm
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Generate the ANTLR4 Python parser from grammar/HLASMCrypto.g4
make generate

# Run the sample scan
cbom-hlasm samples/paycrypt.hlasm --app-name PAYROLL-CRYPTO --app-version 2.4.0

# Run tests
make test
