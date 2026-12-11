"""Static cryptographic knowledge base for IBM z/OS CPACF, ICSF, RACF, and SSL."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .models import CipherMode, CryptoPrimitive, MaterialType


@dataclass(frozen=True, slots=True)
class CpacfSpec:
    variant: str
    primitive: CryptoPrimitive
    mode: CipherMode | None
    functions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IcsfServiceSpec:
    name: str
    primitive: CryptoPrimitive
    functions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RacfServiceSpec:
    name: str
    material_type: MaterialType


_ENC_DEC: Final = ("encrypt", "decrypt")
_DIGEST: Final = ("digest",)

_SHA_CODES: Final[dict[int, CpacfSpec]] = {
    1: CpacfSpec("SHA-1", CryptoPrimitive.HASH, None, _DIGEST),
    2: CpacfSpec("SHA-256", CryptoPrimitive.HASH, None, _DIGEST),
    3: CpacfSpec("SHA-512", CryptoPrimitive.HASH, None, _DIGEST),
    32: CpacfSpec("SHA3-224", CryptoPrimitive.HASH, None, _DIGEST),
    33: CpacfSpec("SHA3-256", CryptoPrimitive.HASH, None, _DIGEST),
    34: CpacfSpec("SHA3-384", CryptoPrimitive.HASH, None, _DIGEST),
    35: CpacfSpec("SHA3-512", CryptoPrimitive.HASH, None, _DIGEST),
}

# CPACF R0 function code -> CpacfSpec
CPACF_FUNCTION_CODES: Final[Mapping[str, Mapping[int, CpacfSpec]]] = MappingProxyType(
    {
        "KM": MappingProxyType(
            {
                1: CpacfSpec(
                    "DEA", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                2: CpacfSpec(
                    "TDEA-128", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                3: CpacfSpec(
                    "TDEA-192", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                18: CpacfSpec(
                    "AES-128", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                19: CpacfSpec(
                    "AES-192", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                20: CpacfSpec(
                    "AES-256", CryptoPrimitive.BLOCK_CIPHER, CipherMode.ECB, _ENC_DEC
                ),
                50: CpacfSpec(
                    "AES-128-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.XTS,
                    _ENC_DEC,
                ),
                52: CpacfSpec(
                    "AES-256-XTS",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.XTS,
                    _ENC_DEC,
                ),
            }
        ),
        "KMC": MappingProxyType(
            {
                1: CpacfSpec(
                    "DEA-CBC", CryptoPrimitive.BLOCK_CIPHER, CipherMode.CBC, _ENC_DEC
                ),
                2: CpacfSpec(
                    "TDEA-128-CBC",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CBC,
                    _ENC_DEC,
                ),
                3: CpacfSpec(
                    "TDEA-192-CBC",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CBC,
                    _ENC_DEC,
                ),
                18: CpacfSpec(
                    "AES-128-CBC",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CBC,
                    _ENC_DEC,
                ),
                19: CpacfSpec(
                    "AES-192-CBC",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CBC,
                    _ENC_DEC,
                ),
                20: CpacfSpec(
                    "AES-256-CBC",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CBC,
                    _ENC_DEC,
                ),
            }
        ),
        "KMCTR": MappingProxyType(
            {
                18: CpacfSpec(
                    "AES-128-CTR",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CTR,
                    _ENC_DEC,
                ),
                19: CpacfSpec(
                    "AES-192-CTR",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CTR,
                    _ENC_DEC,
                ),
                20: CpacfSpec(
                    "AES-256-CTR",
                    CryptoPrimitive.BLOCK_CIPHER,
                    CipherMode.CTR,
                    _ENC_DEC,
                ),
            }
        ),
        "KMA": MappingProxyType(
            {
                18: CpacfSpec(
                    "AES-128-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                ),
                19: CpacfSpec(
                    "AES-192-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                ),
                20: CpacfSpec(
                    "AES-256-GCM",
                    CryptoPrimitive.AE,
                    CipherMode.GCM,
                    ("encrypt", "decrypt", "tag"),
                ),
            }
        ),
        "KIMD": MappingProxyType(
            _SHA_CODES | {65: CpacfSpec("GHASH", CryptoPrimitive.MAC, None, ("tag",))}
        ),
        "KLMD": MappingProxyType(_SHA_CODES),
        "KMAC": MappingProxyType(
            {
                18: CpacfSpec(
                    "CMAC-AES-128", CryptoPrimitive.MAC, None, ("tag", "verify")
                ),
                19: CpacfSpec(
                    "CMAC-AES-192", CryptoPrimitive.MAC, None, ("tag", "verify")
                ),
                20: CpacfSpec(
                    "CMAC-AES-256", CryptoPrimitive.MAC, None, ("tag", "verify")
                ),
            }
        ),
    }
)

CPACF_DEFAULTS: Final[Mapping[str, CpacfSpec]] = MappingProxyType(
    {
        "KM": CpacfSpec(
            "CPACF-KM-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.ECB,
            _ENC_DEC,
        ),
        "KMC": CpacfSpec(
            "CPACF-KMC-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CBC,
            _ENC_DEC,
        ),
        "KMCTR": CpacfSpec(
            "CPACF-KMCTR-BlockCipher",
            CryptoPrimitive.BLOCK_CIPHER,
            CipherMode.CTR,
            _ENC_DEC,
        ),
        "KMA": CpacfSpec(
            "CPACF-KMA-AEAD", CryptoPrimitive.AE, CipherMode.GCM, _ENC_DEC
        ),
        "KIMD": CpacfSpec("CPACF-KIMD-Hash", CryptoPrimitive.HASH, None, _DIGEST),
        "KLMD": CpacfSpec("CPACF-KLMD-Hash", CryptoPrimitive.HASH, None, _DIGEST),
        "KMAC": CpacfSpec("CPACF-KMAC-MAC", CryptoPrimitive.MAC, None, ("tag",)),
        "PCC": CpacfSpec("CPACF-PCC-Crypto", CryptoPrimitive.OTHER, None, ("other",)),
        "PCKMO": CpacfSpec(
            "CPACF-PCKMO-KeyMgmt", CryptoPrimitive.OTHER, None, ("keygen",)
        ),
    }
)

ICSF_SERVICES: Final[Mapping[str, IcsfServiceSpec]] = MappingProxyType(
    {
        "CSNBSYE": IcsfServiceSpec(
            "ICSF-Symmetric-Encrypt", CryptoPrimitive.BLOCK_CIPHER, ("encrypt",)
        ),
        "CSNBSYD": IcsfServiceSpec(
            "ICSF-Symmetric-Decrypt", CryptoPrimitive.BLOCK_CIPHER, ("decrypt",)
        ),
        "CSNBENC": IcsfServiceSpec(
            "ICSF-Encipher", CryptoPrimitive.BLOCK_CIPHER, ("encrypt",)
        ),
        "CSNBDEC": IcsfServiceSpec(
            "ICSF-Decipher", CryptoPrimitive.BLOCK_CIPHER, ("decrypt",)
        ),
        "CSNBOWH": IcsfServiceSpec(
            "ICSF-One-Way-Hash", CryptoPrimitive.HASH, ("digest",)
        ),
        "CSNBHMAC": IcsfServiceSpec(
            "ICSF-HMAC", CryptoPrimitive.MAC, ("tag", "verify")
        ),
        "CSNDPKE": IcsfServiceSpec(
            "ICSF-PKA-Encrypt", CryptoPrimitive.PKE, ("encrypt",)
        ),
        "CSNDPKD": IcsfServiceSpec(
            "ICSF-PKA-Decrypt", CryptoPrimitive.PKE, ("decrypt",)
        ),
        "CSNBKGN": IcsfServiceSpec(
            "ICSF-Key-Generate", CryptoPrimitive.OTHER, ("keygen",)
        ),
        "CSNDSYG": IcsfServiceSpec(
            "ICSF-Symmetric-Key-Gen", CryptoPrimitive.OTHER, ("keygen",)
        ),
        "CSNDDSG": IcsfServiceSpec(
            "ICSF-Digital-Sig-Gen", CryptoPrimitive.SIGNATURE, ("sign",)
        ),
        "CSNDDSV": IcsfServiceSpec(
            "ICSF-Digital-Sig-Verify", CryptoPrimitive.SIGNATURE, ("verify",)
        ),
        "CSNBRNG": IcsfServiceSpec(
            "ICSF-Random-Number-Gen", CryptoPrimitive.DRBG, ("generate",)
        ),
    }
)

RACF_SERVICES: Final[Mapping[str, RacfServiceSpec]] = MappingProxyType(
    {
        "IRRSEQ00": RacfServiceSpec("RACF-R_datalib (IRRSEQ00)", MaterialType.KEY_RING),
    }
)

KEY_MATERIAL_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"(KEY|AES|DES|IV|NONCE|SALT|SECRET|SEED|HMAC|CERT)", re.IGNORECASE
)
GSK_SYMBOL_RE: Final[re.Pattern[str]] = re.compile(r"\bGSK[A-Z0-9_]+\b")
DC_VALUE_OPERAND_RE: Final[re.Pattern[str]] = re.compile(r"^(?:\d*[XC]L?\d*')")
