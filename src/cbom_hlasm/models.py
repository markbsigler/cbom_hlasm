"""Shared immutable domain models for HLASM crypto scanning and CBOM generation."""

from dataclasses import dataclass
from enum import StrEnum


class AssetType(StrEnum):
    ALGORITHM = "algorithm"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"
    PROTOCOL = "protocol"


class CryptoPrimitive(StrEnum):
    AE = "ae"
    BLOCK_CIPHER = "blockcipher"
    DRBG = "drbg"
    HASH = "hash"
    MAC = "mac"
    PKE = "pke"
    SIGNATURE = "signature"
    OTHER = "other"


class CipherMode(StrEnum):
    CBC = "cbc"
    CTR = "ctr"
    ECB = "ecb"
    GCM = "gcm"
    XTS = "xts"


class MaterialType(StrEnum):
    IV = "iv"
    KEY_RING = "key-ring"
    SECRET_KEY = "secret-key"  # noqa: S105
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class LogicalLine:
    text: str
    start_line: int
    end_line: int


@dataclass(frozen=True, slots=True)
class CryptoFinding:
    asset_type: AssetType
    name: str
    primitive: CryptoPrimitive | None = None
    variant: str | None = None
    mode: CipherMode | None = None
    crypto_functions: tuple[str, ...] = ()
    material_type: MaterialType | None = None
    file_path: str = ""
    line_numbers: tuple[int, ...] = ()
    symbols: tuple[str, ...] = ()
    context_snippet: str = ""
