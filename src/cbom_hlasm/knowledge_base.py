import re
from typing import Dict, List, Optional, Tuple

# CPACF R0 Function Code -> (Algorithm Variant, Primitive, Mode, Functions)
CPACF_FUNCTION_CODES: Dict[str, Dict[int, Tuple[str, str, Optional[str], List[str]]]] = {
    "KM": {
        1: ("DEA", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        2: ("TDEA-128", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        3: ("TDEA-192", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        18: ("AES-128", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        19: ("AES-192", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        20: ("AES-256", "blockcipher", "ecb", ["encrypt", "decrypt"]),
        50: ("AES-128-XTS", "blockcipher", "xts", ["encrypt", "decrypt"]),
        52: ("AES-256-XTS", "blockcipher", "xts", ["encrypt", "decrypt"]),
    },
    "KMC": {
        1: ("DEA-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
        2: ("TDEA-128-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
        3: ("TDEA-192-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
        18: ("AES-128-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
        19: ("AES-192-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
        20: ("AES-256-CBC", "blockcipher", "cbc", ["encrypt", "decrypt"]),
    },
    "KMCTR": {
        18: ("AES-128-CTR", "blockcipher", "ctr", ["encrypt", "decrypt"]),
        19: ("AES-192-CTR", "blockcipher", "ctr", ["encrypt", "decrypt"]),
        20: ("AES-256-CTR", "blockcipher", "ctr", ["encrypt", "decrypt"]),
    },
    "KMA": {
        18: ("AES-128-GCM", "ae", "gcm", ["encrypt", "decrypt", "tag"]),
        19: ("AES-192-GCM", "ae", "gcm", ["encrypt", "decrypt", "tag"]),
        20: ("AES-256-GCM", "ae", "gcm", ["encrypt", "decrypt", "tag"]),
    },
    "KIMD": {
        1: ("SHA-1", "hash", None, ["digest"]),
        2: ("SHA-256", "hash", None, ["digest"]),
        3: ("SHA-512", "hash", None, ["digest"]),
        32: ("SHA3-224", "hash", None, ["digest"]),
        33: ("SHA3-256", "hash", None, ["digest"]),
        34: ("SHA3-384", "hash", None, ["digest"]),
        35: ("SHA3-512", "hash", None, ["digest"]),
        65: ("GHASH", "mac", None, ["tag"]),
    },
    "KLMD": {
        1: ("SHA-1", "hash", None, ["digest"]),
        2: ("SHA-256", "hash", None, ["digest"]),
        3: ("SHA-512", "hash", None, ["digest"]),
        32: ("SHA3-224", "hash", None, ["digest"]),
        33: ("SHA3-256", "hash", None, ["digest"]),
        34: ("SHA3-384", "hash", None, ["digest"]),
        35: ("SHA3-512", "hash", None, ["digest"]),
    },
    "KMAC": {
        18: ("CMAC-AES-128", "mac", None, ["tag", "verify"]),
        19: ("CMAC-AES-192", "mac", None, ["tag", "verify"]),
        20: ("CMAC-AES-256", "mac", None, ["tag", "verify"]),
    },
}

CPACF_DEFAULTS: Dict[str, Tuple[str, str, Optional[str], List[str]]] = {
    "KM": ("CPACF-KM-BlockCipher", "blockcipher", "ecb", ["encrypt", "decrypt"]),
    "KMC": ("CPACF-KMC-BlockCipher", "blockcipher", "cbc", ["encrypt", "decrypt"]),
    "KMCTR": ("CPACF-KMCTR-BlockCipher", "blockcipher", "ctr", ["encrypt", "decrypt"]),
    "KMA": ("CPACF-KMA-AEAD", "ae", "gcm", ["encrypt", "decrypt"]),
    "KIMD": ("CPACF-KIMD-Hash", "hash", None, ["digest"]),
    "KLMD": ("CPACF-KLMD-Hash", "hash", None, ["digest"]),
    "KMAC": ("CPACF-KMAC-MAC", "mac", None, ["tag"]),
    "PCC": ("CPACF-PCC-Crypto", "other", None, ["other"]),
    "PCKMO": ("CPACF-PCKMO-KeyMgmt", "other", None, ["keygen"]),
}

# ICSF Callable Services
ICSF_SERVICES: Dict[str, Tuple[str, str, List[str]]] = {
    "CSNBSYE": ("ICSF-Symmetric-Encrypt", "blockcipher", ["encrypt"]),
    "CSNBSYD": ("ICSF-Symmetric-Decrypt", "blockcipher", ["decrypt"]),
    "CSNBENC": ("ICSF-Encipher", "blockcipher", ["encrypt"]),
    "CSNBDEC": ("ICSF-Decipher", "blockcipher", ["decrypt"]),
    "CSNBOWH": ("ICSF-One-Way-Hash", "hash", ["digest"]),
    "CSNBHMAC": ("ICSF-HMAC", "mac", ["tag", "verify"]),
    "CSNDPKE": ("ICSF-PKA-Encrypt", "pke", ["encrypt"]),
    "CSNDPKD": ("ICSF-PKA-Decrypt", "pke", ["decrypt"]),
    "CSNBKGN": ("ICSF-Key-Generate", "other", ["keygen"]),
    "CSNDSYG": ("ICSF-Symmetric-Key-Gen", "other", ["keygen"]),
    "CSNDDSG": ("ICSF-Digital-Sig-Gen", "signature", ["sign"]),
    "CSNDDSV": ("ICSF-Digital-Sig-Verify", "signature", ["verify"]),
    "CSNBRNG": ("ICSF-Random-Number-Gen", "drbg", ["generate"]),
}

# RACF / SAF Callable Services
RACF_SERVICES: Dict[str, Tuple[str, str]] = {
    "IRRSEQ00": ("RACF-R_datalib (IRRSEQ00)", "key-ring"),
}

KEY_MATERIAL_LABEL_RE = re.compile(
    r"(KEY|AES|DES|IV|NONCE|SALT|SECRET|SEED|HMAC|CERT)", re.IGNORECASE
)
