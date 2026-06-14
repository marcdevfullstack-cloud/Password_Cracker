"""
Identification et verification de hashes.
Supporte : MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, bcrypt, NTLM.
"""

import hashlib
import re
from enum import Enum


class HashType(Enum):
    MD5     = "MD5"
    SHA1    = "SHA-1"
    SHA224  = "SHA-224"
    SHA256  = "SHA-256"
    SHA384  = "SHA-384"
    SHA512  = "SHA-512"
    NTLM    = "NTLM"
    BCRYPT  = "bcrypt"
    UNKNOWN = "Inconnu"


# Longueurs caracteristiques des hashes hex
_HEX_LENGTHS: dict[int, HashType] = {
    32:  HashType.MD5,
    40:  HashType.SHA1,
    56:  HashType.SHA224,
    64:  HashType.SHA256,
    96:  HashType.SHA384,
    128: HashType.SHA512,
}

_BCRYPT_RE = re.compile(r"^\$2[ab]?\$\d{2}\$.{53}$")
_HEX_RE    = re.compile(r"^[0-9a-fA-F]+$")


def identify(h: str) -> HashType:
    """Detecte automatiquement le type d'un hash."""
    h = h.strip()
    if _BCRYPT_RE.match(h):
        return HashType.BCRYPT
    if _HEX_RE.match(h):
        ht = _HEX_LENGTHS.get(len(h))
        if ht:
            return ht
        if len(h) == 32:   # peut aussi etre NTLM
            return HashType.MD5  # on traitera les deux
    return HashType.UNKNOWN


def compute(word: str, ht: HashType) -> str:
    """Calcule le hash d'un mot pour le type donne."""
    data = word.encode("utf-8", errors="ignore")
    if ht == HashType.MD5:
        return hashlib.md5(data).hexdigest()
    if ht == HashType.SHA1:
        return hashlib.sha1(data).hexdigest()
    if ht == HashType.SHA224:
        return hashlib.sha224(data).hexdigest()
    if ht == HashType.SHA256:
        return hashlib.sha256(data).hexdigest()
    if ht == HashType.SHA384:
        return hashlib.sha384(data).hexdigest()
    if ht == HashType.SHA512:
        return hashlib.sha512(data).hexdigest()
    if ht == HashType.NTLM:
        return hashlib.new("md4", word.encode("utf-16-le")).hexdigest()
    raise ValueError(f"Type non supporte pour compute() : {ht}")


def verify_bcrypt(word: str, hashed: str) -> bool:
    """Verifie un mot de passe contre un hash bcrypt."""
    try:
        import bcrypt
        return bcrypt.checkpw(word.encode("utf-8"), hashed.encode("utf-8"))
    except ImportError:
        raise ImportError("Installez bcrypt : pip install bcrypt")
    except Exception:
        return False


def check(word: str, target_hash: str, ht: HashType) -> bool:
    """Retourne True si `word` produit `target_hash`."""
    target_hash = target_hash.strip().lower()
    if ht == HashType.BCRYPT:
        return verify_bcrypt(word, target_hash)
    try:
        return compute(word, ht).lower() == target_hash
    except Exception:
        return False