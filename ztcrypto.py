"""Cryptographic layer of the ZT ledger testbed.

- CP-ABE: Charm's asymmetric BSW07 (Bethencourt-Sahai-Waters 2007) or FAME (Agrawal-Chase 2017)
  on the BN254 pairing group, used as a KEM: a random GT element is CP-ABE-encrypted and hashed
  to a 256-bit symmetric key (KEM-DEM).
- Key regression (Fu-Kamara-Kohno 2006, hash-chain construction): sigma_{j-1} = H(sigma_j).
- Envelope encryption: AES-256-GCM per record, record key wrapped with AES-KW under KEK_{s,e}.
- Signatures: ECDSA P-256 / SHA-256 (tokens and signed tree heads).
"""
import hashlib, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature
from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.bsw07 import BSW07
from charm.schemes.abenc.ac17 import AC17CPABE


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


class ABE:
    """CP-ABE used as a key-encapsulation mechanism."""

    def __init__(self, scheme: str = "BSW07", curve: str = "BN254"):
        self.group = PairingGroup(curve)
        self.scheme_name = scheme
        self.scheme = BSW07(self.group) if scheme == "BSW07" else AC17CPABE(self.group, 2)
        self.pk, self.msk = self.scheme.setup()

    def keygen(self, attrs):
        return self.scheme.keygen(self.pk, self.msk, list(attrs))

    def _kdf(self, m) -> bytes:
        return sha256(self.group.serialize(m))

    def encap(self, policy: str):
        m = self.group.random(GT)
        return self.scheme.encrypt(self.pk, m, policy), self._kdf(m)

    def decap(self, ct, sk):
        m = self.scheme.decrypt(self.pk, ct, sk)
        if m is None or m is False:
            return None
        return self._kdf(m)


class KeyRegression:
    """Hash-chain key regression for one segment. States released in order 1..N."""

    def __init__(self, n_epochs: int, seed: bytes = None):
        self.n = n_epochs
        self.seed = seed or os.urandom(32)  # sigma_N
        self._cache = {}

    def state(self, e: int) -> bytes:
        """sigma_e, computed from the secret seed (CASA side)."""
        s = self.seed
        for _ in range(self.n - e):
            s = sha256(s)
        return s

    @staticmethod
    def derive_back(sigma_e: bytes, steps: int) -> bytes:
        """Client side: sigma_{e-steps} from sigma_e."""
        s = sigma_e
        for _ in range(steps):
            s = sha256(s)
        return s

    @staticmethod
    def kek(sigma: bytes) -> bytes:
        return sha256(b"KEK" + sigma)


def seal_record(kek: bytes, plaintext: bytes, aad: bytes = b""):
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ct": ct, "wk": aes_key_wrap(kek, dek), "aad": aad}


def open_record(kek: bytes, rec) -> bytes:
    dek = aes_key_unwrap(kek, rec["wk"])
    return AESGCM(dek).decrypt(rec["nonce"], rec["ct"], rec["aad"])


def seal_header(abe: ABE, sigma: bytes, policy: str):
    """H_{s,e}: CP-ABE KEM + AES-GCM over the key-regression state."""
    ct_abe, k = abe.encap(policy)
    nonce = os.urandom(12)
    return {"abe": ct_abe, "nonce": nonce, "c": AESGCM(k).encrypt(nonce, sigma, b"hdr")}


def open_header(abe: ABE, hdr, sk):
    k = abe.decap(hdr["abe"], sk)
    if k is None:
        return None
    return AESGCM(k).decrypt(hdr["nonce"], hdr["c"], b"hdr")


class Signer:
    def __init__(self):
        self.sk = ec.generate_private_key(ec.SECP256R1())
        self.vk = self.sk.public_key()

    def sign(self, msg: bytes) -> bytes:
        return self.sk.sign(msg, ec.ECDSA(hashes.SHA256()))

    def verify(self, msg: bytes, sig: bytes) -> bool:
        try:
            self.vk.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
