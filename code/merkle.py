"""RFC 6962 / RFC 9162 Merkle tree with cached complete subtrees.

Leaf hash  = SHA256(0x00 || data); node hash = SHA256(0x01 || left || right).
Inclusion and consistency proofs follow RFC 6962 Sec. 2.1.1-2.1.2; verification follows
RFC 9162 Sec. 2.1.3.2 and 2.1.4.2.
"""
import hashlib


def H(b):
    return hashlib.sha256(b).digest()


def leaf_hash(data: bytes) -> bytes:
    return H(b"\x00" + data)


def node_hash(l: bytes, r: bytes) -> bytes:
    return H(b"\x01" + l + r)


EMPTY = H(b"")


def _lpow2(n):  # largest power of two strictly less than n (n > 1)
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


class MerkleLog:
    def __init__(self):
        self.levels = [[]]  # levels[k][i] = hash of complete subtree of 2^k leaves starting at i*2^k

    @property
    def size(self):
        return len(self.levels[0])

    def append_hash(self, lh: bytes):
        self.levels[0].append(lh)
        k, idx = 0, len(self.levels[0]) - 1
        while idx % 2 == 1:
            left = self.levels[k][idx - 1]
            right = self.levels[k][idx]
            if len(self.levels) == k + 1:
                self.levels.append([])
            self.levels[k + 1].append(node_hash(left, right))
            k += 1
            idx //= 2

    def append(self, data: bytes) -> int:
        self.append_hash(leaf_hash(data))
        return self.size - 1

    def mth(self, lo, hi):
        n = hi - lo
        if n == 0:
            return EMPTY
        if n & (n - 1) == 0:  # power of two
            k = n.bit_length() - 1
            if lo % n == 0 and k < len(self.levels) and lo // n < len(self.levels[k]):
                return self.levels[k][lo // n]
        if n == 1:
            return self.levels[0][lo]
        k = _lpow2(n)
        return node_hash(self.mth(lo, lo + k), self.mth(lo + k, hi))

    def root(self, n=None):
        return self.mth(0, self.size if n is None else n)

    # RFC 6962 PATH(m, D[lo:hi])
    def inclusion_proof(self, m, n=None):
        n = self.size if n is None else n
        return self._path(m, 0, n)

    def _path(self, m, lo, hi):
        n = hi - lo
        if n <= 1:
            return []
        k = _lpow2(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self.mth(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self.mth(lo, lo + k)]

    # RFC 6962 PROOF(m, D[n])
    def consistency_proof(self, m, n=None):
        n = self.size if n is None else n
        if m == 0 or m == n:
            return []
        return self._subproof(m, 0, n, True)

    def _subproof(self, m, lo, hi, b):
        n = hi - lo
        if m == n:
            return [] if b else [self.mth(lo, hi)]
        k = _lpow2(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, b) + [self.mth(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self.mth(lo, lo + k)]


def verify_inclusion(lh: bytes, index: int, size: int, proof, root: bytes) -> bool:
    """RFC 9162 Sec. 2.1.3.2."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, lh
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while True:
                    fn >>= 1
                    sn >>= 1
                    if fn & 1 or fn == 0:
                        break
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(m: int, n: int, root1: bytes, root2: bytes, proof) -> bool:
    """RFC 9162 Sec. 2.1.4.2."""
    if m == n:
        return root1 == root2 and not proof
    if m == 0 or m > n or not proof:
        return False
    path = list(proof)
    if m & (m - 1) == 0:  # m is a power of two
        path = [root1] + path
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while True:
                    fn >>= 1
                    sn >>= 1
                    if fn & 1 or fn == 0:
                        break
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == root1 and sr == root2 and sn == 0
