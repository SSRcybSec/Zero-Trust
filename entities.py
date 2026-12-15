"""Protocol entities of the testbed: ATRE (PDP), CASA, Ledger, Anchor, Auditor, Client."""
import json, math, os, hashlib
from dataclasses import dataclass, field
from ztcrypto import ABE, KeyRegression, Signer, seal_record, open_record, seal_header, open_header, sha256
from merkle import MerkleLog, leaf_hash, verify_inclusion, verify_consistency

ROLE_ATTRS = {
    "FA": ["ROLEFA", "SEGFR"],
    "SA": ["ROLESA", "SEGAPR", "SEGFR"],
    "IA": ["ROLEIA", "SEGALL"],
    "SYS": ["ROLESYS"],
}
ROLE_PERMS = {  # (segment, operation) pairs permitted by role policy pv
    "FA": {("FR", "read"), ("FR", "report")},
    "SA": {("APR", "read"), ("APR", "post"), ("APR", "approve"), ("FR", "read"), ("FR", "report"), ("FR", "post")},
    "IA": {(s, o) for s in ("APR", "FR", "AUD") for o in ("read", "report")},
    "SYS": set(),
}
RB_ANY = "(RBLOW or RBMED)"


def policy(seg, e):
    ep = f"EP{e}"
    if seg == "FR":
        return f"((SEGFR and (ROLEFA or ROLESA) and {RB_ANY} and {ep}) or (ROLEIA and {RB_ANY} and {ep}))"
    if seg == "APR":
        return f"((SEGAPR and ROLESA and {RB_ANY} and {ep}) or (ROLEIA and {RB_ANY} and {ep}))"
    return f"(ROLEIA and RBLOW and {ep})"


def canon(d) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


@dataclass
class Params:
    w0: tuple = (0.30, 0.20, 0.30, 0.20)  # (w_b, w_d, w_t, w_th)
    eta: float = 0.10
    tau_m: float = 0.33
    tau_h: float = 0.66
    lam: float = 2.0      # slope of behavioural logistic
    z0: float = 2.0       # midpoint of behavioural logistic
    rho_miss: float = 0.5
    tok_ttl: float = 300.0     # seconds
    T_ep: float = 900.0        # seconds (15 min)
    batch_b: int = 256
    batch_dt: float = 1.0      # seconds
    anchor_dt: float = 60.0    # seconds


class ATRE:
    def __init__(self, P: Params, evidence_sink):
        self.P, self.signer, self.ev = P, Signer(), evidence_sink
        self.threat_level = 0
        self.pv = 1

    def components(self, ctx):
        P = self.P
        z = ctx.get("z")
        rb = P.rho_miss if z is None else 1 / (1 + math.exp(-P.lam * (sum(z) / len(z) - P.z0)))
        chk = ctx.get("posture")  # list of (weight, ok)
        rd = P.rho_miss if chk is None else sum(w * (1 - ok) for w, ok in chk)
        rt = max(ctx["value_pct"], ctx["class_score"], {"read": .1, "report": .3, "post": .6, "approve": .7}[ctx["op"]])
        ind = ctx.get("ti")
        rth = P.rho_miss if ind is None else 1 - math.prod(1 - p for p in ind)
        return (rb, rd, rt, rth)

    def weights(self, op):
        w = list(self.P.w0)
        add_t = 1 if op in ("post", "approve") else 0
        w[3] += self.P.eta * self.threat_level
        w[2] += self.P.eta * add_t
        s = 1 + self.P.eta * self.threat_level + self.P.eta * add_t
        return [x / s for x in w]

    def decide(self, req, ctx, epoch, now, stepup_ok=True):
        r = self.components(ctx)
        R = sum(a * b for a, b in zip(self.weights(req["op"]), r))
        base = {"req": req["id"], "u": req["u"], "s": req["seg"], "o": req["op"], "R": round(R, 4),
                "ctx": sha256(canon(ctx)).hex()[:32], "pv": self.pv, "e": epoch, "t": now}
        if (req["seg"], req["op"]) not in ROLE_PERMS[req["role"]]:
            return self._deny(base, "DENY_ROLE")
        if req["op"] == "approve" and req.get("poster") == req["u"]:
            return self._deny(base, "DENY_SOD")
        if R > self.P.tau_h:
            return self._deny(base, "DENY")
        if R > self.P.tau_m:
            if req["op"] in ("post", "approve") or not stepup_ok:
                return self._deny(base, "DENY_STEPUP")
            rb, d = "RBMED", "STEPUP"
        else:
            rb, d = "RBLOW", "ALLOW"
        tok = {"id": os.urandom(8).hex(), "u": req["u"], "role": req["role"], "s": req["seg"], "o": req["op"],
               "rb": rb, "pv": self.pv, "e": epoch, "n": os.urandom(12).hex(), "exp": now + self.P.tok_ttl}
        tok_b = canon(tok)
        token = {"body": tok, "sig": self.signer.sign(tok_b)}
        self.ev({**base, "type": "decision", "d": d, "tok": tok["id"], "K": ["ACC", "MON"] + (["MFA"] if d == "STEPUP" else [])})
        return d, token, R

    def _deny(self, base, d):
        K = ["ACC", "MON"] + (["SOD"] if d == "DENY_SOD" else []) + (["MFA"] if d == "DENY_STEPUP" else [])
        self.ev({**base, "type": "decision", "d": d, "tok": None, "K": K})
        return d, None, base["R"]

    def policy_change(self, now):
        self.pv += 1
        self.ev({"type": "policy_change", "pv": self.pv, "t": now, "K": ["CHG"]})


class CASA:
    def __init__(self, P: Params, atre: ATRE, evidence_sink, scheme="BSW07", n_epochs=4096):
        self.P, self.atre, self.ev = P, atre, evidence_sink
        self.abe = ABE(scheme)
        self.kr = {s: KeyRegression(n_epochs) for s in ("APR", "FR", "AUD")}
        self.headers = {}
        self.signer = Signer()
        self.nonces = set()
        self.last_sth = None

    def header(self, seg, e):
        if (seg, e) not in self.headers:
            self.headers[(seg, e)] = seal_header(self.abe, self.kr[seg].state(e), policy(seg, e))
        return self.headers[(seg, e)]

    def kek(self, seg, e):  # used by writer path inside CASA-trusted sealing in tests
        return KeyRegression.kek(self.kr[seg].state(e))

    def check_token(self, token, now, epoch):
        b = token["body"]
        if not self.atre.signer.verify(canon(b), token["sig"]):
            return "BAD_SIG"
        if now > b["exp"]:
            return "EXPIRED"
        if b["n"] in self.nonces:
            return "REPLAY"
        if b["pv"] != self.atre.pv:
            return "STALE_PV"
        if b["e"] != epoch:
            return "STALE_EPOCH"
        return "OK"

    def issue_key(self, token, now, epoch):
        st = self.check_token(token, now, epoch)
        b = token["body"]
        if st != "OK":
            self.ev({"type": "key_rejected", "tok": b["id"], "why": st, "t": now, "K": ["ACC", "MON"]})
            return st, None, None
        self.nonces.add(b["n"])
        attrs = ROLE_ATTRS[b["role"]] + [b["rb"], f"EP{epoch}"]
        sk = self.abe.keygen(attrs)
        self.ev({"type": "key_issued", "tok": b["id"], "u": b["u"], "e": epoch, "rb": b["rb"], "t": now, "K": ["ACC", "ENC"]})
        return "OK", sk, self.header(b["s"], epoch)

    def sign_tree_head(self, size, root, proof, now):
        if self.last_sth is not None:
            m, r1 = self.last_sth["size"], bytes.fromhex(self.last_sth["root"])
            if size < m or not verify_consistency(m, size, r1, root, proof):
                return None
        idx = 0 if self.last_sth is None else self.last_sth["k"] + 1
        body = {"k": idx, "size": size, "root": root.hex(), "t": now}
        sth = {**body, "sig": self.signer.sign(canon(body)).hex()}
        self.last_sth = sth
        return sth

    def verify_sth(self, sth):
        body = {k: sth[k] for k in ("k", "size", "root", "t")}
        return self.signer.verify(canon(body), bytes.fromhex(sth["sig"]))


class Anchor:
    def __init__(self):
        self.heads = {}

    def publish(self, sth):
        if sth["k"] in self.heads:  # write-once
            return False
        self.heads[sth["k"]] = dict(sth)
        return True


class Ledger:
    def __init__(self, P: Params, casa: CASA, anchor: Anchor):
        self.P, self.casa, self.anchor = P, casa, anchor
        self.rows = []        # database rows (what an operator could tamper with)
        self.log = MerkleLog()
        self.committed = 0    # size covered by the last STH
        self.batch_start = 0.0
        self.last_anchor = -1e9
        self.req_ids, self.nonces = set(), set()
        self.sths = []

    def _append_row(self, row, now):
        self.rows.append(row)
        self.log.append(canon(row))
        if self.log.size - self.committed >= self.P.batch_b or now - self.batch_start >= self.P.batch_dt:
            self.commit(now)
        return len(self.rows) - 1

    def append_evidence(self, ev, now):
        row = {"type": "ev", "sub": ev["type"], **{k: v for k, v in ev.items() if k != "type"}}
        return self._append_row(row, now)

    def post(self, token, sealed, req_id, now, epoch):
        b = token["body"]
        if not self.casa.atre.signer.verify(canon(b), token["sig"]):
            return "BAD_SIG", None
        if b["o"] != "post" or b["rb"] != "RBLOW":
            return "NOT_AUTHORIZED", None
        if now > b["exp"] or b["pv"] != self.casa.atre.pv or b["e"] != epoch:
            return "STALE", None
        if req_id in self.req_ids or b["n"] in self.nonces:
            return "REPLAY", None
        self.req_ids.add(req_id); self.nonces.add(b["n"])
        row = {"type": "rec", "s": b["s"], "e": epoch, "tok": b["id"], "req": req_id, "u": b["u"],
               "ct": sealed["ct"].hex(), "wk": sealed["wk"].hex(), "nonce": sealed["nonce"].hex()}
        idx = self._append_row(row, now)
        self.append_evidence({"type": "write", "tok": b["id"], "leaf": idx, "t": now, "K": ["INT", "ENC", "MON"]}, now)
        return "OK", idx

    def commit(self, now):
        n = self.log.size
        if n == self.committed:
            return None
        proof = self.log.consistency_proof(self.committed, n) if self.committed else []
        sth = self.casa.sign_tree_head(n, self.log.root(n), proof, now)
        if sth is None:
            return None
        self.sths.append(sth)
        self.committed = n
        self.batch_start = now
        if now - self.last_anchor >= self.P.anchor_dt:
            self.anchor.publish(sth); self.last_anchor = now
        return sth

    def flush(self, now):
        sth = self.commit(now)
        last = self.casa.last_sth
        if last and last["k"] not in self.anchor.heads:
            self.anchor.publish(last)
        return sth


class Auditor:
    def __init__(self, casa: CASA, anchor: Anchor):
        self.casa, self.anchor, self.last = casa, anchor, None

    def check_head(self, sth, proof_from_last):
        if not self.casa.verify_sth(sth):
            return "BAD_SIGNATURE"
        if self.last and sth["size"] < self.last["size"]:
            return "ROLLBACK"
        a = self.anchor.heads.get(sth["k"])
        if a is not None and (a["root"] != sth["root"] or a["size"] != sth["size"]):
            return "EQUIVOCATION"
        if self.last and not verify_consistency(self.last["size"], sth["size"], bytes.fromhex(self.last["root"]),
                                                bytes.fromhex(sth["root"]), proof_from_last):
            return "TAMPERED"
        self.last = sth
        return "OK"

    @staticmethod
    def verify_row(row, idx, sth, proof):
        return verify_inclusion(leaf_hash(canon(row)), idx, sth["size"], proof, bytes.fromhex(sth["root"]))


class Client:
    def __init__(self, u, role):
        self.u, self.role, self.keys = u, role, {}  # (e, rb) -> sk

    def read_record(self, casa_abe, sk, header, row_epoch, cur_epoch, row):
        sigma = open_header(casa_abe, header, sk)
        if sigma is None:
            return None
        sigma_row = KeyRegression.derive_back(sigma, cur_epoch - row_epoch)
        kek = KeyRegression.kek(sigma_row)
        rec = {"ct": bytes.fromhex(row["ct"]), "wk": bytes.fromhex(row["wk"]), "nonce": bytes.fromhex(row["nonce"]), "aad": b""}
        return open_record(kek, rec)
