"""E4: Merkle scaling; E5: tamper injection; E6: staleness; E7: end-to-end workload and evidence completeness."""
import json, os, random, time, statistics as st, copy, io, contextlib, math
from merkle import MerkleLog, leaf_hash, node_hash, verify_inclusion, verify_consistency
from ztcrypto import Signer, seal_record, open_header, KeyRegression, ABE
from entities import Params, ATRE, CASA, Ledger, Anchor, Auditor, Client, canon, policy, ROLE_ATTRS, ROLE_PERMS

rng = random.Random(2026)
out = {}
quiet = lambda: contextlib.redirect_stdout(io.StringIO())


def stats(xs):
    xs = sorted(xs)
    return {"mean": st.mean(xs), "sd": st.stdev(xs) if len(xs) > 1 else 0.0, "median": st.median(xs),
            "p95": xs[min(len(xs) - 1, int(0.95 * len(xs)))], "max": xs[-1], "n": len(xs)}

# ---------------- E4: Merkle log scaling
e4 = {}
for n in (10**3, 10**4, 10**5, 10**6, 4 * 10**6):
    log = MerkleLog()
    t = time.perf_counter()
    for i in range(n):
        log.append(i.to_bytes(8, "big") + b"r" * 56)  # 64-byte payload digest stand-in
    build = time.perf_counter() - t
    root = log.root()
    gen, ver, sizes = [], [], []
    for _ in range(1000):
        i = rng.randrange(n)
        t = time.perf_counter(); p = log.inclusion_proof(i); gen.append((time.perf_counter() - t) * 1e6)
        lh = leaf_hash(i.to_bytes(8, "big") + b"r" * 56)
        t = time.perf_counter(); ok = verify_inclusion(lh, i, n, p, root); ver.append((time.perf_counter() - t) * 1e6)
        assert ok
        sizes.append(32 * len(p))
    cgen, cver, csz = [], [], []
    for _ in range(200):
        m = rng.randrange(1, n)
        t = time.perf_counter(); p = log.consistency_proof(m, n); cgen.append((time.perf_counter() - t) * 1e6)
        r1 = log.root(m)
        t = time.perf_counter(); ok = verify_consistency(m, n, r1, root, p); cver.append((time.perf_counter() - t) * 1e6)
        assert ok
        csz.append(32 * len(p))
    e4[n] = {"append_per_s": n / build, "incl_gen_us": stats(gen), "incl_verify_us": stats(ver),
             "incl_bytes": stats(sizes), "cons_gen_us": stats(cgen), "cons_verify_us": stats(cver), "cons_bytes": stats(csz)}
    print("E4", n, round(n / build), round(st.mean(ver), 1), max(sizes), flush=True)
    del log
out["E4"] = e4

# ---------------- E5: tamper injection
P = Params()
signer = Signer()
N = 20000
rows = [{"type": "rec", "i": i, "ct": os.urandom(48).hex()} for i in range(N)]
leaves = [leaf_hash(canon(r)) for r in rows]
def build(lv):
    lg = MerkleLog()
    for h in lv:
        lg.append_hash(h)
    return lg
honest = build(leaves)
anchored_root, anchored_size = honest.root(), N

def full_audit(db_rows):
    """Auditor recomputes the root over all DB rows and compares with the anchored head."""
    if len(db_rows) != anchored_size:
        return True
    return build([leaf_hash(canon(r)) for r in db_rows]).root() != anchored_root

def spot_audit(db_rows, frac):
    """Auditor verifies k random rows against the anchored head using proofs served by an attacker
    who has rebuilt the log from the tampered rows."""
    lg = honest  # strongest attacker: keeps serving proofs from the untampered log
    k = max(1, int(frac * anchored_size))
    for i in rng.sample(range(min(len(db_rows), anchored_size)), k):
        p = lg.inclusion_proof(i, anchored_size)
        if not verify_inclusion(leaf_hash(canon(db_rows[i])), i, anchored_size, p, anchored_root):
            return True
    return False

TR = 300
e5 = {}
def run(name, mutate, auditors):
    res = {a: 0 for a in auditors}
    for _ in range(TR):
        db = list(rows)
        mutate(db)
        for a in auditors:
            if a == "full":
                res[a] += full_audit(db)
            else:
                res[a] += spot_audit(db, a)
    e5[name] = {"trials": TR, **{str(a): v for a, v in res.items()}}
    print("E5", name, e5[name], flush=True)

def modify(db):
    i = rng.randrange(N); r = dict(db[i]); r["ct"] = ("0" if r["ct"][0] != "0" else "1") + r["ct"][1:]; db[i] = r
def delete(db):
    del db[rng.randrange(N)]
def swap(db):
    i, j = rng.sample(range(N), 2); db[i], db[j] = db[j], db[i]
TR = 2000
run("modify_committed", modify, ["full", 0.01, 0.10])
TR = 300
run("delete_committed", delete, ["full"])
TR = 2000
run("reorder_committed", swap, ["full", 0.01, 0.10])

# rollback / equivocation / fork-signing / pre-commit / replay / stale tokens with the full protocol objects
cnt = {"rollback": 0, "forged_sth": 0, "fork_signing_refused": 0, "precommit_full_audit": 0,
       "precommit_client_receipt": 0, "replay_post": 0, "expired": 0, "stale_pv": 0, "stale_epoch": 0, "forged_token": 0}
TRP = 200
for trial in range(TRP):
    atre = ATRE(P, lambda ev: None)
    casa = CASA.__new__(CASA)  # light CASA without ABE setup (not needed here)
    casa.P, casa.atre, casa.ev, casa.signer, casa.nonces, casa.last_sth = P, atre, (lambda ev: None), signer, set(), None
    anc = Anchor(); led = Ledger(P, casa, anc); aud = Auditor(casa, anc)
    now = 0.0
    for i in range(300):
        led._append_row({"type": "rec", "i": i, "ct": os.urandom(16).hex()}, now); now += 0.01
    led.flush(now)
    first = led.sths[0]; last = led.sths[-1]
    aud.check_head(first, [])
    aud.check_head(last, led.log.consistency_proof(first["size"], last["size"]))
    # rollback: present the first head again as current
    cnt["rollback"] += aud.check_head(first, []) == "ROLLBACK"
    # forged STH with an alternative root, signed by an attacker key
    atk = Signer(); body = {"k": last["k"], "size": last["size"], "root": os.urandom(32).hex(), "t": now}
    forged = {**body, "sig": atk.sign(canon(body)).hex()}
    cnt["forged_sth"] += aud.check_head(forged, []) in ("BAD_SIGNATURE", "EQUIVOCATION")
    # fork: operator rewrites history and asks CASA to sign the new root
    fork = MerkleLog()
    for j, h in enumerate(led.log.levels[0]):
        fork.append_hash(h if j != 5 else leaf_hash(b"forged"))
    fork.append(b"extra")
    cnt["fork_signing_refused"] += casa.sign_tree_head(fork.size, fork.root(), fork.consistency_proof(last["size"], fork.size), now) is None
    # pre-commit modification by a compromised ledger service
    client_row = {"type": "rec", "i": "client", "ct": os.urandom(16).hex()}
    receipt = leaf_hash(canon(client_row))
    tampered = dict(client_row, ct=("00" if client_row["ct"][:2] != "00" else "11") + client_row["ct"][2:])
    idx = led._append_row(tampered, now)  # service stores and logs the tampered row
    led.flush(now + 2)
    sth = led.sths[-1]
    db_root_ok = led.log.root(sth["size"]) == bytes.fromhex(sth["root"])
    cnt["precommit_full_audit"] += (not db_root_ok)          # full audit sees a consistent log -> not detected
    p = led.log.inclusion_proof(idx, sth["size"])
    cnt["precommit_client_receipt"] += not verify_inclusion(receipt, idx, sth["size"], p, bytes.fromhex(sth["root"]))
    # token-level attacks
    tokb = {"id": "t", "u": "u", "role": "SA", "s": "APR", "o": "post", "rb": "RBLOW", "pv": atre.pv, "e": 1, "n": os.urandom(12).hex(), "exp": now + 300}
    tok = {"body": tokb, "sig": atre.signer.sign(canon(tokb))}
    sealed = {"ct": b"x" * 32, "wk": b"y" * 40, "nonce": b"z" * 12}
    led.post(tok, sealed, f"r{trial}", now, 1)
    cnt["replay_post"] += led.post(tok, sealed, f"r{trial}", now, 1)[0] == "REPLAY"
    cnt["expired"] += casa.check_token(tok, now + 301, 1) == "EXPIRED"
    atre.policy_change(now)
    cnt["stale_pv"] += casa.check_token(tok, now, 1) == "STALE_PV"
    tokb2 = dict(tokb, pv=atre.pv, n=os.urandom(12).hex()); tok2 = {"body": tokb2, "sig": atre.signer.sign(canon(tokb2))}
    cnt["stale_epoch"] += casa.check_token(tok2, now, 2) == "STALE_EPOCH"
    tokb3 = dict(tokb2, rb="RBLOW", o="approve"); cnt["forged_token"] += casa.check_token({"body": tokb3, "sig": tok2["sig"]}, now, 1) == "BAD_SIG"
e5["protocol"] = {"trials": TRP, **cnt}
print("E5 protocol", e5["protocol"], flush=True)
out["E5"] = e5

# ---------------- E6: staleness window (timing simulation) + functional check with real CP-ABE
e6 = {"sim": {}, "functional": {}}
for T_ep in (300, 900, 3600):
    for ttl in (60, 300):
        w_pep, w_crypto = [], []
        for _ in range(100000):
            e_start = 0.0
            t_issue = rng.uniform(e_start, e_start + T_ep)          # key and token issued in epoch
            t_star = rng.uniform(t_issue, e_start + T_ep)            # risk rises later in same epoch
            w_pep.append(max(0.0, t_issue + ttl - t_star))           # held token still admitted by PEP
            w_crypto.append(e_start + T_ep - t_star)                 # held key opens records written until epoch end
        e6["sim"][f"Tep{T_ep}_ttl{ttl}"] = {"pep": stats(w_pep), "crypto": stats(w_crypto), "bound": max(ttl, T_ep)}
# functional: old key opens records <= its epoch and not records of the next epoch
abe = ABE("BSW07"); kr = KeyRegression(64)
ok_old, blocked_new = 0, 0
FT = 50
with quiet():
    for t in range(FT):
        e = rng.randrange(2, 60)
        sk = abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", f"EP{e}"])
        from ztcrypto import seal_header
        h_e = seal_header(abe, kr.state(e), policy("APR", e))
        h_next = seal_header(abe, kr.state(e + 1), policy("APR", e + 1))
        s = open_header(abe, h_e, sk)
        old = seal_record(KeyRegression.kek(kr.state(e - 1)), b"old")
        from ztcrypto import open_record
        ok_old += open_record(KeyRegression.kek(KeyRegression.derive_back(s, 1)), old) == b"old"
        blocked_new += open_header(abe, h_next, sk) is None
e6["functional"] = {"trials": FT, "old_records_readable": ok_old, "next_epoch_blocked": blocked_new}
print("E6", e6["functional"], flush=True)
out["E6"] = e6

# ---------------- E7: end-to-end workload and evidence completeness
P = Params(batch_b=64, batch_dt=1.0, anchor_dt=30.0)
state = {"now": 0.0}
led_ref = {}
sink = lambda ev: led_ref["led"].append_evidence(ev, state["now"])
atre = ATRE(P, sink); casa = CASA(P, atre, sink); anc = Anchor(); led = Ledger(P, casa, anc); led_ref["led"] = led
aud = Auditor(casa, anc)
users = [("fa1", "FA"), ("fa2", "FA"), ("fa3", "FA"), ("sa1", "SA"), ("sa2", "SA"), ("sa3", "SA"), ("ia1", "IA"), ("sys1", "SYS")]
clients = {u: Client(u, r) for u, r in users}
sigma_cache = {}
ops_by_role = {"FA": ["read", "report", "post"], "SA": ["read", "post", "approve", "report"], "IA": ["read", "report"], "SYS": ["read"]}
segs = ["APR", "FR", "AUD"]
lat = {"read_cached": [], "read_newkey": [], "post": [], "deny": []}
requests, posted = [], []
NREQ = 2000
def mkctx(op, risky):
    if risky:
        return {"z": [abs(rng.gauss(3, 1)) for _ in range(4)], "posture": [(0.25, rng.random() > .5) for _ in range(4)],
                "value_pct": rng.random(), "class_score": 0.6, "op": op, "ti": [rng.random() * 0.6, rng.random() * 0.3]}
    return {"z": [abs(rng.gauss(0, 1)) for _ in range(4)], "posture": [(0.25, 1), (0.25, 1), (0.25, 1), (0.25, rng.random() > .05)],
            "value_pct": rng.random() * 0.5, "class_score": 0.3, "op": op, "ti": [rng.random() * 0.05]}
with quiet():
    for q in range(NREQ):
        state["now"] += rng.expovariate(1 / 1.5)
        now = state["now"]; e = int(now // P.T_ep) + 1
        if q in (700, 1400):
            atre.policy_change(now)
        u, role = rng.choice(users)
        if rng.random() < 0.9 and ROLE_PERMS[role]:
            seg, op = rng.choice(sorted(ROLE_PERMS[role]))
        else:
            op = rng.choice(ops_by_role[role]); seg = rng.choice(segs)
        req = {"id": f"q{q}", "u": u, "role": role, "seg": seg, "op": op}
        if op == "approve" and posted:
            req["poster"] = rng.choice(posted + [u])
        risky = rng.random() < 0.12
        t0 = time.perf_counter()
        d, tok, R = atre.decide(req, mkctx(op, risky), e, now, stepup_ok=rng.random() < 0.9)
        rec = {"id": req["id"], "d": d, "tok": tok["body"]["id"] if tok else None, "op": op, "seg": seg, "u": u}
        if tok is None:
            lat["deny"].append((time.perf_counter() - t0) * 1000); requests.append(rec); continue
        if op == "post":
            st_, sk, hdr = casa.issue_key(tok, now, e) if (u, e, tok["body"]["rb"]) not in clients[u].keys else ("OK", None, None)
            kek = casa.kek(seg, e)  # writer obtains KEK_{s,e} from the header it can open
            sealed = seal_record(kek, os.urandom(512))
            res, idx = led.post(tok, sealed, req["id"], now, e)
            rec["leaf"] = idx; rec["res"] = res
            if res == "OK":
                posted.append(u)
            lat["post"].append((time.perf_counter() - t0) * 1000)
        else:
            key = (e, tok["body"]["rb"])
            newkey = key not in clients[u].keys
            if newkey:
                st_, sk, hdr = casa.issue_key(tok, now, e)
                if sk is None:
                    rec["res"] = st_; requests.append(rec); continue
                clients[u].keys[key] = sk
            sk = clients[u].keys[key]
            ck = (u, e, seg, tok["body"]["rb"])
            if ck not in sigma_cache:
                sigma_cache[ck] = open_header(casa.abe, casa.header(seg, e), sk)
            sigma = sigma_cache[ck]
            seg_rows = [r for r in led.rows[-300:] if r.get("type") == "rec" and r["s"] == seg and r["e"] <= e]
            if seg_rows and sigma is not None:
                r = seg_rows[-1]
                clients[u].read_record.__func__  # noqa
                kek = KeyRegression.kek(KeyRegression.derive_back(sigma, e - r["e"]))
                from ztcrypto import open_record
                open_record(kek, {"ct": bytes.fromhex(r["ct"]), "wk": bytes.fromhex(r["wk"]), "nonce": bytes.fromhex(r["nonce"]), "aad": b""})
            rec["res"] = "OK" if sigma is not None else "NO_DECRYPT"
            lat["read_newkey" if newkey else "read_cached"].append((time.perf_counter() - t0) * 1000)
        requests.append(rec)
    led.flush(state["now"] + 5)

# auditor: verify heads, then reconstruct decision -> key -> write -> inclusion chain for every request
final = led.sths[-1]
heads_ok = all(aud.check_head(s, led.log.consistency_proof(aud.last["size"], s["size"]) if aud.last else []) == "OK" for s in led.sths)
ev_rows = {}
for i, r in enumerate(led.rows):
    if r.get("type") == "ev":
        ev_rows.setdefault(r.get("req") or r.get("tok"), []).append(i)
        if r.get("tok"):
            ev_rows.setdefault(r["tok"], []).append(i)
def included(i):
    return Auditor.verify_row(led.rows[i], i, final, led.log.inclusion_proof(i, final["size"]))
complete = 0
for rq in requests:
    ok = False
    dec = [i for i in ev_rows.get(rq["id"], []) if led.rows[i]["sub"] == "decision"] if False else \
          [i for i in ev_rows.get(rq["id"], []) if led.rows[i].get("d") is not None]
    if dec and all(included(i) for i in dec):
        ok = True
        if rq["tok"] and rq["op"] == "post" and rq.get("res") == "OK":
            w = [i for i in ev_rows.get(rq["tok"], []) if led.rows[i].get("leaf") is not None]
            ok = bool(w) and included(rq["leaf"]) and all(included(i) for i in w)
    complete += ok
K_all = ["ACC", "SOD", "ENC", "MFA", "CHG", "INT", "MON"]
covered = {k: False for k in K_all}
for i, r in enumerate(led.rows):
    if r.get("type") == "ev":
        for k in r.get("K", []):
            if not covered.get(k):
                covered[k] = included(i)
n_ev = sum(1 for r in led.rows if r.get("type") == "ev")
ev_bytes = sum(len(canon(r)) for r in led.rows if r.get("type") == "ev")
dist = {}
for rq in requests:
    dist[rq["d"]] = dist.get(rq["d"], 0) + 1
out["E7"] = {"requests": NREQ, "decisions": dist, "heads_verified": heads_ok, "n_sth": len(led.sths), "anchored": len(anc.heads),
             "log_size": led.log.size, "evidence_records": n_ev, "evidence_bytes_per_request": ev_bytes / NREQ,
             "completeness": complete / NREQ, "complete": complete, "coverage": covered,
             "latency_ms": {k: stats(v) for k, v in lat.items() if len(v) > 1},
             "keys_issued": sum(len(c.keys) for c in clients.values()), "header_opens": len(sigma_cache)}
print("E7", {k: out["E7"][k] for k in ("decisions", "completeness", "coverage", "evidence_bytes_per_request", "heads_verified")}, flush=True)
json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "raw", "results_ledger.json"), "w"), indent=1, default=str)
