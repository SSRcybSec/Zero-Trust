"""E1: CP-ABE microbenchmarks; E2: envelope + key regression; E3: decision-path breakdown."""
import json, os, statistics as st, time, sys, random, io, contextlib
from ztcrypto import ABE, KeyRegression, seal_record, open_record, seal_header, open_header, Signer, sha256
from entities import Params, ATRE, CASA, Ledger, Anchor, canon, policy, ROLE_ATTRS

REPS = int(os.environ.get("REPS", "20"))
out = {}


def stats(xs):
    xs = sorted(xs)
    return {"mean": st.mean(xs), "sd": st.stdev(xs) if len(xs) > 1 else 0.0, "median": st.median(xs),
            "p95": xs[min(len(xs) - 1, int(0.95 * len(xs)))], "n": len(xs)}


def timeit(f, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); f(); ts.append((time.perf_counter() - t) * 1000)
    return stats(ts)


quiet = contextlib.redirect_stdout(io.StringIO())

# ---------------- E1: CP-ABE vs number of attributes (AND policy of N leaves)
e1 = {}
for scheme in ("BSW07", "FAME"):
    abe = ABE(scheme)
    e1[scheme] = {}
    for N in (2, 4, 8, 16, 32):
        attrs = [f"ATTR{i}" for i in range(N)]
        pol = "(" + " and ".join(attrs) + ")"
        kg = timeit(lambda: abe.keygen(attrs), REPS)
        sk = abe.keygen(attrs)
        enc = timeit(lambda: abe.encap(pol), REPS)
        ct, k = abe.encap(pol)
        with quiet:
            dec = timeit(lambda: abe.decap(ct, sk), REPS)
            assert abe.decap(ct, sk) == k
        e1[scheme][N] = {"keygen": kg, "encrypt": enc, "decrypt": dec, "ct_bytes": len(canon({"x": str(ct)}))}
        print(scheme, N, round(kg["mean"], 1), round(enc["mean"], 1), round(dec["mean"], 1), flush=True)
out["E1"] = e1

# ---------------- E1b: the framework's own policies (BSW07)
abe = ABE("BSW07")
e1b = {}
for seg, role in (("FR", "FA"), ("APR", "SA"), ("AUD", "IA")):
    attrs = ROLE_ATTRS[role] + ["RBLOW", "EP7"]
    pol = policy(seg, 7)
    kg = timeit(lambda: abe.keygen(attrs), REPS)
    sk = abe.keygen(attrs)
    sigma = os.urandom(32)
    hdr_t = timeit(lambda: seal_header(abe, sigma, pol), REPS)
    hdr = seal_header(abe, sigma, pol)
    with quiet:
        op = timeit(lambda: open_header(abe, hdr, sk), REPS)
        assert open_header(abe, hdr, sk) == sigma
        # stale epoch key must fail
        sk_old = abe.keygen(ROLE_ATTRS[role] + ["RBLOW", "EP6"])
        stale_ok = open_header(abe, hdr, sk_old) is None
    e1b[seg] = {"role": role, "policy": pol, "keygen": kg, "header_seal": hdr_t, "header_open": op, "stale_key_rejected": stale_ok}
    print("policy", seg, round(kg["mean"], 1), round(hdr_t["mean"], 1), round(op["mean"], 1), stale_ok, flush=True)
out["E1b"] = e1b

# ---------------- E2: envelope encryption and key regression
e2 = {}
kek = os.urandom(32)
for size in (256, 1024, 4096):
    pt = os.urandom(size)
    seal = timeit(lambda: seal_record(kek, pt), 2000)
    rec = seal_record(kek, pt)
    opn = timeit(lambda: open_record(kek, rec), 2000)
    e2[f"record_{size}B"] = {"seal": seal, "open": opn, "overhead_bytes": len(rec["ct"]) + len(rec["wk"]) + 12 - size}
kr = {}
for d in (1, 96, 672, 2880, 35040):  # 15-min epochs: 1 epoch, 1 day, 1 week, 30 days, 1 year
    s = os.urandom(32)
    kr[d] = timeit(lambda: KeyRegression.derive_back(s, d), 50)
e2["key_regression_steps"] = kr
out["E2"] = e2
print("E2 done", flush=True)

# ---------------- E3: decision-path breakdown (per request)
P = Params()
sink = lambda ev: None
atre = ATRE(P, sink)
casa = CASA(P, atre, sink)
rng = random.Random(7)
def ctx(op):
    return {"z": [abs(rng.gauss(0, 1)) for _ in range(4)], "posture": [(0.25, 1), (0.25, 1), (0.25, 1), (0.25, rng.random() > .05)],
            "value_pct": rng.random() * 0.6, "class_score": 0.3, "op": op, "ti": [rng.random() * 0.05, 0.0]}
risk_t, sign_t, verify_t, key_t = [], [], [], []
for i in range(300):
    c = ctx("read")
    t = time.perf_counter(); r = atre.components(c); R = sum(a * b for a, b in zip(atre.weights("read"), r)); risk_t.append((time.perf_counter() - t) * 1000)
    body = {"id": os.urandom(8).hex(), "u": "u1", "role": "SA", "s": "APR", "o": "read", "rb": "RBLOW", "pv": 1, "e": 3, "n": os.urandom(12).hex(), "exp": 1e9}
    t = time.perf_counter(); sig = atre.signer.sign(canon(body)); sign_t.append((time.perf_counter() - t) * 1000)
    tok = {"body": body, "sig": sig}
    t = time.perf_counter(); casa.check_token(tok, 0, 3); verify_t.append((time.perf_counter() - t) * 1000)
for i in range(REPS):
    t = time.perf_counter(); casa.abe.keygen(ROLE_ATTRS["SA"] + ["RBLOW", "EP3"]); key_t.append((time.perf_counter() - t) * 1000)
sth_sign = timeit(lambda: casa.signer.sign(b"x" * 96), 500)
sth_ver_sig = casa.signer.sign(b"x" * 96)
sth_verify = timeit(lambda: casa.signer.verify(b"x" * 96, sth_ver_sig), 500)
out["E3"] = {"risk_score": stats(risk_t), "token_sign": stats(sign_t), "token_verify_and_checks": stats(verify_t),
             "keygen_SA": stats(key_t), "sth_sign": sth_sign, "sth_verify": sth_verify}
print("E3 done", flush=True)

json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "raw", "results_crypto.json"), "w"), indent=1, default=str)
