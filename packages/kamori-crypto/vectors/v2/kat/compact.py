"""Builds kat/compact.json: only ML-KEM-768, ML-DSA-65 (pure external and internal,
no pre-hash, no external mu), X-Wing and the HPKE-PQ X-Wing/HKDF-SHA256/ChaCha20Poly1305 suite."""
import json, os, sys
K = os.path.dirname(os.path.abspath(__file__))
def load(n): return json.load(open(os.path.join(K, n)))
out = {"mlkem_keygen": [], "mlkem_encap": [], "mlkem_decap": [], "mlkem_ek_check": [], "mlkem_dk_check": [],
       "mldsa_keygen": [], "mldsa_siggen": [], "mldsa_sigver": [], "xwing": [], "hpke": []}
for g in load("ML-KEM-keyGen-FIPS203.json")["testGroups"]:
    if g["parameterSet"] == "ML-KEM-768":
        out["mlkem_keygen"] += [{k: t[k] for k in ("tcId", "d", "z", "ek", "dk")} for t in g["tests"]]
for g in load("ML-KEM-encapDecap-FIPS203.json")["testGroups"]:
    if g["parameterSet"] != "ML-KEM-768": continue
    f = g["function"]
    for t in g["tests"]:
        if f == "encapsulation": out["mlkem_encap"].append({k: t[k] for k in ("tcId", "ek", "m", "c", "k")})
        elif f == "decapsulation": out["mlkem_decap"].append({k: t[k] for k in ("tcId", "dk", "c", "k")})
        elif f == "encapsulationKeyCheck": out["mlkem_ek_check"].append({"tcId": t["tcId"], "ek": t["ek"], "ok": t["testPassed"]})
        elif f == "decapsulationKeyCheck": out["mlkem_dk_check"].append({"tcId": t["tcId"], "dk": t["dk"], "ok": t["testPassed"]})
for g in load("ML-DSA-keyGen-FIPS204.json")["testGroups"]:
    if g["parameterSet"] == "ML-DSA-65":
        out["mldsa_keygen"] += [{k: t[k] for k in ("tcId", "seed", "pk", "sk")} for t in g["tests"]]
def wanted(g): return g["parameterSet"] == "ML-DSA-65" and not g["externalMu"] and g["preHash"] in ("pure", "none")
for g in load("ML-DSA-sigGen-FIPS204.json")["testGroups"]:
    if not wanted(g): continue
    for t in g["tests"]:
        out["mldsa_siggen"].append({"tcId": t["tcId"], "external": g["signatureInterface"] == "external",
            "sk": t["sk"], "message": t["message"], "context": t.get("context", ""),
            "rnd": t.get("rnd", "00" * 32), "signature": t["signature"]})
for g in load("ML-DSA-sigVer-FIPS204.json")["testGroups"]:
    if not wanted(g): continue
    for t in g["tests"]:
        out["mldsa_sigver"].append({"tcId": t["tcId"], "external": g["signatureInterface"] == "external",
            "pk": t["pk"], "message": t["message"], "context": t.get("context", ""),
            "signature": t["signature"], "ok": t["testPassed"]})
out["xwing"] = load("xwing-test-vectors.json")
out["hpke"] = [v for f in ("hpke-pq-test-vectors.json", "hpke-pq-04-test-vectors.json") for v in load(f)
               if v["kem_id"] == 0x647A and v["kdf_id"] == 1 and v["aead_id"] == 3]
json.dump(out, open(os.path.join(K, "compact.json"), "w"), separators=(",", ":"))
print({k: len(v) for k, v in out.items()})
