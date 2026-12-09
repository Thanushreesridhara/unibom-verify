import os
V=os.environ.get("V","dev")
import json, sys, time
from pathlib import Path
sys.path.insert(0, ".")
from datetime import datetime, timezone
from bench.generate import make_bundle, write_advisories, REF_DATE
from unibom.verify import verify, load_advisories
out = Path("bench/data_smoke"); out.mkdir(exist_ok=True)
write_advisories(Path("bench/advisories.json"))
adv = load_advisories("bench/advisories.json")
tp=fp=fn=0; bad=[]
t=time.time()
for i in range(60):
    r = make_bundle(out, i if V=="dev" else 1000+i, V)
    b = Path(r["bundle"]); truth = json.loads((b/"truth.json").read_text())
    T = {(x["class"], x["subject"]) for x in truth["truth"]}
    rep = verify(b, adv, REF_DATE)
    P = {f.key() for f in rep.findings}
    tp += len(T&P); fp += len(P-T); fn += len(T-P)
    if P!=T: bad.append((b.name, r["faults"], sorted(P-T), sorted(T-P)))
print("gen+verify s:", round(time.time()-t,1), "TP",tp,"FP",fp,"FN",fn)
for x in bad[:8]: print(x)
