#!/usr/bin/env python3
"""Additional, non-oracle attribution controls for Task B.
1. nearest: frozen Drain keeps known IDs; unknown lines are mapped by character-n-gram
   cosine similarity to a training template. Models and thresholds stay fixed.
2. adapted: original Drain templates are retained and extended with new templates learned
   from perturbed TRAINING logs; models are retrained on those unnormalized perturbed logs.
3. parser-free: word-token and character-n-gram detectors operating on raw text.
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
import copy, json, math, random, sys, time, warnings
from pathlib import Path
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.feature_extraction.text import HashingVectorizer, TfidfVectorizer
from sklearn.preprocessing import normalize as l2norm
from sklearn.decomposition import TruncatedSVD
warnings.filterwarnings("ignore")

WORK = Path("/workspace/paper-v3-work")
sys.path.insert(0, str(WORK / "code"))
import v3_detectors as vd
from v3_drain import DrainParser, preprocess_for_drain
from v3_transforms import perturb_text

SEED = 101
DETS = ["XuPCA", "IsolationForest", "LogCluster", "DeepLog", "LogAnomaly"]
IN = ["caret_tick", "quote_case", "encoding", "unicode"]
OPS = ["clean"] + IN + ["heldout_concat"]

def load(domain):
    p = WORK / "data/processed"
    def rd(n): return [json.loads(l)["messages"] for l in (p / f"{domain}_{n}.jsonl").open()]
    if domain == "bgl":
        early = rd("train") + rd("val")
        random.Random(SEED).shuffle(early)
        cut = int(0.8 * len(early))
        tr, va = early[:cut], early[cut:]
    else:
        tr, va = rd("train"), rd("val")
    return tr, va, rd("test_norm"), rd("test_anom")

def perturb(sessions, op, base, domain):
    if op == "clean": return sessions
    cache = {}
    out = []
    for i, s in enumerate(sessions):
        ns = []
        for mi, m in enumerate(s):
            # Same seeds and transform as run_v4_task_b.py.
            key = (m, mi) if mi < 64 else None
            if key is not None and key in cache:
                ns.append(cache[key]); continue
            v = perturb_text(m, op, (base + i) * 97 + mi, domain, 1.0)
            if key is not None:
                # Perturbations depend on seed only through quote/unicode modes; base is multiple of 1000
                # and base+i is not constant. Do not cache across sessions unless independent.
                pass
            ns.append(v)
        out.append(ns)
    return out

def make_perturber(domain):
    caches = {}
    def f(sessions, op, base):
        if op == "clean": return sessions
        # Recompute exactly as the original runner, caching by the actual random seed only when repeated.
        cache = caches.setdefault(op, {})
        out = []
        for i, s in enumerate(sessions):
            root = (base + i) * 97
            ns = []
            for mi, m in enumerate(s):
                # All operators select all eligible tokens at budget 1.0.
                # quote_case mode depends on seed % 3; unicode mode depends on seed % 2.
                keyseed = root + mi
                if op == "quote_case": mode = keyseed % 3
                elif op == "unicode": mode = keyseed % 2
                else: mode = 0
                k = (m, mode)
                v = cache.get(k)
                if v is None:
                    # Choose a representative seed with the same mode.
                    v = perturb_text(m, op, keyseed, domain, 1.0)
                    cache[k] = v
                ns.append(v)
            out.append(ns)
        # Verify cache semantics on a fixed sample of sessions.
        for i in range(0, len(sessions), max(1, len(sessions)//20)):
            for mi, m in enumerate(sessions[i]):
                assert out[i][mi] == perturb_text(m, op, (base+i)*97+mi, domain, 1.0)
        return out
    return f

def wilson(k, n):
    z = 1.959963984540054
    p = k / n
    den = 1 + z*z/n
    c = (p + z*z/(2*n))/den
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/den
    return [round(max(0., c-h), 6), round(min(1., c+h), 6)]

def metric(p):
    k = int(np.sum(p)); n = len(p)
    return {"fp": k, "n": n, "fpr": round(k/n, 6), "wilson95": wilson(k, n)}

class ExtendedDrain:
    """Keep original Drain templates unchanged and add templates for unseen perturbed training lines."""
    def __init__(self, base):
        self.base = copy.deepcopy(base)
        self.extra = DrainParser(depth=4, st=0.5, max_child=100)
        self.cache = {}
    @property
    def clusters(self):
        return self.base.clusters + self.extra.clusters
    def fit(self, lines):
        seen = set()
        for m in lines:
            if m in seen: continue
            seen.add(m)
            if self.base.transform_line(m) == 0:
                self.extra.fit_line(m)
        self.extra_count = len(self.extra.clusters)
        self.cache = {}
        return self
    def transform_line(self, m):
        if m in self.cache: return self.cache[m]
        k = self.base.transform_line(m)
        if k == 0:
            e = self.extra.transform_line(m)
            k = len(self.base.clusters) + e if e else 0
        if len(self.cache) < 300000: self.cache[m] = k
        return k
    def transform_sessions(self, sessions):
        return [[self.transform_line(m) for m in s] for s in sessions]

class ParserFree:
    def __init__(self, kind, train, val):
        if kind == "word":
            self.v = HashingVectorizer(analyzer=lambda x: x.split(), n_features=2**16,
                                       alternate_sign=False, norm=None, binary=False)
        else:
            self.v = HashingVectorizer(analyzer="char", ngram_range=(1, 3), lowercase=False,
                                       n_features=2**16, alternate_sign=False, norm=None)
        self.cache = {}
        X = self.transform(train)
        self.mean = np.asarray(X.mean(axis=0), dtype=np.float32)
        # Subspace fitted on centered? Use uncentered reconstruction residual plus center deviation.
        self.svd = TruncatedSVD(n_components=20, random_state=SEED).fit(X)
        self.thr = float(np.quantile(self.score(val), .95))

    def transform(self, sessions):
        if len(self.cache) > 0: self.cache.clear()
        vocab = {}
        ids_rows, ids_cols = [], []
        for i, s in enumerate(sessions):
            for m in s:
                j = vocab.get(m)
                if j is None:
                    j = len(vocab); vocab[m] = j
                ids_rows.append(i); ids_cols.append(j)
        lines = list(vocab)
        A = csr_matrix((np.ones(len(ids_rows), dtype=np.float32), (ids_rows, ids_cols)),
                       shape=(len(sessions), max(1, len(lines))))
        # Compute line features in chunks to limit memory; aggregate session vectors.
        out = None
        chunks = []
        step = 20000
        S = csr_matrix((len(sessions), 2**16), dtype=np.float32)
        if len(lines) <= step:
            F = l2norm(self.v.transform(lines).astype(np.float32))
            S = A @ F
        else:
            AT = A.tocsc()
            for st in range(0, len(lines), step):
                en = min(len(lines), st+step)
                F = l2norm(self.v.transform(lines[st:en]).astype(np.float32))
                S = S + AT[:, st:en] @ F
        return l2norm(csr_matrix(S, dtype=np.float32))

    def score(self, sessions):
        X = self.transform(sessions)
        out = np.empty(X.shape[0], dtype=np.float32)
        for st in range(0, X.shape[0], 1000):
            en = min(X.shape[0], st+1000)
            B = X[st:en]
            Z = B @ self.svd.components_.T
            energy = np.asarray(B.multiply(B).sum(axis=1)).ravel()
            out[st:en] = np.maximum(0., energy - np.sum(Z*Z, axis=1))
        return out

    def predict(self, sessions):
        return (self.score(sessions) > self.thr).astype(np.uint8)

def share(clean, raw, ctrl_clean, ctrl, idx_seed=20261231, B=1000):
    """Fraction of excess raw FPR absent in the control, with paired session bootstrap."""
    clean, raw, ctrl_clean, ctrl = [np.asarray(x, dtype=np.float64) for x in (clean, raw, ctrl_clean, ctrl)]
    n = len(raw)
    def calc(c, r, cc, k):
        den = r-c
        return 1.0 - (k-cc)/den if den > 0.01 else None
    val = calc(clean.mean(), raw.mean(), ctrl_clean.mean(), ctrl.mean())
    rng = np.random.default_rng(idx_seed)
    vals = []
    resid = []
    delta = []
    # Multinomial sampling is equivalent to resampling sessions with replacement.
    M = np.column_stack([clean, raw, ctrl_clean, ctrl])
    for st in range(0, B, 20):
        bb = min(20, B-st)
        sm = np.zeros((bb, 4))
        for b in range(bb):
            ix = rng.integers(0, n, size=n)
            sm[b] = M[ix].mean(axis=0)
        for row in sm:
            c, r, cc, k = row
            z = calc(c, r, cc, k)
            if z is not None: vals.append(z)
            resid.append(k)
            delta.append(r-k)
    return {
        "share": None if val is None else round(float(val), 4),
        "share_ci95": None if val is None or not vals else [round(float(x),4) for x in np.percentile(vals,[2.5,97.5])],
        "control_fpr": round(float(ctrl.mean()),6),
        "control_fpr_boot95": [round(float(x),6) for x in np.percentile(resid,[2.5,97.5])],
        "raw_minus_control": round(float((raw-ctrl).mean()),6),
        "raw_minus_control_ci95": [round(float(x),6) for x in np.percentile(delta,[2.5,97.5])],
    }

def main(domain):
    import torch
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    t0 = time.time()
    tr, va, tn, ta = load(domain)
    pert = make_perturber(domain)
    base = vd.SessionADSuite(tr, va, seed=SEED, run_neural=True)
    original = base.drain
    print(domain, "baseline trained", round(time.time()-t0,1), flush=True)

    templates = [" ".join(c.tokens) for c in original.clusters[:base.n_keys]]
    simv = TfidfVectorizer(analyzer="char", ngram_range=(1,3), lowercase=False)
    T = simv.fit_transform(templates)
    map_cache = {}
    def nearest(m):
        k = original.transform_line(m)
        if k: return k
        toks = preprocess_for_drain(m)
        if not toks: return 0
        # Similarity is computed solely from these preprocessed tokens.
        key = " ".join(toks)
        if key in map_cache: return map_cache[key]
        v = simv.transform([key])
        sims = (v @ T.T).toarray()[0]
        out = int(np.argmax(sims))+1 if sims.size and sims.max() > 0 else 0
        map_cache[key] = out
        return out

    pf = {kind: ParserFree(kind, tr, va) for kind in ("word","char")}
    print(domain, "parser-free trained", round(time.time()-t0,1), flush=True)

    preds = {k: {d:{} for d in DETS} for k in ("raw","nearest","adapted")}
    pfpreds = {kind:{} for kind in pf}
    clean_seq = original.transform_sessions(tn)
    out = {"domain":domain,"seed":SEED,"n_train":len(tr),"n_val":len(va),"n_test_norm":len(tn),"n_test_anom":len(ta),
           "source":f"Real Loghub {domain.upper()} with synthetic perturbations, reported separately",
           "definition":"share = 1 - (FPR_control_perturbed - FPR_control_clean) / (FPR_raw_perturbed - FPR_raw_clean); undefined if raw excess <= 0.01. CIs: 1000 paired bootstrap resamples of test sessions, conditional on fitted models and fixed seed 101.",
           "operators":{}, "pooled":{}}

    parallel = domain == "hdfs" and os.environ.get("ATTRIB_PARALLEL", "1") == "1"
    children = {}
    child_op = None
    loop_ops = list(OPS)
    if parallel:
        import tempfile, pickle
        tmpdir = tempfile.TemporaryDirectory(prefix="attrib-")
        for worker_op in OPS[1:]:
            sys.stdout.flush()
            pid = os.fork()
            if pid == 0:
                child_op = worker_op
                break
            if pid < 0: raise RuntimeError("fork failed")
            children[worker_op] = pid
        loop_ops = [child_op] if child_op else ["clean"]

    for op in loop_ops:
        t1=time.time()
        tp = pert(tn,op,SEED*1000)
        tap = pert(ta,op,SEED*1000+50000)
        rawp, _ = base.predict(tp,95)

        class MapView:
            def __init__(self): pass
        # Route scoring through nearest mapping without changing the fitted parser.
        class Mapper:
            def transform_sessions(self, sessions):
                return [[nearest(m) for m in s] for s in sessions]
        base.drain = Mapper()
        nearp,_ = base.predict(tp,95)
        neara,_ = base.predict(tap,95)
        base.drain = original

        agree=total=0; strict_agree=0
        nk=Mapper().transform_sessions(tp)
        for a,b in zip(nk,clean_seq):
            for x,y in zip(a,b):
                total += 1
                agree += int(x==y)

        entry={"mapping_agreement_with_clean_ids":round(agree/total,6),"mapping_lines":total,"detectors":{},"parser_free":{}}
        if op != "clean":
            ptr=pert(tr,op,SEED*1000+100000)
            pva=pert(va,op,SEED*1000+200000)
            saved=vd.DrainParser
            vd.DrainParser=lambda **kw: ExtendedDrain(original)
            try:
                adapted=vd.SessionADSuite(ptr,pva,seed=SEED,run_neural=True)
            finally:
                vd.DrainParser=saved
            adp,adsc=adapted.predict(tp,95)
            ada,_=adapted.predict(tap,95)
            entry["adapted_added_templates"]=len(adapted.drain.extra.clusters)
            entry["adapted_oov"]=round(float(adsc["_oov_rate"].mean()),6)
            del ptr,pva,adapted
        else:
            adp=rawp
            ada,_=base.predict(tap,95)

        for d in DETS:
            preds["raw"][d][op]=rawp[d]
            preds["nearest"][d][op]=nearp[d]
            preds["adapted"][d][op]=adp[d]
            entry["detectors"][d]={
                "raw":metric(rawp[d]),"nearest":metric(nearp[d]),"adapted":metric(adp[d]),
                "nearest_anom_recall":round(float(neara[d].mean()),6),
                "adapted_anom_recall":round(float(ada[d].mean()),6),
            }
        for kind,model in pf.items():
            p=model.predict(tp)
            pfpreds[kind][op]=p
            entry["parser_free"][kind]={"fpr":metric(p),"anom_recall":round(float(model.predict(tap).mean()),6)}
        out["operators"][op]=entry
        print(domain,op,round(time.time()-t1,1),"agree",entry["mapping_agreement_with_clean_ids"],
              "DL",entry["detectors"]["DeepLog"]["raw"]["fpr"],entry["detectors"]["DeepLog"]["nearest"]["fpr"],
              entry["detectors"]["DeepLog"]["adapted"]["fpr"],
              "PF",entry["parser_free"]["word"]["fpr"]["fpr"],entry["parser_free"]["char"]["fpr"]["fpr"],flush=True)

    if parallel:
        def save_worker(o):
            return {
                "entry": out["operators"][o],
                "preds": {c:{d:preds[c][d][o] for d in DETS} for c in preds},
                "pf": {k:pfpreds[k][o] for k in pfpreds},
            }
        if child_op:
            with open(Path(tmpdir.name)/(child_op+".pkl"), "wb") as f:
                pickle.dump(save_worker(child_op),f)
            sys.stdout.flush(); sys.stderr.flush()
            os._exit(0)
        failed=[]
        for worker_op,pid in children.items():
            _,status=os.waitpid(pid,0)
            if status != 0:
                failed.append((worker_op,status)); continue
            with open(Path(tmpdir.name)/(worker_op+".pkl"), "rb") as f:
                z=pickle.load(f)
            out["operators"][worker_op]=z["entry"]
            for c in preds:
                for d in DETS: preds[c][d][worker_op]=z["preds"][c][d]
            for k in pfpreds: pfpreds[k][worker_op]=z["pf"][k]
        if failed: raise RuntimeError(f"Attribution workers failed: {failed}")
        tmpdir.cleanup()

    def avg(dd): return np.mean([dd[o].astype(np.float32) for o in IN],axis=0)
    for d in DETS:
        out["pooled"][d]={}
        c=preds["raw"][d]["clean"].astype(np.float32)
        r=avg(preds["raw"][d])
        for ctl in ("nearest","adapted"):
            out["pooled"][d][ctl]=share(c,r,preds[ctl][d]["clean"],avg(preds[ctl][d]))
        for kind in pf:
            out["pooled"][d]["parser_free_"+kind]=share(c,r,pfpreds[kind]["clean"],avg(pfpreds[kind]))
        # Held-out operator, separate from the pooled in-design estimate.
        out["pooled"][d]["heldout_concat"]={}
        for ctl in ("nearest","adapted"):
            out["pooled"][d]["heldout_concat"][ctl]=share(c,preds["raw"][d]["heldout_concat"],preds[ctl][d]["clean"],preds[ctl][d]["heldout_concat"])
        for kind in pf:
            out["pooled"][d]["heldout_concat"]["parser_free_"+kind]=share(c,preds["raw"][d]["heldout_concat"],pfpreds[kind]["clean"],avg({o:pfpreds[kind][o] for o in IN})*0+pfpreds[kind]["heldout_concat"])
        print(domain,"pooled",d,json.dumps({k:v for k,v in out["pooled"][d].items() if k!="heldout_concat"}),flush=True)

    out["elapsed_seconds"]=round(time.time()-t0,1)
    (WORK/"results"/f"v4_attribution_controls_{domain}.json").write_text(json.dumps(out,indent=2))
    arrays={}
    for ctl in preds:
        for d in DETS:
            for op in OPS: arrays[f"{ctl}|{d}|{op}"]=preds[ctl][d][op]
    for kind in pf:
        for op in OPS: arrays[f"parser_free_{kind}|{op}"]=pfpreds[kind][op]
    np.savez_compressed(WORK/"results"/f"v4_attribution_controls_{domain}_predictions.npz",**arrays)
    print(domain,"DONE",out["elapsed_seconds"],flush=True)

if __name__=="__main__":
    main(sys.argv[1])
