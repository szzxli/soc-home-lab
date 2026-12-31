
#!/usr/bin/env python3
"""Revised multi-dataset experiment. Run from research/normalization-transfer."""
from __future__ import annotations
import os
os.environ.setdefault("OMP_NUM_THREADS","1")
os.environ.setdefault("OPENBLAS_NUM_THREADS","1")
os.environ.setdefault("MKL_NUM_THREADS","1")
import argparse, json, math, random, re, sys, time, warnings
from pathlib import Path
from multiprocessing import get_context
import numpy as np

ROOT=Path(__file__).resolve().parents[1]
REPO=ROOT.parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(REPO/"02-python-ioc-analyzer"))
warnings.filterwarnings("ignore")

from src.v2_transforms import STEPS,FULL,RAW,CONFIGS,FAMILIES,OPERATORS,apply_item,norm_item,obfuscation_only,normalize
from src.normalizer import sysmon_to_text,decode_percent
from src.detectors import _install_fast_sigma_matcher
from src.v2_detectors import Suite

SEEDS=[101,202,303,404,505,606,707,808,909,1010]
DOMAINS=["sysmon","bgl","hdfs"]
COST_KINDS=["encoding","double_encoding","traversal","unicode","quotes"]

def load_domain(domain):
    if domain=="sysmon":
        d=REPO/"data"/"real-telemetry"
        neg=[json.loads(l) for l in (d/"windows_benign_baseline.jsonl").open() if l.strip()]
        pos=[json.loads(l) for l in (d/"windows_attack_slices.jsonl").open() if l.strip()]
        return neg,pos
    if domain=="bgl":
        neg,pos=[],[]
        for line in (REPO/"labs/log-anomaly-transfer/data/BGL_2k.log").open(encoding="utf8",errors="replace"):
            line=line.rstrip("\n")
            if not line: continue
            p=line.split(None,9); msg=p[9] if len(p)>9 else line
            (neg if p[0]=="-" else pos).append(msg)
        return neg,pos
    if domain=="hdfs":
        rows=[json.loads(l) for l in (ROOT/"data/hdfs_v1_blocks.jsonl").open(encoding="utf8")]
        return [r["text"] for r in rows if not r["label"]],[r["text"] for r in rows if r["label"]]
    raise ValueError(domain)

def text_of(item,domain):
    return sysmon_to_text(item) if domain=="sysmon" else item

def install_community_support():
    """Extend the local matcher to nested SigmaHQ selections and expanded windash values."""
    import sigma_engine as se
    from sigma.rule import SigmaDetection
    from sigma.types import SigmaExpansion
    if getattr(se,"_community_patched",False): return
    old_item=se._match_item
    old_value=se._match_value
    def item(it,rec):
        if isinstance(it,SigmaDetection):
            return se._match_detection(it,rec)
        return old_item(it,rec)
    def value(v,rec,cs,wd):
        if isinstance(v,SigmaExpansion):
            return any(value(x,rec,cs,False) for x in v.values)
        return old_value(v,rec,cs,wd)
    se._match_item=item
    se._match_value=value
    se._community_patched=True

class Rules:

    def __init__(self,paths):
        _install_fast_sigma_matcher()
        install_community_support()
        from sigma_engine import load_rules
        self.rules=[]
        if isinstance(paths,(list,tuple)) and all(isinstance(p,Path) for p in paths):
            for p in paths:
                rs,problems=load_rules(str(p))
                if problems: raise RuntimeError(str(problems))
                self.rules += [r for r in rs if getattr(r.logsource,"product",None)=="windows"]
        else:
            self.rules=list(paths)
        self.cache={}
    def predict(self,records):
        from sigma_engine import rule_matches
        out=np.zeros(len(records),dtype=np.uint8)
        for i,r in enumerate(records):
            full=json.dumps({k:v for k,v in r.items() if not k.startswith("_")},sort_keys=True,ensure_ascii=False)
            if full not in self.cache:
                hit=0
                for rule in self.rules:
                    if rule_matches(rule,r):
                        hit=1; break
                self.cache[full]=hit
            out[i]=self.cache[full]
        return out

def hardened_default_rules():
    """Derive paired variants using community conventions: windash and OriginalFileName alternatives."""
    import yaml, copy
    from sigma.collection import SigmaCollection
    rules=[]
    def walk(x):
        if isinstance(x,list): return [walk(v) for v in x]
        if not isinstance(x,dict): return x
        out={}
        for k,v in x.items():
            nk=k
            if isinstance(k,str) and k.startswith("CommandLine|contains") and "windash" not in k:
                vals=v if isinstance(v,list) else [v]
                if any(isinstance(a,str) and re.search(r"(^|\s)[-/][A-Za-z]",a) for a in vals):
                    nk=k+"|windash"
            out[nk]=walk(v)
        return out
    for p in sorted((REPO/"detections/real-telemetry-sigma").glob("win_*.yml")):
        doc=yaml.safe_load(p.read_text())
        for original in (doc if isinstance(doc,list) else [doc]):
            d=copy.deepcopy(original)
            if d.get("logsource",{}).get("product")!="windows": continue
            det=d["detection"]
            for name,val in list(det.items()):
                if name in ("condition","timeframe") or not isinstance(val,dict): 
                    if isinstance(val,list): det[name]=walk(val)
                    continue
                nv=walk(val)
                # Preserve conjunctions: add a separate alternative selection that replaces
                # Image|endswith checks by OriginalFileName, used only by OR rewriting below.
                det[name]=nv
                if "Image|endswith" in nv and not name.startswith("filter"):
                    images=nv["Image|endswith"]
                    images=images if isinstance(images,list) else [images]
                    names=[str(a).replace("/","\\").split("\\")[-1] for a in images]
                    if names and all(n.lower().endswith(".exe") for n in names):
                        alt={k:v for k,v in nv.items() if k!="Image|endswith"}
                        alt["OriginalFileName"]=names
                        altname="hardened_alt_"+name
                        det[altname]=alt
                        cond=det["condition"]
                        def rewrite(c):
                            if re.search(r"\bof\b",c): return c
                            return re.sub(r"(?<![\w*])"+re.escape(name)+r"(?![\w*])","("+name+" or "+altname+")",c)
                        det["condition"]=[rewrite(c) for c in cond] if isinstance(cond,list) else rewrite(cond)
            rules.extend(SigmaCollection.from_yaml(yaml.safe_dump(d,sort_keys=False)).rules)
    return Rules(rules)

def surprise_delta(s):
    """Suspicious normalization evidence, excluding ordinary case and whitespace changes."""
    enc=bool(re.search(r"%[0-9a-fA-F]{2}|&#(?:x[0-9a-fA-F]+|[0-9]+);",s))
    dec=decode_percent(s)
    import unicodedata
    from src.v2_transforms import TRANS
    uni=unicodedata.normalize("NFKC",dec).translate(TRANS)!=dec or bool(re.search("[\u200b\u200c\u200d\u2060\ufeff]",dec))
    path=bool(re.search(r"[/\\](?:\.{1,2})(?:[/\\]|$)|\s[/\\]tmp[/\\]",dec)) or bool(re.search(r"[A-Za-z0-9](?:/{2,}|[\\]{2,})[A-Za-z0-9]",dec))
    quote=bool(re.search(r'\w(?:""|\'\')\w',dec))
    return int(enc or uni or path or quote)

def delta_vector(items,domain,kind):
    out=np.zeros(len(items),dtype=np.uint8)
    for i,it in enumerate(items):
        vals=[it[f] for f in ("CommandLine","Image","ParentImage","ParentCommandLine","TargetObject","TargetImage","Details") if isinstance(it.get(f),str)] if domain=="sysmon" else [it]
        if kind=="any":
            sep="\\" if domain=="sysmon" else "/"
            out[i]=int(any(normalize(v,FULL,sep)!=v for v in vals))
        else:
            out[i]=int(any(surprise_delta(v) for v in vals))
    return out

def benign_format(item,seed,domain):
    """Legitimate formatting variation: change letter case and inter-token whitespace only."""
    def f(s): return "  ".join(s.swapcase().split(" "))
    if domain!="sysmon": return f(item)
    out=dict(item)
    for k in ("CommandLine","Image","ParentImage","TargetObject","TargetImage","Details"):
        if isinstance(out.get(k),str): out[k]=f(out[k])
    return out

class Store:
    def __init__(self,npos,nneg,test_neg):
        self.npos=npos; self.nneg=nneg; self.test=np.asarray(test_neg)
        self.data={}
    def put(self,det,cfg,op,pos,neg):
        self.data[f"{det}|{cfg}|{op}"]=(np.asarray(pos,dtype=np.uint8),np.asarray(neg,dtype=np.uint8))

def run_task(args):
    domain,seed,quick=args
    import torch
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    t0=time.time()
    neg,pos=load_domain(domain)
    rng=random.Random(seed)
    idx=list(range(len(neg))); rng.shuffle(idx)
    ntr=int(.6*len(neg))
    tr_idx=idx[:ntr]; te_idx=idx[ntr:]
    train=[neg[i] for i in tr_idx]; test=[neg[i] for i in te_idx]

    # Perturbations are generated once per event and reused across normalization configs.
    pos_p={}; test_p={}
    ops=["clean","encoding","unicode"] if quick else OPERATORS
    for op in ops:
        pos_p[op]=[apply_item(x,op,seed*1000+i,domain) for i,x in enumerate(pos)]
        test_p[op]=[apply_item(x,op,seed*1000+10000+i,domain) for i,x in enumerate(test)]
    if not quick:
        for op in FAMILIES:
            name=op+"@0.25"
            pos_p[name]=[apply_item(x,op,seed*1000+i,domain,.25) for i,x in enumerate(pos)]
            test_p[name]=[apply_item(x,op,seed*1000+10000+i,domain,.25) for i,x in enumerate(test)]
    if domain=="sysmon":
        dash=[]
        def sw(s):
            return re.sub(r"(^|\s)-(?=[A-Za-z])",r"\1/",s)
        for collection,target in [(pos,dash)]:
            for x in collection:
                y=dict(x)
                if isinstance(y.get("CommandLine"),str): y["CommandLine"]=sw(y["CommandLine"])
                target.append(y)
        pos_p["dash_swap"]=dash
        test_p["dash_swap"]=[]
        for x in test:
            y=dict(x)
            if isinstance(y.get("CommandLine"),str): y["CommandLine"]=sw(y["CommandLine"])
            test_p["dash_swap"].append(y)

    # Cost test: disjoint halves of held-out benign records.
    half=len(test)//2
    benign_base=test[:half]
    attack_base=test[half:]
    cost_sets={}
    cost_kinds=COST_KINDS[:1] if quick else COST_KINDS
    benign_mixed=[benign_format(x,i,domain) if i%2 else x for i,x in enumerate(benign_base)]
    for kind in cost_kinds:
        cost_sets[kind]=[obfuscation_only(x,kind,domain) for x in attack_base]

    store={}
    def put(det,cfg,op,a,b):
        store[f"{det}|{cfg}|{op}"]=(np.asarray(a,dtype=np.uint8).copy(),np.asarray(b,dtype=np.uint8).copy())

    configs=["raw","full"] if quick else list(CONFIGS)
    sig={}
    if domain=="sysmon":
        sig={
          "SigmaDefault":Rules([REPO/"detections/real-telemetry-sigma"]),
          "SigmaCommunity":Rules([ROOT/"community_rules"]),
          "SigmaHardened":hardened_default_rules(),
        }
        sig["SigmaUnion"]=Rules(sig["SigmaDefault"].rules+sig["SigmaCommunity"].rules)
        community_ob=Rules([ROOT/"obfuscation_rules"])

    for cfg in configs:
        flags=CONFIGS[cfg]
        tr=[text_of(norm_item(x,flags,domain),domain) for x in train]
        suite=Suite(tr,seed,neural=True)
        selected=list(pos_p) if cfg in ("raw","full") else ["clean"]+FAMILIES
        if quick: selected=ops
        for op in selected:
            aa=pos_p[op]; bb=test_p[op]
            if op=="dash_swap":
                na=[norm_item(x,flags,domain) for x in aa]; nb=[norm_item(x,flags,domain) for x in bb]
                for name,det in sig.items():
                    put(name,cfg,op,det.predict(na),det.predict(nb))
                continue
            na=[norm_item(x,flags,domain) for x in aa]
            nb=[norm_item(x,flags,domain) for x in bb]
            ta=[text_of(x,domain) for x in na]; tb=[text_of(x,domain) for x in nb]
            pr=suite.predict(ta+tb)
            for name,v in pr.items():
                put(name,cfg,op,v[:len(ta)],v[len(ta):])
            union=None
            for name,det in sig.items():
                put(name,cfg,op,det.predict(na),det.predict(nb))

        if cfg in ("raw","full"):
            for bname,bitems in [("clean",benign_base),("format",benign_mixed)]:
                nb=[norm_item(x,flags,domain) for x in bitems]
                pb=suite.predict([text_of(x,domain) for x in nb])
                sb={name:det.predict(nb) for name,det in sig.items()}
                if cfg=="raw":
                    obname="ObfuscationSignatures"
                    sb_ob=cost_signature(bitems,domain,community_ob if domain=="sysmon" else None)
                else:
                    sb_ob=cost_signature(nb,domain,community_ob if domain=="sysmon" else None)
                for kind in cost_kinds:
                    aa=cost_sets[kind]
                    na=[norm_item(x,flags,domain) for x in aa]
                    pa=suite.predict([text_of(x,domain) for x in na])
                    for name in pa: put(name,cfg,"cost:"+kind+":"+bname,pa[name],pb[name])
                    for name,det in sig.items():
                        put(name,cfg,"cost:"+kind+":"+bname,det.predict(na),sb[name])
                    oa=cost_signature(aa if cfg=="raw" else na,domain,community_ob if domain=="sysmon" else None)
                    put("ObfuscationSignatures",cfg,"cost:"+kind+":"+bname,oa,sb_ob)
                    put("CommunityObfuscation",cfg,"cost:"+kind+":"+bname,
                        community_signature(aa if cfg=="raw" else na,domain,community_ob if domain=="sysmon" else None),
                        community_signature(bitems if cfg=="raw" else nb,domain,community_ob if domain=="sysmon" else None))
                    if cfg=="full":
                        for mit in ("any","selective"):
                            da=delta_vector(aa,domain,mit); db=delta_vector(bitems,domain,mit)
                            for name in pa:
                                put(name,"full+"+mit,"cost:"+kind+":"+bname,np.maximum(pa[name],da),np.maximum(pb[name],db))
                            for name,det in sig.items():
                                if name in ("SigmaDefault","SigmaCommunity"):
                                    key=f"{name}|{cfg}|cost:{kind}:{bname}"
                                    a0,b0=store[key]
                                    put(name,"full+"+mit,"cost:"+kind+":"+bname,np.maximum(a0,da),np.maximum(b0,db))
                        # Preserve original evidence for original obfuscation signatures.
                        original_oa=cost_signature(aa,domain,community_ob if domain=="sysmon" else None)
                        original_ob=cost_signature(bitems,domain,community_ob if domain=="sysmon" else None)
                        put("ObfuscationSignatures","full+original","cost:"+kind+":"+bname,
                            np.maximum(oa,original_oa),np.maximum(sb_ob,original_ob))
    print(f"done {domain} seed={seed} {time.time()-t0:.1f}s",flush=True)
    return domain,seed,np.asarray(te_idx,dtype=np.int32),store

def community_signature(items,domain,det):
    out=[]
    if domain=="sysmon":
        recs=list(items)
    else:
        recs=[{"EventID":1,"CommandLine":x,"Image":"C:\\Windows\\System32\\cmd.exe"} for x in items]
        if det is None:
            # Restrict generic text mapping: only Content/CommandLine checks should apply.
            recs=[{"EventID":1,"CommandLine":x} for x in items]
            det=_generic_community()
    return det.predict(recs)

_COMM=None
def _generic_community():
    global _COMM
    if _COMM is None: _COMM=Rules([ROOT/"obfuscation_rules"])
    return _COMM

def generic_obfuscation(s):
    """Study-defined generic obfuscation indicators, evaluated separately from community rules."""
    return int(bool(
        re.search(r"%25[0-9a-fA-F]{2}",s)
        or len(re.findall(r"%[0-9a-fA-F]{2}",s))>=2
        or re.search(r"[/\\]\.\.[/\\]",s)
        or re.search(r'[\uff01-\uff5e\u0400-\u04ff]',s)
    ))

def cost_signature(items,domain,det):
    comm=community_signature(items,domain,det)
    gen=np.asarray([generic_obfuscation(text_of(x,domain)) for x in items],dtype=np.uint8)
    return np.maximum(comm,gen)

def metric_arrays(tp,fp,npos,nneg):
    rec=np.divide(tp,npos,out=np.zeros_like(np.asarray(tp,dtype=float)),where=npos>0)
    fpr=np.divide(fp,nneg,out=np.zeros_like(np.asarray(fp,dtype=float)),where=nneg>0)
    prec=np.divide(tp,tp+fp,out=np.zeros_like(np.asarray(tp,dtype=float)),where=(tp+fp)>0)
    f1=np.divide(2*prec*rec,prec+rec,out=np.zeros_like(prec,dtype=float),where=(prec+rec)>0)
    return {"recall":rec,"fnr":1-rec,"fpr":fpr,"precision":prec,"f1":f1}

def wilson(k,n):
    if n==0:return [0.,0.]
    z=1.959963984540054; p=k/n
    den=1+z*z/n
    c=(p+z*z/(2*n))/den
    h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [round(max(0.,c-h),4),round(min(1.,c+h),4)]

def aggregate(domain,runs,nboot=300):
    """Stratified event bootstrap; each resampled event weight is shared across seeds."""
    runs=sorted(runs,key=lambda r:r[1])
    S=len(runs); neg,pos=load_domain(domain)
    keys=list(runs[0][3])
    result={}
    rng=np.random.default_rng(20261231)
    # Bootstrap weights over event slots. Main positives/negatives use global IDs.
    # Cost samples differ in identity across seeds, so map them back to global IDs.
    Wp=rng.multinomial(len(pos),np.ones(len(pos))/len(pos),size=nboot).astype(np.float32)

    # Cost-specific bootstrap: independently resample event positions only after mapping.
    # Use a common set of weights for every normal event.
    Wn=rng.multinomial(len(neg),np.ones(len(neg))/len(neg),size=nboot).astype(np.float32)
    main_masks=[]
    cost_pos_ids=[]; cost_neg_ids=[]
    for _,_,te,_ in runs:
        main_masks.append(te)
        h=len(te)//2
        cost_neg_ids.append(te[:h]); cost_pos_ids.append(te[h:])

    def ci(a): return [round(float(x),4) for x in np.percentile(a,[2.5,97.5])]
    for key in keys:
        det,cfg,op=key.split("|",2)
        cost=op.startswith("cost:")
        met_seeds={m:[] for m in ["recall","fnr","fpr","precision","f1"]}
        boot={m:np.zeros(nboot,dtype=np.float64) for m in met_seeds}
        for si,run in enumerate(runs):
            a,b=run[3][key]
            m=metric_arrays(float(a.sum()),float(b.sum()),float(len(a)),float(len(b)))
            for name in met_seeds: met_seeds[name].append(float(m[name]))
            if cost:
                wa=Wn[:,cost_pos_ids[si]]; wb=Wn[:,cost_neg_ids[si]]
            else:
                wa=Wp; wb=Wn[:,main_masks[si]]
            tp=wa@a.astype(np.float32); fp=wb@b.astype(np.float32)
            bm=metric_arrays(tp,fp,wa.sum(axis=1),wb.sum(axis=1))
            for name in boot: boot[name]+=bm[name]/S
        a0,b0=runs[0][3][key]
        entry={}
        for name,vals in met_seeds.items():
            entry[name]={"mean":round(float(np.mean(vals)),4),
                         "std":round(float(np.std(vals,ddof=1)),4) if S>1 else 0.,
                         "ci95":ci(boot[name])}
        tp0=int(a0.sum()); fp0=int(b0.sum())
        w={"recall":wilson(tp0,len(a0)),"fpr":wilson(fp0,len(b0)),
           "precision":wilson(tp0,tp0+fp0)}
        w["fnr"]=[round(1-w["recall"][1],4),round(1-w["recall"][0],4)]
        for name in w: entry[name]["wilson95_seed101"]=w[name]
        entry["counts_seed101"]={"tp":tp0,"fn":len(a0)-tp0,"fp":fp0,"tn":len(b0)-fp0}
        result.setdefault(det,{}).setdefault(cfg,{})[op]=entry
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--workers",type=int,default=min(8,os.cpu_count() or 1))
    ap.add_argument("--quick",action="store_true")
    ap.add_argument("--domains",nargs="+",default=DOMAINS)
    ap.add_argument("--seeds",type=int,default=10)
    args=ap.parse_args()
    seeds=SEEDS[:1] if args.quick else SEEDS[:args.seeds]
    tasks=[(d,s,args.quick) for d in args.domains for s in seeds]
    t0=time.time()
    collected={d:[] for d in args.domains}
    with get_context("spawn").Pool(args.workers) as pool:
        for r in pool.imap_unordered(run_task,tasks,chunksize=1):
            collected[r[0]].append(r)
    out={"seeds":seeds,"steps":STEPS,"bootstrap":300,
         "ci":"Stratified bootstrap over original events, shared across seeds; Wilson intervals on pre-specified first seed 101.",
         "datasets":{}}
    for d in args.domains:
        neg,pos=load_domain(d)
        out["datasets"][d]={"normal":len(neg),"anomaly":len(pos),
          "train_normal":int(.6*len(neg)),"test_normal":len(neg)-int(.6*len(neg)),
          "results":aggregate(d,collected[d],nboot=50 if args.quick else 300)}
        print("aggregated",d,flush=True)
    out["elapsed_seconds"]=round(time.time()-t0,2)
    path=ROOT/"results"/("v2_quick.json" if args.quick else "v2_results.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(out,separators=(",",":")))
    print("wrote",path,"seconds",out["elapsed_seconds"],flush=True)

if __name__=="__main__":
    main()
