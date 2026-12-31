#!/usr/bin/env python3
"""Recompute Task D rates using only events to which each detector applies."""
import json, math, os, random, sys, time, warnings
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np
warnings.filterwarnings("ignore")
WORK=Path("/workspace/paper-v3-work")
sys.path.insert(0,str(WORK/"code"))
from run_v4_sysmon_tasks import load_all_sigma, norm_sysmon_tiered, AD_NAMES
from v3_transforms import sysmon_to_text
from v3_detectors import EventADSuite

def ws(k,n):
    if n==0: return None
    z=1.959963984540054; p=k/n; den=1+z*z/n
    c=(p+z*z/(2*n))/den
    h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return [round(max(0.,c-h),8),round(min(1.,c+h),8)]

def met(k,n):
    if n==0:
        return {"fp":int(k),"n":0,"fpr":None,"alerts_per_10k":None,"wilson95":None,"alerts_per_10k_ci95":None}
    ci=ws(int(k),int(n))
    return {"fp":int(k),"n":int(n),"fpr":round(k/n,8),"alerts_per_10k":round(k/n*10000,2),
            "wilson95":ci,"alerts_per_10k_ci95":[round(x*10000,2) for x in ci]}

def ls(rule):
    l=rule.logsource
    return l.category or ("service:"+str(l.service))

def applicable(logsource,r):
    ch=str(r.get("Channel","")).lower()
    eid=int(r.get("_orig_eid",r.get("EventID",-1)))
    sysmon=ch=="microsoft-windows-sysmon/operational"
    if logsource=="process_creation":
        return (sysmon and eid==1) or (ch=="security" and eid in (4688,)) or (ch=="security" and eid==1 and "_orig_eid" in r and False)
    if logsource=="process_access": return sysmon and eid==10
    if logsource=="registry_set": return sysmon and eid==13
    if logsource=="service:sysmon": return sysmon
    raise ValueError("Unknown logsource "+str(logsource))

def origin_counts(records,mask):
    return dict(sorted(Counter(
        ("Sysmon" if "sysmon" in str(r.get("Channel","")).lower() else str(r.get("Channel",""))) +
        ":" + str(r.get("_orig_eid",r.get("EventID")))
        for r,m in zip(records,mask) if m).items()))

def ad_applicable(r):
    ch=str(r.get("Channel","")).lower()
    eid=int(r.get("_orig_eid",r.get("EventID",-1)))
    if ch=="microsoft-windows-sysmon/operational":
        return str(eid) if str(eid) in ("1","10","13") else None
    if ch=="security" and eid==4688: return "4688"
    return None

def main():
    from sigma_engine import rule_matches
    sigs=load_all_sigma()
    import sigma_engine
    allrecs=[json.loads(l) for l in (WORK/"data/sysmon_100k_benign/otrf_real_benign_100k.jsonl").open()]
    out={"source":"100% REAL OTRF/Security-Datasets background (MIT, d9d40ef); no synthetic events",
         "n_total_context":len(allrecs),
         "channel_event_counts":dict(Counter(str(r.get("Channel",""))+":"+str(r.get("_orig_eid")) for r in allrecs)),
         "rule_sets":{},"tiers":{},"ad_event_types":{}}

    groups={}; masks={}
    for sn,sd in sigs.items():
        g=defaultdict(list)
        for rule in sd.rules: g[ls(rule)].append(rule)
        groups[sn]=g
        out["rule_sets"][sn]={"logsources":{}}
        union=np.zeros(len(allrecs),bool)
        for l,rules in sorted(g.items()):
            m=np.array([applicable(l,r) for r in allrecs],bool)
            masks[(sn,l)]=m; union|=m
            out["rule_sets"][sn]["logsources"][l]={"rules":len(rules),"n_applicable":int(m.sum()),"events":origin_counts(allrecs,m)}
        masks[(sn,"union")]=union
        out["rule_sets"][sn]["n_applicable_union"]=int(union.sum())

    # Full matching stream also guarantees that any previously observed match outside scope is recorded.
    for tier in ("raw","light","medium","strict"):
        t0=time.time()
        te={"sigma":{}}
        # Normalize only union of applicable events for corrected metrics.
        any_mask=np.zeros(len(allrecs),bool)
        for sn in sigs: any_mask |= masks[(sn,"union")]
        norm={int(i):norm_sysmon_tiered(allrecs[int(i)],tier) for i in np.flatnonzero(any_mask)}
        for sn,g in groups.items():
            union_hit=np.zeros(len(allrecs),np.uint8)
            per={}
            for l,rules in sorted(g.items()):
                m=masks[(sn,l)]
                cache={}
                hit_n=0
                for i in np.flatnonzero(m):
                    rec=norm[int(i)]
                    key=json.dumps({k:v for k,v in rec.items() if not k.startswith("_")},sort_keys=True,ensure_ascii=False)
                    if key not in cache:
                        h=0
                        for rule in rules:
                            try:
                                if sigma_engine.rule_matches(rule,rec):
                                    h=1; break
                            except Exception:
                                continue
                        cache[key]=h
                    hit=cache[key]; hit_n+=hit
                    union_hit[i]|=hit
                per[l]={"rules":len(rules),**met(hit_n,int(m.sum()))}
            u=met(int(union_hit.sum()),int(masks[(sn,"union")].sum()))
            te["sigma"][sn]={"union":u,"logsources":per,
                "alerts_per_10k_total_stream_context":round(int(union_hit.sum())/len(allrecs)*10000,2)}
        out["tiers"][tier]=te
        print(tier,round(time.time()-t0,1),json.dumps(te),flush=True)

    # AD: recompute over every applicable event in the 110k stream.
    # Previous AD evaluation discarded process-access events whose Image was empty.
    idx=[i for i,r in enumerate(allrecs) if ad_applicable(r)]
    neg=[json.loads(l) for l in (WORK/"data/sysmon/sysmon_benign.jsonl").open()]
    rng=random.Random(101); order=list(range(len(neg))); rng.shuffle(order)
    ntr=int(.70*len(neg))
    tr=[neg[i] for i in order[:ntr]]; va=[neg[i] for i in order[ntr:]]
    recs=[allrecs[i] for i in idx]
    types=np.array([ad_applicable(r) for r in recs])
    ad_masks={
        "all_applicable":np.ones(len(recs),bool),
        "process_creation":np.array([x in ("1","4688") for x in types]),
        "process_access":types=="10",
        "registry_set":types=="13",
    }
    out["ad_event_types"]={"union":dict(Counter(types.tolist())),
        "training":dict(Counter(("security_" if str(r.get("Channel","")).lower()=="security" else str(r.get("Channel",""))+":")+str(r.get("EventID")) for r in tr))}
    out["ad_n_applicable"]={k:int(v.sum()) for k,v in ad_masks.items()}
    for tier in ("raw","light","medium","strict"):
        t0=time.time()
        suite=EventADSuite([sysmon_to_text(norm_sysmon_tiered(x,tier)) for x in tr],
                           [sysmon_to_text(norm_sysmon_tiered(x,tier)) for x in va],seed=101,run_neural=True)
        pp,_=suite.predict([sysmon_to_text(norm_sysmon_tiered(x,tier)) for x in recs],95)
        out["tiers"][tier]["ad"]={dn:{k:met(int(pp[dn][m].sum()),int(m.sum())) for k,m in ad_masks.items()} for dn in AD_NAMES}
        print("AD",tier,round(time.time()-t0,1),json.dumps(out["tiers"][tier]["ad"]),flush=True)

    # Small paired Sysmon test set: check other reported benign FPR denominators.
    test_counts={}
    for seed in (101,202,303,404,505):
        rng=random.Random(seed); order=list(range(len(neg))); rng.shuffle(order)
        test=[neg[i] for i in order[int(.5*len(neg))+int(.15*len(neg)):]]
        cnt={}
        for category in ("process_creation","process_access","registry_set","service:sysmon"):
            n=0
            for r in test:
                ch=str(r.get("Channel","")).lower(); eid=int(r.get("EventID",-1))
                if category=="process_creation":
                    n+=int((ch=="microsoft-windows-sysmon/operational" and eid==1) or (ch=="security" and eid==1))
                elif category=="process_access": n+=int(ch=="microsoft-windows-sysmon/operational" and eid==10)
                elif category=="registry_set": n+=int(ch=="microsoft-windows-sysmon/operational" and eid==13)
                else: n+=int(ch=="microsoft-windows-sysmon/operational")
            cnt[category]=n
        test_counts[str(seed)]={"n_test":len(test),**cnt}
    out["paired_sysmon_test_denominators"]=test_counts
    (WORK/"results/v4_task_d_applicable.json").write_text(json.dumps(out,indent=2))
    print("DONE",json.dumps(out["rule_sets"]),json.dumps(out["ad_n_applicable"]),flush=True)

if __name__=="__main__": main()
