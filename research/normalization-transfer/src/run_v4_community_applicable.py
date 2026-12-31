#!/usr/bin/env python3
"""Community Sigma recall restricted to process-creation attacks (156 of 162)."""
import json,sys
from pathlib import Path
import numpy as np
W=Path('/workspace/paper-v3-work')
sys.path.insert(0,str(W/'code'))
from run_v4_sysmon_tasks import *
from sigma_engine import rule_matches

pos=[json.loads(l) for l in (W/'data/sysmon/sysmon_attacks.jsonl').open()]
orig_a=(W/'backup_v4_before_corrections/v4_sysmon_tasks.json')
S=json.loads(orig_a.read_text())
sigs=load_all_sigma()

def app(r):
 c=str(r.get('Channel','')).lower(); e=int(r.get('EventID',-1))
 return e==1 and (c=='microsoft-windows-sysmon/operational' or c=='security')
mask=np.array([app(r) for r in pos],bool)
idx=np.flatnonzero(mask)
assert len(idx)==156

def scoped(sd,records):
 # Measure unrestricted matches outside the applicable subset as well.
 p=sd.predict(records)
 return p

out={'source':'Real Windows attack events with synthetic perturbations','n_total_attacks':len(pos),'n_applicable':int(mask.sum()),
     'tiers':{},'adaptive':{},'clean_adaptive':{},'outside_scope_hits':0}
for tier in ('raw','light','medium','strict'):
 out['tiers'][tier]={}
 counts={sn:{'hits':[], 'orig':[]} for sn in ('SigmaCommunity36','SigmaCommunity77')}
 for seed in SEEDS:
  for op in ['clean']+FAMILIES:
   pert=[apply_sysmon(x,op,seed*1000+i,1.0,False) for i,x in enumerate(pos)]
   na=[norm_sysmon_tiered(x,tier) for x in pert]
   for sn in counts:
    p=scoped(sigs[sn],na)
    out['outside_scope_hits']+=int(p[~mask].sum())
    out['tiers'][tier].setdefault(f'{sn}|{op}',[]).append(float(p[mask].mean()))
 for k,v in out['tiers'][tier].items():
  out['tiers'][tier][k]={'mean':round(float(np.mean(v)),4),'std':round(float(np.std(v,ddof=1)),4)}
 print('tier',tier,flush=True)

def depth5(rec):
 o=dict(rec);cmd=o.get('CommandLine') or ''
 if not cmd:return o
 nt=[]
 for t in cmd.split(' '):
  m=re.search(r'[A-Za-z]{4,}',t)
  if m:
   j=m.start();t=t[:j]+f'%25252525{ord(t[j]):02x}'+t[j+1:]
  nt.append(t)
 o['CommandLine']=' '.join(nt);return o

def strict4(r):
 y=dict(r)
 for f in ('CommandLine','Image','ParentImage','TargetObject','TargetImage','Details'):
  if isinstance(y.get(f),str) and y[f]:
   cur=y[f][:8192]
   for _ in range(4):
    nxt=decode_percent(cur,max_passes=1)
    if nxt==cur:break
    cur=nxt
   flags=dict(FULL);flags['encoding']=False
   v=normalize(cur,flags,sep='\\')
   v=re.sub(r'(?<=\w)"(?=\w)','',v)
   y[f]=re.sub(r"(?<=\w)'(?=\w)",'',v)
 return y

def exact_w(k,n):
 z=1.959963984540054;p=k/n;den=1+z*z/n
 c=(p+z*z/(2*n))/den;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
 return [round(max(0.,c-h),6),round(min(1.,c+h),6)]

for tier in ('raw','light','medium','strict'):
 na=[norm_sysmon_tiered(x,tier) for x in pos]
 out['clean_adaptive'][tier]={sn:float(sigs[sn].predict(na)[mask].mean()) for sn in ('SigmaCommunity36','SigmaCommunity77')}

for op in S['task_a_adaptive']['adaptive']:
 pa=[depth5(x) for x in pos] if op=='adapt_depth5_pct' else [apply_adaptive(x,op,101000+i) for i,x in enumerate(pos)]
 out['adaptive'][op]={}
 for tier in ('raw','light','medium','strict'):
  na=[strict4(x) for x in pa] if op=='adapt_depth5_pct' and tier=='strict' else [norm_sysmon_tiered(x,tier) for x in pa]
  out['adaptive'][op][tier]={}
  for sn in ('SigmaCommunity36','SigmaCommunity77'):
   p=sigs[sn].predict(na);out['outside_scope_hits']+=int(p[~mask].sum())
   k=int(p[mask].sum())
   out['adaptive'][op][tier][sn]={'hits':k,'n':len(idx),'recall':round(k/len(idx),4),'wilson95':exact_w(k,len(idx))}

# Cumulative ablation, same seed and perturbations as the original run.
out['cumulative']={}
cum=dict(RAW)
pert={op:[apply_sysmon(x,op,101000+i,1.0,False) for i,x in enumerate(pos)] for op in FAMILIES}
for si,step in enumerate(['none']+STEPS):
 if step!='none':cum[step]=True
 vals=[]
 for op in FAMILIES:
  p=sigs['SigmaCommunity36'].predict([norm_sysmon(x,cum) for x in pert[op]])
  out['outside_scope_hits']+=int(p[~mask].sum())
  vals.append(1-float(p[mask].mean()))
 out['cumulative'][f'L{si}_{step}']=round(float(np.mean(vals)),4)

(W/'results/v4_community_applicable.json').write_text(json.dumps(out,indent=2))
print('outside scope hits',out['outside_scope_hits'])
for t in out['tiers']:
 print(t,{sn:round(1-float(np.mean([out['tiers'][t][f'{sn}|{op}']['mean'] for op in FAMILIES])),4) for sn in ('SigmaCommunity36','SigmaCommunity77')})
