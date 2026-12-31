#!/usr/bin/env python3
"""Patch the regenerated v4 manuscript and standalone tables after data corrections."""
import json, re, shutil
from pathlib import Path
import numpy as np

W=Path('/workspace/paper-v3-work')
R=W/'results'
def rd(n):return json.loads((R/n).read_text())
A={d:rd(f'v4_attribution_controls_{d}.json') for d in ('hdfs','bgl')}
D=rd('v4_task_d_applicable.json')
C=rd('v4_community_applicable.json')
S=rd('v4_sysmon_tasks.json')
p=W/'paper_v4/paper.tex'
tex=p.read_text()

def rep(a,b):
 global tex
 if a not in tex: raise AssertionError('Missing text: '+a)
 tex=tex.replace(a,b)

def n(x):return f'{x:,}'.replace(',','{,}')
def f3(x):return f'{x:.3f}'
def ci(x,digits=3):return '['+f'{x[0]:.{digits}f}, '+f'{x[1]:.{digits}f}'+']'
def pct(m):
 if m['share'] is None:return 'undefined'
 return f"{100*m['share']:.1f}\\% [{100*m['share_ci95'][0]:.1f}, {100*m['share_ci95'][1]:.1f}]"

def table(name,caption,label,cols,header,rows):
 return (r"\begin{table}[t]"+"\n"+r"\centering"+"\n"+r"\caption{"+caption+"}\n"+r"\label{"+label+"}\n"+
 r"\scriptsize"+"\n"+r"\setlength{\tabcolsep}{2.8pt}"+"\n"+
 r"\resizebox{\linewidth}{!}{\begin{tabular}{@{} "+cols+r"@{}}".replace('{@{} ','{@{}')+"\n"+
 r"\toprule"+"\n"+header+r" \\"+"\n"+r"\midrule"+"\n"+"\n".join(rows)+"\n"+
 r"\bottomrule"+"\n"+r"\end{tabular}}"+"\n"+r"\end{table}"+"\n")

def rt(r):return r+' \\\\' # placeholder replaced below

IN=['caret_tick','quote_case','encoding','unicode']
def end(cells):return ' & '.join(str(c) for c in cells)+r' \\'

# Additional attribution table.
arows=[]
for d in ('hdfs','bgl'):
 a=A[d]
 for dn in ('DeepLog','LogAnomaly'):
  q=a['pooled'][dn]
  clean=a['operators']['clean']['detectors'][dn]['raw']['fpr']
  raw=np.mean([a['operators'][o]['detectors'][dn]['raw']['fpr'] for o in IN])
  ar=q['nearest'];ad=q['adapted']
  ar_text=f"{ar['control_fpr']:.3f}"
  arows.append(end([d.upper(),dn,f3(clean),f3(raw),
                    f"{ar['control_fpr']:.3f}",pct(ar),f"{ad['control_fpr']:.3f}",pct(ad)]))
 if d=='hdfs':arows.append(r'\midrule')
tB=table('b',
 r"Task B: Additional attribution controls on real Loghub HDFS (24,268 benign test blocks) and BGL (3,611 benign test windows) under synthetic perturbations. Perturbed values average caret/tick, quote/case, encoding, and Unicode. Share is the fraction of excess FPR absent under each control; brackets are paired bootstrap 95\% CIs (percentage points).",
 'tab:attrcontrols','llcccccc',
 'Data & Detector & Clean & Raw & Nearest & Nearest share (CI) & Adapted & Adapted share (CI)',arows)

prows=[]
for d in ('hdfs','bgl'):
 a=A[d]
 for kind,label in [('word','Word tokens'),('char','Character 1--3-grams')]:
  e=a['operators'];m=e['clean']['parser_free'][kind]['fpr']
  q=a['pooled']['DeepLog']['parser_free_'+kind]
  h=a['pooled']['DeepLog']['heldout_concat']['parser_free_'+kind]
  prows.append(end([d.upper(),label,f"{m['fpr']:.3f} {ci(m['wilson95'])}",
                    f"{q['control_fpr']:.3f} {ci(q['control_fpr_boot95'])}",pct(q),
                    f"{h['control_fpr']:.3f}"]))
 ar=a['pooled']['DeepLog']['heldout_concat']
 prows.append(end([d.upper(),r'Held-out: Drain DeepLog',f3(a['operators']['clean']['detectors']['DeepLog']['raw']['fpr']),
                  f3(a['operators']['heldout_concat']['detectors']['DeepLog']['raw']['fpr'])+' (raw)',
                  'nearest '+pct(ar['nearest']),f3(ar['adapted']['control_fpr'])+' (adapted)']))
 if d=='hdfs':prows.append(r'\midrule')
tP=table('p',
 r"Task B: Parser-free controls and held-out concatenation on real Loghub data with synthetic perturbations. For parser-free rows, perturbed FPR averages four in-design operators; the share compares excess FPR with Drain-based DeepLog and may be negative. The last column gives held-out FPR. Brackets are 95\% CIs (Wilson for clean FPR; bootstrap otherwise).",
 'tab:parserfree','llcccc','Data & Detector & Clean FPR (CI) & Perturbed FPR (CI) & Excess-FPR reduction (CI) & Held-out FPR',prows)

# Abstract
rep("Controlled oracle-template experiments prove that 100\\% of the session-AD false-positive surge originates in parser template fragmentation rather than downstream model representation shift, while an inference-only vs.\\ retrain contrast reveals that deploying normalization at inference without retraining Drain and AD causes catastrophic clean FPR (1.000 on HDFS).",
 "Retraining on unnormalized perturbed Drain templates substantially reduces false positives, consistent with parser fragmentation as the dominant mechanism within the Drain-based pipeline; nearest-template mapping reduces fewer false positives, particularly on HDFS. Detectors that operate directly on raw words or character n-grams also show false positives under perturbation, so this attribution remains conditional on the representation. The inference-only vs.\\ retrain contrast shows that deploying normalization at inference without retraining Drain and AD raises clean HDFS DeepLog FPR to 1.000.")
rep("maps the exact operational trade-off","measures the operational trade-off")
rep("and AD FPR to clean levels (0/110,000 community-Sigma FPs on real background)",
    "and \\texttt{XuPCA} perturbed FPR from 0.110 to 0.045 (0/447 community-Sigma FPs among applicable real process-creation events)")

rep("We show that this premise breaks down in a coupled, asymmetric way.","In our experiments, this premise breaks down in a coupled, asymmetric way.")
rep("to eliminate cherry-picking.","for transparency about rule selection.")
rep("Through online Drain template-explosion counts, frozen out-of-vocabulary (OOV) measurements, an oracle-template control, and an inference-only vs.\\ retrain-with-normalization contrast on HDFS and BGL, we isolate the cause of the AD FP flood. We prove that 100\\% of the session-AD surge stems from Drain template fragmentation, and we uncover an operational pitfall:",
    "Through online Drain template counts, frozen out-of-vocabulary (OOV) measurements, template-similarity and perturbed-template retraining controls, parser-free detectors, and an inference-only vs.\\ retrain-with-normalization contrast on HDFS and BGL, we examine the AD FP increase. The results are consistent with parser fragmentation as the dominant mechanism in the Drain-based pipeline, with residual confounding discussed in Sect.~\\ref{sec:eval}. We also observe an operational pitfall:")
rep("mapping exactly which attacks are suppressed and which bypass Strict normalization.","recording which tested attacks are suppressed and which bypass Strict normalization.")
rep("run cumulative and leave-one-out ablations showing that the same operators reduce Sigma FN and AD FP",
    "run cumulative ablations in which several operators reduce both Sigma FN and AD FP")
rep("We report Bootstrap ($B=1{,}000$) and Wilson 95\\% confidence intervals~\\cite{wilson1927probable,efron1979bootstrap} across five fixed random seeds (101, 202, 303, 404, 505).",
    "We use Wilson 95\\% confidence intervals and paired bootstrap intervals ($B=1{,}000$)~\\cite{wilson1927probable,efron1979bootstrap}. The baseline tier evaluation uses five fixed random seeds (101, 202, 303, 404, 505); the Task~B attribution and Task~D experiments use seed 101.")
rep("every dataset split is strictly chronological or disjoint,","train, validation, and test splits are disjoint (BGL testing uses the later chronological portion),")

rep("(including 8,651 Sysmon Event IDs 1, 10, and 13) harvested across 14 distinct OTRF captures (capped at 8,000 events per capture to prevent single-host dominance), strictly excluding known attack binaries and containing zero synthetic events.",
    "harvested across 14 distinct OTRF captures (capped at 8,000 events per capture), filtered to remove records matching known attack indicators and containing no synthetic events. Of these, 447 are process-creation events and 29,074 belong to the event types used to train the Windows AD models (Table~\\ref{tab:taskd}).")
rep("For unsupervised AD, we run five baselines over Drain~\\cite{he2017drain} templates:",
    "Sigma rates use the events applicable to each rule set's logsource for the Windows background and for community-rule attack recall; community rules (all process\\_creation) apply to 156 of the 162 attacks. Default and hardened rule sets cover the event types of all 162 attacks. For unsupervised AD, we run five baselines over Drain~\\cite{he2017drain} templates:")

# Main numerical inconsistencies and community denominators
FAMS=['caret_tick','quote_case','path','switch_ws','encoding','unicode']
def avg(t,sn):return float(np.mean([S['task_c_tiers']['tiers'][t][f'{sn}|{op}']['mean'] for op in FAMS]))
def cl(t,sn):return S['task_c_tiers']['tiers'][t][f'{sn}|clean']['mean']
start=tex.index('\\texttt{SigmaHardened} from 0.469 to')
stop=tex.index(' On BGL and HDFS, character-level',start)
new=(f"\\texttt{{SigmaHardened}} from {cl('raw','SigmaHardened'):.3f} to {avg('raw','SigmaHardened'):.3f}, "
     f"\\texttt{{SigmaCommunity-36}} from {cl('raw','SigmaCommunity36'):.3f} to {avg('raw','SigmaCommunity36'):.3f}, "
     f"and \\texttt{{SigmaCommunity-77}} from {cl('raw','SigmaCommunity77'):.3f} to {avg('raw','SigmaCommunity77'):.3f}. "
     f"On the paired benign Sysmon test split (494 events per seed, across process and registry event types), those perturbations raise "
     f"\\texttt{{XuPCA}} benign FPR ({cl('raw','XuPCA_fpr'):.3f} to {avg('raw','XuPCA_fpr'):.3f}) and "
     f"\\texttt{{DeepLog}} FPR from {cl('raw','DeepLog_fpr'):.3f} to {avg('raw','DeepLog_fpr'):.3f}.")
tex=tex[:start]+new+tex[stop:]
rep("character-level perturbations fragment Drain templates completely:","character-level perturbations fragment many Drain templates:")
rep(f"Upstream normalization restores \\texttt{{SigmaHardened}} recall to 0.463, \\texttt{{SigmaCommunity-36}} to 0.117, \\texttt{{SigmaCommunity-77}} to 0.173, and returns BGL/HDFS AD FPR to exact clean baselines",
    f"Upstream normalization restores \\texttt{{SigmaHardened}} recall to {avg('strict','SigmaHardened'):.3f}, \\texttt{{SigmaCommunity-36}} to {avg('strict','SigmaCommunity36'):.3f}, \\texttt{{SigmaCommunity-77}} to {avg('strict','SigmaCommunity77'):.3f}, and returns the measured BGL/HDFS AD FPR to the corresponding clean baselines")
rep("Five adaptive operators bypass Strict cleanly:","Five adaptive operators continue to bypass Strict:")
rep("These results establish a clear boundary: stateless text normalization closes syntactic surface evasion but cannot replace shell AST deobfuscation or payload decoding.",
    "These tests indicate a boundary for the operators evaluated here: stateless text normalization reduces several syntactic evasions but does not replace shell AST deobfuscation or payload decoding.")

# Task B text
bs=tex.index('\\subsection{Task B:')
be=tex.index('\\begin{table}[t]',bs)
btext=r"""\subsection{Task B: Attribution --- Parser vs.\ Model Representation}
We examine whether the AD false-positive increase is associated with Drain template fragmentation or with the downstream model's response on HDFS (50,000 blocks) and BGL (12,500 windows). Table~\ref{tab:attribution} and Figure~\ref{fig:retrain} report online Drain new-template counts, frozen OOV rates, and the inference-only versus retraining contrast. Tables~\ref{tab:attrcontrols} and~\ref{tab:parserfree} add controls that do not restore clean test templates.

Under online Drain parsing on 2,000 test sessions, perturbations increase new templates from 0 to 14--42 on HDFS (16 base templates) and from 1 to 35--69 on BGL (54 base templates). Normalization reduces new templates to 0 (HDFS) and 1 (BGL) for these in-design operators; the held-out concatenation counts remain 10 (HDFS) and 33 (BGL). As a sanity check, supplying clean oracle template IDs returns the clean FPR. Because this removes the perturbation by construction, we do not use that check to estimate attribution.

We add three controls using seed 101. (i)~\emph{Nearest-template mapping} retains the original Drain output for recognized lines and maps each unknown perturbed line to the training template with the highest character 1--3-gram cosine similarity; the downstream models keep their original weights and thresholds. The mapping neither decodes the input nor uses the clean counterpart. Comparing the resulting IDs with clean IDs only after prediction gives agreement of """ 

ag={d:[A[d]['operators'][o]['mapping_agreement_with_clean_ids'] for o in IN] for d in A}
btext+=f"{min(ag['hdfs']):.3f}--{max(ag['hdfs']):.3f} on HDFS and {min(ag['bgl']):.3f}--{max(ag['bgl']):.3f} on BGL for the four in-design operators. "
btext+=r"""(ii)~\emph{Adapted-model retraining} keeps the original Drain templates fixed and adds templates learned from unnormalized perturbed training logs, then retrains the detectors on those logs and calibrates them on perturbed validation logs. (iii)~\emph{Parser-free detection} applies a 20-component truncated-SVD reconstruction detector directly to hashed raw whitespace tokens or raw character 1--3-grams, without Drain.

For each control we compute the share $1-(FPR_{c,pert}-FPR_{c,clean})/(FPR_{raw,pert}-FPR_{raw,clean})$, leaving it undefined when the raw increase is at most 0.01. For adapted retraining, we use the original model's clean FPR as $FPR_{c,clean}$, because the adapted models were trained and evaluated under perturbation. """
h=A['hdfs']['operators']
btext+=rf"On HDFS, nearest mapping leaves DeepLog FPR at {h['quote_case']['detectors']['DeepLog']['nearest']['fpr']:.3f} under quote/case changes (Wilson 95\% CI {ci(h['quote_case']['detectors']['DeepLog']['nearest']['wilson95'])}) and {h['encoding']['detectors']['DeepLog']['nearest']['fpr']:.3f} under encoding (CI {ci(h['encoding']['detectors']['DeepLog']['nearest']['wilson95'])}), where fewer lines are mapped to their clean template IDs. "
btext+=f"Across the four in-design operators, nearest mapping gives DeepLog shares of {pct(A['hdfs']['pooled']['DeepLog']['nearest'])} on HDFS and {pct(A['bgl']['pooled']['DeepLog']['nearest'])} on BGL; adapted retraining gives {pct(A['hdfs']['pooled']['DeepLog']['adapted'])} and {pct(A['bgl']['pooled']['DeepLog']['adapted'])}, respectively. "
btext+=r"""The adapted-retraining results are consistent with parser fragmentation as the dominant mechanism within the Drain-based pipeline, although nearest mapping leaves substantially more false positives on HDFS. The parser-free results in Table~\ref{tab:parserfree} show that false positives remain nearly as frequent without Drain.

A confound remains: the perturbation changes the input text before either parser or model sees it, and the interventions above can change both the template assignments and the feature distribution seen by the model. Adapted retraining and nearest mapping therefore do not separate every parser effect from every representation effect. The parser-free detectors also differ from the Drain-based models in architecture and clean operating point. Bootstrap intervals resample test sessions and do not capture variation across training seeds. We interpret the shares as control-specific estimates rather than an additive decomposition of causal effects.

Finally, the inference-only vs.\ retrain contrast shows a deployment problem. Deploying normalization only at inference time against a Drain parser and AD models trained on raw logs mismatches case-sensitive and path-sensitive Drain clusters: on HDFS, even \emph{clean} logs hit 0.976 OOV and 1.000 FPR across \texttt{XuPCA}, \texttt{DeepLog}, and \texttt{LogAnomaly}; on BGL, clean \texttt{DeepLog} FPR rises from 0.061 to 0.151. Retraining Drain and the AD models on normalized training logs returns the in-design measurements to their clean values (0.000 OOV and 0.028 \texttt{DeepLog} FPR on HDFS; 0.003 OOV and 0.061 FPR on BGL).

"""
tex=tex[:bs]+btext+tex[be:]
rep("Task B: Causal attribution of AD false positives","Task B: Drain changes and normalization timing for AD false positives")
rep("Oracle template IDs hold FPR identically at the Clean Raw row (0.028 HDFS / 0.061 BGL DeepLog). Inference-only normalization without retraining causes catastrophic OOV/FPR on HDFS (1.000).",
    "The oracle sanity check returns Clean Raw FPR by construction. Additional non-oracle controls appear in Tables~\\ref{tab:attrcontrols} and~\\ref{tab:parserfree}.")
rep("Inference-only normalization causes 100\\% clean FPR on HDFS due to parser-vocabulary mismatch.",
    "With inference-only normalization, DeepLog flags all 24,268 clean HDFS test blocks, consistent with a mismatch between test normalization and the training vocabulary.")
insert=tex.index('\\subsection{Task C:')
tex=tex[:insert]+tB+'\n'+tP+'\n'+tex[insert:]

# Task C
rep("\\texttt{SigmaCommunity-36} FNR from 0.963 to 0.883, \\texttt{SigmaCommunity-77} FNR from 0.912 to 0.827",
    f"\\texttt{{SigmaCommunity-36}} FNR (156 applicable attacks) from {1-avg('raw','SigmaCommunity36'):.3f} to {1-avg('strict','SigmaCommunity36'):.3f}, \\texttt{{SigmaCommunity-77}} FNR from {1-avg('raw','SigmaCommunity77'):.3f} to {1-avg('strict','SigmaCommunity77'):.3f}")
rep("without inflating clean FPR (0.043 to 0.044)","while clean FPR changes from 0.043 to 0.044")
rep("Light alone moves \\texttt{XuPCA} perturbed FPR down to 0.087 but does not reduce Sigma FNR (0.785) because",
    "Light alone moves \\texttt{XuPCA} perturbed FPR down to 0.087 but does not reduce Sigma FNR (0.785), likely because")
rep("Figure~\\ref{fig:cumul} confirms via cumulative step-by-step ablation that the same operators reduce both Sigma FN and AD FP:",
    "Figure~\\ref{fig:cumul} shows in a cumulative step-by-step ablation that several of the same operators reduce both Sigma FN and AD FP:")
rep("drives both \\texttt{SigmaDefault}","accompanies decreases in both \\texttt{SigmaDefault}")
rep("down in lockstep,","together,")
rep("with switch/whitespace cleanup providing the final drop","with switch/whitespace cleanup followed by a further drop")
rep("\\texttt{SigmaDefault} FNR (0.770$\\to$0.576) and \\texttt{XuPCA} FPR (0.169$\\to$0.077)",
    "\\texttt{SigmaDefault} FNR (0.770$\\to$0.576) and \\texttt{XuPCA} FPR (0.169$\\to$0.077)")
rep("On BGL, pairing Strict with a lightweight structural-delta side channel",
    "On the 600 BGL windows used for this signal-loss test, pairing Strict with a lightweight structural-delta side channel")
rep("Tighter tiers cut Sigma FNR and AD FPR monotonically while erasing 79--89\\% of obfuscation-only AD signal.",
    "From Light to Strict, Sigma FNR decreases; Strict reduces recall on the synthetic obfuscation-only cases by 79--89\\% for the three detectors shown. Sigma default uses 162 attacks; C36 and C77 use 156 applicable attacks.")
rep("Tighter normalization cuts Sigma FNR and perturbed AD FPR monotonically while erasing obfuscation-only AD recall.",
    "Real Sysmon data with synthetic perturbations. From Light to Strict, Sigma FNR and obfuscation-only AD recall decrease.")
rep("Task C: Cumulative pipeline ablation on Sysmon (seed 101). The same normalization operators drive down Sigma FNR and unsupervised AD FPR in lockstep.",
    "Task C: Cumulative pipeline ablation on real Sysmon data with synthetic perturbations (seed 101). Community-36 FNR uses 156 applicable attacks.")

# Task D tables
def short(m):
 return f"{n(m['fp'])}/{n(m['n'])}"
def drow(sn,label,l,lname):
 x=D['tiers']['raw']['sigma'][sn]
 m=x['union'] if l=='union' else x['logsources'][l]
 nr=sum(v['rules'] for v in x['logsources'].values()) if l=='union' else m['rules']
 strict=D['tiers']['strict']['sigma'][sn]
 sm=strict['union'] if l=='union' else strict['logsources'][l]
 return end([label,lname,nr,n(m['n']),m['fp'],sm['fp'],f"{m['fpr']:.6f}",ci(m['wilson95'],6),f"{m['alerts_per_10k']:.2f}"])
same=all(
 D['tiers'][t]['sigma'][sn]['union']['fp']==D['tiers']['raw']['sigma'][sn]['union']['fp']
 and all(D['tiers'][t]['sigma'][sn]['logsources'][l]['fp']==m['fp'] for l,m in D['tiers']['raw']['sigma'][sn]['logsources'].items())
 for t in D['tiers'] for sn in D['tiers'][t]['sigma'])
drows=[
 drow('SigmaCommunity36','C36','process_creation','process\\_creation'),
 drow('SigmaCommunity77','C77','process_creation','process\\_creation')]
for l,ln in [('process_creation','process\\_creation'),('process_access','process\\_access'),('registry_set','registry\\_set'),('service:sysmon','service: Sysmon'),('union','Union')]:
 drows.append(drow('SigmaDefault','Default',l,ln))
drows.append(drow('SigmaHardened','Hardened','union','Union'))
tD=table('d',
 "Task D: Sigma FPR on real OTRF background events only, restricted to each rule set's logsource (commit \\texttt{d9d40ef}, MIT). The collected stream contains 110,000 events in total, reported as context. "+
 ("Counts were identical across Raw, Light, Medium, and Strict; rates and Wilson intervals are shown for Raw. " if same else "Rates and Wilson intervals are shown for Raw; other tiers are in the released data. ")+
 "Hardened per-logsource results are in the released data.",
 'tab:taskd','llrrrrccc','Rule set & Logsource & Rules & $N_{\\rm applicable}$ & FP Raw & FP Strict & FPR & Wilson 95\\% CI & Alerts/10k',drows)

def am(t,dn,k): 
 m=D['tiers'][t]['ad'][dn][k]
 return f"{m['fpr']:.4f}/{m['alerts_per_10k']:.1f}"
adrows=[]
for t,tl in [('raw','Raw'),('light','Light'),('medium','Medium'),('strict','Strict')]:
 adrows.append(end([tl]+[am(t,dn,k) for dn in ('XuPCA','DeepLog') for k in ('process_creation','registry_set','all_applicable')]))
hc=" & ".join([f"\\multicolumn{{3}}{{c}}{{{dn}: FPR/Alerts per 10k}}" for dn in ('XuPCA','DeepLog')])
header=" & "+hc+r" \\"+"\n"+r"\cmidrule(lr){2-4}\cmidrule(lr){5-7}"+"\n"+"Tier & Create & Registry & All & Create & Registry & All"
tAD=table('ad',
 f"Task D: AD rates on real OTRF events of the types used in training: Create = {n(D['ad_n_applicable']['process_creation'])} process-creation events; Registry = {n(D['ad_n_applicable']['registry_set'])} registry-set events; All = {n(D['ad_n_applicable']['all_applicable'])}, including {n(D['ad_n_applicable']['process_access'])} process-access events. ",
 'tab:taskdad','lcccccc',header,adrows)

ds=tex.index('\\subsection{Task D:');de=tex.index('\\subsection{Task E:')
c0=D['tiers']['raw']['sigma']['SigmaCommunity36']['union']
dc=D['tiers']['raw']['sigma']['SigmaDefault']['logsources']['process_creation']
du=D['tiers']['raw']['sigma']['SigmaDefault']['union']
def aw(t,dn,k):
 m=D['tiers'][t]['ad'][dn][k]
 return f"{m['fp']}/{n(m['n'])} (FPR {m['fpr']:.4f}, 95\\% CI {ci(m['wilson95'],4)}, {m['alerts_per_10k']:.1f} alerts/10k)"

dtext=r"""\subsection{Task D: Large-Scale Real Benign Background by Applicable Event Type}
"""
dtext+=f"""The real background stream contains 110,000 events from 14 OTRF captures and no synthetic events. We use this total only as context. Sigma process-creation rules apply to Sysmon EID 1 and Security EID 4688; this stream contains 447 such events (218 Sysmon and 229 Security). Process-access rules apply to 20,423 Sysmon EID 10 events, registry-set rules to 8,204 Sysmon EID 13 events, and the two default and hardened rules with \\texttt{{service: sysmon}} to the 65,486 events in the Sysmon channel. Those last two rules additionally constrain matching to EIDs 1 and 13. The default and hardened union contains 65,715 applicable events.

Table~\\ref{{tab:taskd}} reports each denominator separately. Both blind community sets give {c0['fp']}/447 false positives in every tier (0.00 alerts/10k, Wilson 95\\% CI {ci(c0['wilson95'],6)}). Default and hardened process-creation rules each give {dc['fp']}/447 (FPR {dc['fpr']:.6f}, {dc['alerts_per_10k']:.2f} alerts/10k, CI {ci(dc['wilson95'],6)}), plus one registry-set alert, for {du['fp']}/{n(du['n'])} over their union. With only 447 process-creation events, these data do not resolve community-rule FPR at $10^{{-4}}$.

"""
xz=[D['tiers'][t]['ad'][dn]['process_access']['fp'] for t in D['tiers'] for dn in ('XuPCA','DeepLog')]
dtext+=f"""The Windows AD models were trained on process-creation, process-access, and registry-set events. We therefore evaluate them on all {n(D['ad_n_applicable']['all_applicable'])} events of those types and report event types separately (Table~\\ref{{tab:taskdad}}). From Raw to Strict, \\texttt{{XuPCA}} on process creation changes from {aw('raw','XuPCA','process_creation')} to {aw('strict','XuPCA','process_creation')}; \\texttt{{DeepLog}} changes from {aw('raw','DeepLog','process_creation')} to {aw('strict','DeepLog','process_creation')}. """
if sum(xz)==0:
 dtext+=f"""Neither detector alerted on the {n(D['ad_n_applicable']['process_access'])} process-access events in any tier; the retained records for these events lack Image, CommandLine, and TargetObject fields, which lowers the pooled AD rates. """
dtext+="\n\n"+tD+"\n"+tAD+"\n"
tex=tex[:ds]+dtext+tex[de:]

ac=C['clean_adaptive']['strict']
rep("Clean Strict recall: SigmaDefault 0.414, SigmaCommunity-36 0.117, SigmaCommunity-77 0.173.",
    f"Clean Strict recall: SigmaDefault {S['task_a_adaptive']['clean']['strict']['SigmaDefault']:.3f}, SigmaCommunity-36 {ac['SigmaCommunity36']:.3f}, SigmaCommunity-77 {ac['SigmaCommunity77']:.3f}.")

rep(r"\textbf{Causal Attribution: Parser Fragmentation vs.\ Model Representation.}",r"\textbf{Attribution: Parser Fragmentation vs.\ Model Representation.}")

# Task E
rep("\\textbf{Pure-String-Literal rules fail completely under syntax perturbations but recover 100\\%.}",
    "\\textbf{Pure-String-Literal rules have high bypass rates under most tested perturbations and recover under Strict.}")
rep("and achieve 1.000 recovery under Strict normalization.","and, conditional on being bypassed, have 1.000 recovery under Strict normalization.")
rep("Multi-field/parameter-combo rules that anchor on \\texttt{Image} or \\texttt{OriginalFileName} alongside \\texttt{CommandLine} suffered 0\\% bypass under command-line-only perturbations,",
    "Multi-field/parameter-combo rules, with three clean detections in each blind set, had 0\\% observed bypass under command-line-only perturbations,")
rep("\\emph{Transferable Sigma rule-engineering recommendations:} (i)~anchor detection logic on immutable process metadata",
    "\\emph{Transferable Sigma rule-engineering recommendations:} (i)~combine command-line matching with process metadata")
rep("and keep 500-level path traversal strictly linear (0.53~ms).","and process the tested 500-level path traversal payload in 0.53~ms.")

rep("We use them strictly to isolate parser-vs.-model mechanics on large-scale benchmark corpora",
    "We use them to examine parser and model behavior on large-scale benchmark corpora")
rep("\\paragraph{Residual Adaptive Bypasses and Signal Loss.} As Task~A and Task~C demonstrate honestly,",
 r"""\paragraph{Applicable-Event Coverage.} Filtering the public attack captures for known indicators does not guarantee that every retained background event is benign. Events from the same capture may also be correlated, whereas Wilson intervals assume independent events. The 447 process-creation events in the large background stream are too few to estimate $10^{-4}$ false-positive rates for community rules.

\paragraph{Residual Adaptive Bypasses and Signal Loss.} As Task~A and Task~C show,""")
rep("Shared syntactic perturbations simultaneously blind signature rules and flood unsupervised AD pipelines, with 100\\% of the session-AD surge attributable to Drain template fragmentation.",
    "The tested syntactic perturbations increase signature-rule false negatives and, for several unsupervised detectors, false positives. Within the Drain-based pipeline, the attribution controls are consistent with parser fragmentation as the dominant mechanism; residual confounding between parsing and representation remains.")
rep("Controlled upstream normalization suppresses both failure modes at microsecond cost and zero added community-Sigma false positives over 110,000 real benign events,",
    "Controlled upstream normalization reduces both failure modes at microsecond cost, with no observed community-Sigma false positives among the 447 applicable process-creation events in the 110,000-event real background stream,")

# Source and denominator labels on existing tables.
def edit_table(label,fn):
 global tex
 pattern=re.compile(r'\\begin\{table\}.*?\\end\{table\}',re.S)
 found=False
 def sub(m):
  nonlocal found
  s=m.group(0)
  if '\\label{'+label+'}' in s:
   found=True;return fn(s)
  return s
 tex=pattern.sub(sub,tex)
 if not found:raise AssertionError(label)

def addcap(s,extra):
 i=s.index(r'\label{')
 j=s.rfind('}',0,i)
 return s[:j]+' '+extra+s[j:]

edit_table('tab:main',lambda s:addcap(s.replace('{@{}llllccc@{}}','{@{}lllccc@{}}'),
 r"Default and hardened recall use 162 attacks; community recall uses 156 applicable process-creation attacks. Sysmon AD FPR uses 494 paired benign test events per seed. HDFS/BGL rows use seed 101."))
edit_table('tab:adaptive',lambda s:addcap(s,r"Community columns use 156 applicable attacks."))
edit_table('tab:taxonomy',lambda s:addcap(s,r"Bypass is conditional on clean detections; recovery is conditional on bypassed detections. All community rules apply to the 156 process-creation attacks."))


rep("For each control we compute the share $1-(FPR_{c,pert}-FPR_{c,clean})/(FPR_{raw,pert}-FPR_{raw,clean})$, leaving it undefined when the raw increase is at most 0.01.","For each control we compute the following share:\n\\[\\text{share}=\\frac{(FPR_{raw,pert}-FPR_{raw,clean})-(FPR_{c,pert}-FPR_{c,clean})}{FPR_{raw,pert}-FPR_{raw,clean}}.\\]\nThe share is undefined when the raw increase is at most 0.01.")
rep("under encoding (CI [1.000, 1.000])","under encoding (CI [0.99984, 1.00000])")
rep("quote/case normalization accompanies decreases in both","quote/case normalization is accompanied by decreases in both")
rep("6-family mean on 162 real Sysmon attacks, 5 seeds","6-family mean on applicable real Sysmon attacks, 5 seeds")
rep("measurement, causal-attribution, and boundary-characterization study","measurement, attribution, and boundary-characterization study")
rep("50,000 complete block sessions preserving exact natural anomaly prevalence","50,000 complete block sessions")
rep("Light preserves virtually all AD signal","Light does not reduce")
rep("on 162 real Sysmon attacks under the 6 in-design synthetic perturbation families.","drawn from 162 real Sysmon attacks under the 6 in-design synthetic perturbation families.")
tex=tex.replace("50,000 complete block sessions (20,000 train","50,000 complete block sessions (20,000 train")
rep(r"Light does not reduce (\texttt{XuPCA} recall 0.467 vs.\ 0.457 Raw)",r"\texttt{XuPCA} recall does not decrease under Light (0.467 vs.\ 0.457 Raw)")
if "Light does not reduce" in tex: raise AssertionError("signal wording")
p.write_text(tex)
# Synchronize standalone tables.
names={'tab:main':'tab1_main.tex','tab:adaptive':'tab2_adaptive.tex','tab:attribution':'tab3_attribution.tex',
 'tab:tiers':'tab4_tiers.tex','tab:taskd':'tab5_taskd_110k.tex','tab:taxonomy':'tab6_taxonomy.tex','tab:perf':'tab7_perf_dos.tex',
 'tab:attrcontrols':'tab8_attribution_controls.tex','tab:parserfree':'tab9_parser_free.tex','tab:taskdad':'tab10_taskd_ad.tex'}
for m in re.finditer(r'\\begin\{table\}.*?\\end\{table\}',tex,re.S):
 lab=re.search(r'\\label\{([^}]+)\}',m.group(0)).group(1)
 if lab in names:(W/'tables_v4'/names[lab]).write_text(m.group(0)+'\n')
print('Patched manuscript and standalone tables')
