#!/usr/bin/env python3
"""Apply reviewer corrections to v4 result files, summaries, tables, and manuscript."""
import copy, csv, json, re, shutil
from pathlib import Path
import numpy as np
import openpyxl

W=Path('/workspace/paper-v3-work')
B=W/'backup_v4_before_corrections'
R=W/'results'
def rd(p): return json.loads(Path(p).read_text())
def wr(p,x): Path(p).write_text(json.dumps(x,indent=2))

vs=rd(B/'v4_sysmon_tasks.json')
vb=rd(B/'v4_task_b_attribution.json')
va=rd(B/'v4_results.json')
D=rd(R/'v4_task_d_applicable.json')
C=rd(R/'v4_community_applicable.json')
A={d:rd(R/f'v4_attribution_controls_{d}.json') for d in ('hdfs','bgl')}
assert C['outside_scope_hits']==0

for t,vals in C['tiers'].items():
    vs['task_c_tiers']['tiers'][t].update(vals)
for op,tiers in C['adaptive'].items():
    for t,vals in tiers.items():
        vs['task_a_adaptive']['adaptive'][op]['tiers'][t].update(vals)
for t,vals in C['clean_adaptive'].items():
    vs['task_a_adaptive']['clean'][t].update(vals)
for k,v in C['cumulative'].items():
    vs['task_c_tiers']['cumulative'][k]['SigmaCommunity36_6fam_fnr']=v
vs['community_denominators']={'n_total_attacks':162,'n_applicable':156,'logsource':'process_creation (Sysmon 1 / Security 4688)'}

oldD=copy.deepcopy(vs['task_d_100k_benign'])
newD={k:copy.deepcopy(v) for k,v in D.items() if k!='tiers'}
newD['tiers']={}
for t in D['tiers']:
    newD['tiers'][t]={
        'sigma_applicable':D['tiers'][t]['sigma'],
        'ad_applicable':D['tiers'][t]['ad'],
    }
for t in newD['tiers']:
    for sn in newD['tiers'][t]['sigma_applicable']:
        newD['tiers'][t]['sigma_applicable'][sn].pop('previous_unrestricted',None)
# Retain only the original count as context, not the diluted FPRs.
newD['n_total_context']=110000
vs['task_d_100k_benign']=newD

oracle_note=("Sanity check only: supplying clean template IDs removes the perturbation by construction. "
             "The zero difference does not quantify the share attributable to parser fragmentation.")
for d in ('hdfs','bgl'):
    vb[d]['oracle_template_control']['note']=oracle_note
    vb[d]['additional_attribution_controls']=A[d]

for k,v in [('task_a_adaptive','task_a_adaptive'),('task_c_tiers','task_c_tiers'),('task_d_100k_benign','task_d_100k_benign')]:
    va[k]=vs[v]
va['task_b_attribution']=vb
va['meta']['revision']='v4 reviewer corrections: attribution controls and applicable-event denominators'
va['meta']['locked_baselines'].pop('real_benign_sysmon_1_10_13',None)
va['meta']['locked_baselines']['real_benign_process_creation']=447
va['meta']['locked_baselines']['real_benign_ad_applicable']=D['ad_n_applicable']['all_applicable']
wr(R/'v4_sysmon_tasks.json',vs);wr(R/'v4_task_b_attribution.json',vb);wr(R/'v4_results.json',va)

FAMS=['caret_tick','quote_case','path','switch_ws','encoding','unicode']
TIERS=['raw','light','medium','strict']
SRC_D='Real OTRF/Security-Datasets background; no synthetic events'
def src_b(d): return f'Real Loghub {d.upper()} with synthetic perturbations'

wb=openpyxl.load_workbook(B/'v4_summary.xlsx')
rows=list(csv.DictReader((B/'v4_summary.csv').open()))

def addcsv(task,item,source,metric,value,note=''):
    rows.append({'task':task,'item':item,'source':source,'metric':metric,'value':'' if value is None else value,
                 'note':json.dumps(note) if isinstance(note,(dict,list)) else note})

ws=wb['TaskA_Adaptive']
for j,op in enumerate(vs['task_a_adaptive']['adaptive'],2):
    t=vs['task_a_adaptive']['adaptive'][op]['tiers']
    for col,tier,sn in [(7,'raw','SigmaCommunity36'),(8,'strict','SigmaCommunity36'),(9,'raw','SigmaCommunity77'),(10,'strict','SigmaCommunity77')]:
        ws.cell(j,col).value=t[tier][sn]['recall']
ws.cell(1,14).value='Community_N_applicable_process_creation'
ws.cell(1,15).value='Default_Hardened_N_attacks'
for j in range(2,ws.max_row+1):
    ws.cell(j,14).value=156;ws.cell(j,15).value=162

ws=wb['TaskC_TiersSignalLoss']
for j,t in enumerate(TIERS,2):
    for col,sn in [(3,'SigmaCommunity36'),(4,'SigmaCommunity77')]:
        fn=round(1-float(np.mean([C['tiers'][t][f'{sn}|{op}']['mean'] for op in FAMS])),4)
        ws.cell(j,col).value=fn
        addcsv('C_tiers_corrected',t,'Real Sysmon attacks + synthetic perturbations',sn+'_6fam_FNR',fn,{'n_applicable':156})
ws.cell(1,12).value='Community_N_applicable'
for j in range(2,ws.max_row+1):ws.cell(j,12).value=156

wb.remove(wb['TaskD_110kRealBenign'])
wd=wb.create_sheet('TaskD_Applicable',3)
wd.append(['Tier','Detector','Logsource_or_event_type','RuleCount','DataSource','FP','N_applicable','CleanFPR','Alerts_per_10k_applicable','Wilson95_Lo','Wilson95_Hi','Alerts10k_CI_Lo','Alerts10k_CI_Hi','N_total_context'])
def addd(t,det,l,nr,m):
    ci=m['wilson95'] or [None,None];ac=m['alerts_per_10k_ci95'] or [None,None]
    wd.append([t,det,l,nr,SRC_D,m['fp'],m['n'],m['fpr'],m['alerts_per_10k'],ci[0],ci[1],ac[0],ac[1],110000])
    addcsv('D_applicable',f'{t}|{det}|{l}',SRC_D,'clean_FPR',m['fpr'],{'fp':m['fp'],'n_applicable':m['n'],'alerts_per_10k':m['alerts_per_10k'],'wilson95':ci,'n_total_context':110000})
for t in TIERS:
    for sn,x in D['tiers'][t]['sigma'].items():
        for l,m in x['logsources'].items():addd(t,sn,l,m['rules'],m)
        addd(t,sn,'union',sum(m['rules'] for m in x['logsources'].values()),x['union'])
    for dn,x in D['tiers'][t]['ad'].items():
        for l,m in x.items():addd(t,dn,l,'',m)

wc=wb.create_sheet('TaskB_AttributionControls',2)
wc.append(['Dataset','Detector','Operator','Control','DataSource','ControlFPR','ControlFP','N','Wilson95_Lo','Wilson95_Hi','Bootstrap95_Lo','Bootstrap95_Hi','ExcessFPR_RemovedShare','Share95_Lo','Share95_Hi','MappingAgreement'])
IN=['caret_tick','quote_case','encoding','unicode']
for d in ('hdfs','bgl'):
 a=A[d]
 for op,e in a['operators'].items():
  for dn,x in e['detectors'].items():
   for ctl in ('raw','nearest','adapted'):
    m=x[ctl]
    wc.append([d.upper(),dn,op,ctl,src_b(d),m['fpr'],m['fp'],m['n'],*m['wilson95'],None,None,None,None,None,e['mapping_agreement_with_clean_ids']])
    addcsv('B_attribution_controls',f'{d}|{dn}|{op}|{ctl}',src_b(d),'FPR',m['fpr'],m)
  for kind,x in e['parser_free'].items():
   m=x['fpr']
   wc.append([d.upper(),'ParserFree_'+kind,op,'parser_free_'+kind,src_b(d),m['fpr'],m['fp'],m['n'],*m['wilson95'],None,None,None,None,None,None])
   addcsv('B_attribution_controls',f'{d}|ParserFree_{kind}|{op}',src_b(d),'FPR',m['fpr'],m)
 for dn,x in a['pooled'].items():
  for group,gg in [('pooled_4_in_design',{k:v for k,v in x.items() if k!='heldout_concat'}),('heldout_concat',x['heldout_concat'])]:
   for ctl,m in gg.items():
    ci=m['share_ci95'] or [None,None]
    wc.append([d.upper(),dn,group,ctl,src_b(d),m['control_fpr'],None,a['n_test_norm'],None,None,*m['control_fpr_boot95'],m['share'],*ci,None])
    addcsv('B_attribution_shares',f'{d}|{dn}|{group}|{ctl}',src_b(d),'excess_FPR_removed_share',m['share'],m)

wcu=wb.create_sheet('Community_Applicable')
wcu.append(['Experiment','Operator_or_tier','Tier','RuleSet','DataSource','N_applicable','Value','Metric','Wilson95_Lo','Wilson95_Hi'])
for op,tiers in C['adaptive'].items():
 for t,vals in tiers.items():
  for sn,m in vals.items():
   wcu.append(['adaptive',op,t,sn,'Real Sysmon attacks + synthetic perturbations',156,m['recall'],'recall',*m['wilson95']])
   addcsv('A_community_applicable',f'{op}|{t}', 'Real Sysmon attacks + synthetic perturbations',sn+'_recall',m['recall'],m)
for t,vals in C['tiers'].items():
 for k,m in vals.items():
  sn,op=k.split('|')
  wcu.append(['tiers',op,t,sn,'Real Sysmon attacks + synthetic perturbations',156,m['mean'],'mean_recall_5_seeds',None,None])

# Add source labels to worksheets whose original rows lacked them.
sources={
 'TaskC_TiersSignalLoss':'Real Sysmon attacks and benign events + synthetic perturbations',
 'TaskE_RuleTaxonomy':'Real Sysmon attacks + synthetic perturbations; conditional bypass/recovery rates',
 'TaskF_PerfDoS':None}
for name,src in sources.items():
 w=wb[name];col=w.max_column+1;w.cell(1,col).value='DataSource'
 for j in range(2,w.max_row+1):
  s=src
  if s is None:
   s='Synthetic adversarial payload' if str(w.cell(j,1).value).startswith('DoS:') else 'Real log events'
  w.cell(j,col).value=s
# Remove deprecated wording if any parser descriptions contain it.
wb.save(R/'v4_summary.xlsx')
with (R/'v4_summary.csv').open('w',newline='',encoding='utf8') as f:
 writer=csv.DictWriter(f,fieldnames=['task','item','source','metric','value','note']);writer.writeheader();writer.writerows(rows)
print('Updated result files, CSV, and XLSX')
