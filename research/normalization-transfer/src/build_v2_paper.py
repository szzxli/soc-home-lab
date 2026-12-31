#!/usr/bin/env python3
"""Generate the revised paper and a complete metrics CSV from v2_results.json."""
import csv, json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
R=json.loads((ROOT/"results/v2_results.json").read_text())
FAM=["encoding","path","quote_case","unicode","whitespace"]
AD=["IsolationForest","PCA","LogCluster","LSTM"]
SIG=["SigmaDefault","SigmaCommunity","SigmaHardened","SigmaUnion"]
CK=["encoding","double_encoding","traversal","unicode","quotes"]
NAMES={"IsolationForest":"IF","PCA":"PCA","LogCluster":"Cluster","LSTM":"LSTM",
 "SigmaDefault":"Sigma-D","SigmaCommunity":"Sigma-C","SigmaHardened":"Sigma-H","SigmaUnion":"Sigma-U",
 "ObfuscationSignatures":"Obf. signatures","CommunityObfuscation":"SigmaHQ obf."}
DN={"sysmon":"Sysmon","bgl":"BGL","hdfs":"HDFS"}
FN={"encoding":"Encoding","path":"Path","quote_case":"Quote/case","unicode":"Unicode","whitespace":"Whitespace"}

def g(d,det,c,o,m):
 return R["datasets"][d]["results"][det][c][o][m]
def v(d,det,c,o,m): return g(d,det,c,o,m)["mean"]
def n(x): return f"{x:.3f}"
def ci(d,det,c,o,m):
 e=g(d,det,c,o,m)
 return f"{e['mean']:.3f} [{e['ci95'][0]:.3f}, {e['ci95'][1]:.3f}]"
def a(d,dets,c,ops,m):
 if isinstance(dets,str): dets=[dets]
 xs=[v(d,det,c,o,m) for det in dets for o in ops]
 return sum(xs)/len(xs)
def A(*args): return n(a(*args))
def primary(det): return "recall" if det.startswith("Sigma") else "fpr"

def table(caption,label,cols,head,rows,wide=True,size="scriptsize"):
 env="table*" if wide else "table"
 out=[f"\\begin{{{env}}}[t]",r"\centering",f"\\caption{{{caption}}}",f"\\label{{{label}}}",
      "\\"+size,r"\setlength{\tabcolsep}{3pt}"]
 if wide: out.append(r"\resizebox{\textwidth}{!}{%")
 out += [f"\\begin{{tabular}}{{{cols}}}",r"\toprule"," & ".join(head)+r" \\",r"\midrule"]
 for row in rows:
  out.append(r"\midrule" if row is None else " & ".join(row)+r" \\")
 out += [r"\bottomrule",r"\end{tabular}" + ("}" if wide else ""),f"\\end{{{env}}}"]
 return "\n".join(out)

def export():
 path=ROOT/"results/v2_metrics.csv"
 count=0
 with path.open("w",newline="") as f:
  w=csv.writer(f)
  w.writerow(["dataset","detector","config","operator","metric","mean_10seeds","std_10seeds",
              "bootstrap95_low","bootstrap95_high","wilson95_seed101_low","wilson95_seed101_high"])
  for d,dv in R["datasets"].items():
   for det,cf in dv["results"].items():
    for c,ops in cf.items():
     for o,e in ops.items():
      for m in ["recall","fnr","fpr","precision","f1"]:
       x=e[m]; wi=x.get("wilson95_seed101",["",""])
       if m=="precision" and e["counts_seed101"]["tp"]+e["counts_seed101"]["fp"]==0: wi=["",""]
       w.writerow([d,det,c,o,m,x["mean"],x["std"],*x["ci95"],*wi]);count+=1
 return count

def detectors(d): return (SIG if d=="sysmon" else [])+AD

rows=[]
for d in ["sysmon","bgl","hdfs"]:
 if rows: rows.append(None)
 for det in detectors(d):
  m=primary(det)
  rows.append([DN[d],NAMES[det],"Recall" if m=="recall" else "FPR",
   f"{v(d,det,'raw','clean',m):.3f} / {v(d,det,'full','clean',m):.3f}",
   ci(d,det,"raw","encoding",m),ci(d,det,"full","encoding",m),
   ci(d,det,"raw","unicode",m),ci(d,det,"full","unicode",m)])
T1=table("Headline results at budget $b=1$. Entries are means over 10 seeds with 95\\% event-bootstrap confidence intervals. Sigma rows report attack recall; anomaly-detector rows report benign false-positive rate. Clean is raw / normalized. Sigma-D: default rules; Sigma-C: SigmaHQ rules; Sigma-H: derived hardened rules; Sigma-U: union of Sigma-D and Sigma-C.","tab:head","llllcccc",
 ["Data","Detector","Metric","Clean","Encoding raw","Encoding norm.","Unicode raw","Unicode norm."],rows)

rows=[]
for d in ["sysmon","bgl","hdfs"]:
 if rows: rows.append(None)
 for det in detectors(d):
  m=primary(det)
  rows.append([DN[d],NAMES[det],"R" if m=="recall" else "FPR"]+
   [f"{v(d,det,'raw',o,m):.3f}" + r" $\rightarrow$ " + f"{v(d,det,'full',o,m):.3f}" for o in FAM+["heldout","padding"]])
T2=table("All perturbation families (raw $\\rightarrow$ full normalization, $b=1$). Sigma: recall (R); anomaly detectors: false-positive rate (FPR).","tab:families","lllccccccc",
 ["Data","Detector","","Encoding","Path","Quote/case","Unicode","Whitespace","Held-out caret","Padding"],rows)

rows=[]
for d in ["sysmon","bgl","hdfs"]:
 if rows: rows.append(None)
 for det in detectors(d):
  c="full";o="encoding"
  rp=g(d,det,c,o,"recall");fp=g(d,det,c,o,"fpr")
  def w(e): return f"[{e['wilson95_seed101'][0]:.3f}, {e['wilson95_seed101'][1]:.3f}]"
  rows.append([DN[d],NAMES[det],
   f"{a(d,det,'raw',FAM,'f1'):.3f}",
   ci(d,det,c,o,"recall"),
   ci(d,det,c,o,"precision"),
   ci(d,det,c,o,"f1"),
   f"{rp['std']:.3f} / {fp['std']:.3f}",
   w(rp),w(fp)])
T3=table("Normalized encoding condition: recall, precision, and F1 with 95\\% bootstrap intervals; sample standard deviation of recall / FPR across 10 seeds; and Wilson intervals on the pre-specified seed 101. The first metric column is raw F1 averaged over the five in-design families.","tab:metrics","llcccccccc",
 ["Data","Detector","Raw F1 (avg.)","Recall","Precision","F1","SD R / FPR","Wilson recall","Wilson FPR"],rows)

rows=[]
for s in FAM:
 rows.append([FN[s],
  ci("sysmon","SigmaDefault","raw",s,"fnr"),
  ci("sysmon","SigmaDefault","only_"+s,s,"fnr"),
  ci("sysmon","SigmaDefault","without_"+s,s,"fnr"),
  ci("sysmon","SigmaDefault","full",s,"fnr"),
  ci("sysmon","IsolationForest","raw",s,"fpr"),
  ci("sysmon","IsolationForest","only_"+s,s,"fpr"),
  ci("sysmon","IsolationForest","without_"+s,s,"fpr"),
  ci("sysmon","IsolationForest","full",s,"fpr")])
T4=table("Matched-family ablation on Sysmon with 95\\% bootstrap intervals. Each row applies the perturbation corresponding to that normalization step. Left: default Sigma false-negative rate; right: IsolationForest false-positive rate.","tab:ablation","lcccccccc",
 ["Step","Sigma raw","Sigma only","Sigma w/o","Sigma full","IF raw","IF only","IF w/o","IF full"],rows)

rows=[]
for c,label in [("raw","Raw"),("full","Full")]+[("only_"+s,"Only "+FN[s].lower()) for s in FAM]+[("without_"+s,"Without "+FN[s].lower()) for s in FAM]:
 if c in ("only_encoding","without_encoding"):rows.append(None)
 rows.append([label,
  A("sysmon","SigmaDefault",c,FAM,"fnr"),
  A("sysmon","SigmaCommunity",c,FAM,"fnr"),
  A("sysmon","IsolationForest",c,FAM,"fpr"),
  A("sysmon","PCA",c,FAM,"fpr"),
  A("sysmon","LogCluster",c,FAM,"fpr"),
  A("bgl",AD,c,FAM,"fpr"),
  A("hdfs",AD,c,FAM,"fpr"),
  A("sysmon",AD,c,["clean"],"recall"),
  A("bgl",AD,c,["clean"],"recall")])
T5=table("Per-step and leave-one-out ablation, averaged equally over the five in-design families. BGL and HDFS FPR and the clean-recall columns also average the four anomaly detectors. D and C denote default and SigmaHQ rules.","tab:ablationall","lccccccccc",
 ["Configuration","D FNR","C FNR","IF FPR","PCA FPR","Cluster FPR","BGL FPR","HDFS FPR","Sysmon clean R","BGL clean R"],rows)

rows=[]
for d in ["sysmon","bgl","hdfs"]:
 if rows:rows.append(None)
 for det in AD+["CommunityObfuscation","ObfuscationSignatures"]:
  o="cost:encoding:clean" if det!="CommunityObfuscation" else "cost:unicode:clean"
  rr=R["datasets"][d]["results"][det]
  def cell(c):
   return A(d,det,c,["cost:"+k+":clean" for k in CK],"recall") if c in rr else "--"
  def fp(c,kind):
   return n(v(d,det,c,"cost:encoding:"+kind,"fpr")) if c in rr else "--"
  mit="full+original" if det=="ObfuscationSignatures" else "full+selective"
  extra=ci(d,det,mit,o,"recall") if mit in rr else "--"
  retained=(fp(mit,"clean")+" / "+fp(mit,"format")) if mit in rr else "--"
  rows.append([DN[d],NAMES[det],ci(d,det,"raw",o,"recall"),ci(d,det,"full",o,"recall"),extra,
    cell("raw")+" / "+cell("full"),fp("full","format"),fp("full+any","format"),retained])
T6=table("Side effects when obfuscation is the only injected signal. Recall intervals concern single encoding, except for SigmaHQ obfuscation rules (Unicode). Avg.: mean recall over five obfuscation kinds, raw / normalized. Retained evidence is the selective delta flag, or inspection of the original input for combined obfuscation signatures. FPR is measured on clean or mixed-format benign records.","tab:cost","llcccccccc",
 ["Data","Detector","Raw recall","Norm. recall","Retained recall","Avg. raw / norm.","Norm. mixed FPR","Any-change mixed FPR","Retained FPR clean / mixed"],rows)

def build():
 cost={d:["cost:"+k+":clean" for k in CK] for d in ["sysmon","bgl","hdfs"]}
 vals={}
 def put(k,d,dets,c,ops,m): vals[k]=A(d,dets,c,ops,m)
 put("sd_raw_r","sysmon","SigmaDefault","raw",FAM,"recall")
 put("sd_full_r","sysmon","SigmaDefault","full",FAM,"recall")
 put("sig_enc_raw","sysmon","SigmaDefault","raw",["encoding"],"recall")
 put("sig_path_raw","sysmon","SigmaDefault","raw",["path"],"recall")
 put("sig_enc_full","sysmon","SigmaDefault","full",["encoding"],"recall")
 put("sig_path_full","sysmon","SigmaDefault","full",["path"],"recall")
 put("sc_avg_r","sysmon","SigmaCommunity","raw",FAM,"recall")
 put("sc_full_r","sysmon","SigmaCommunity","full",FAM,"recall")
 for short,d in [("s","sysmon"),("b","bgl"),("h","hdfs")]:
  for c in ["raw","full"]:
   put(f"{short}_cost_{c}",d,AD,c,cost[d],"recall")
   put(f"{short}_f1_{c}",d,AD,c,FAM,"f1")
 for c in ["raw","full"]:
  put(f"s_ad_{c}_r","sysmon",AD,c,FAM,"recall")
 put("h_if_q25","hdfs","IsolationForest","raw",[x+"@0.25" for x in FAM],"fpr")
 put("hold_raw","sysmon","SigmaDefault","raw",["heldout"],"recall")
 put("hold_full","sysmon","SigmaDefault","full",["heldout"],"recall")
 put("h_pca_cost","hdfs","PCA","full",cost["hdfs"],"recall")
 vals["elapsed"]=str(round(R["elapsed_seconds"]))
 vals.update(T1=T1,T2=T2,T3=T3,T4=T4,T5=T5,T6=T6)
 p=ROOT/"paper"
 text=(p/"paper_v2_template.tex").read_text()
 import re
 text=re.sub(r"<<([A-Za-z0-9_]+)>>",lambda m:vals[m.group(1)],text)
 (p/"paper.tex").write_text(text)
 print("exported",export(),"metric rows")

if __name__=="__main__":
 build()
