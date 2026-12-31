
"""Revised five-step normalization and controlled perturbation families."""
from __future__ import annotations
import html, random, re, unicodedata
from .normalizer import decode_percent, canonicalize_paths
from .perturbations import perturb_text, _select_indices

STEPS = ["encoding", "path", "quote_case", "unicode", "whitespace"]
FULL = {k: True for k in STEPS}
RAW = {k: False for k in STEPS}
CONFIGS = {"raw": dict(RAW), "full": dict(FULL)}
for k in STEPS:
    CONFIGS["only_" + k] = {**RAW, k: True}
for k in STEPS:
    CONFIGS["without_" + k] = {**FULL, k: False}

# Common Cyrillic/Greek confusables; an explicit, incomplete subset of Unicode confusables.
HOMOGLYPH = {
    "а":"a","е":"e","о":"o","р":"p","с":"c","х":"x","у":"y","і":"i","ѕ":"s",
    "А":"A","В":"B","Е":"E","К":"K","М":"M","Н":"H","О":"O","Р":"P","С":"C","Т":"T","Х":"X",
    "ο":"o","α":"a","⁄":"/","∕":"/","∕":"/",
}
TRANS = str.maketrans(HOMOGLYPH)
REVERSE_HOMO = {}
for k, v in HOMOGLYPH.items():
    REVERSE_HOMO.setdefault(v, k)

FIELDS = ("CommandLine","Image","ParentImage","ParentCommandLine","TargetObject","TargetImage","Details")

FAMILIES = ["encoding","path","quote_case","unicode","whitespace"]
OPERATORS = ["clean"] + FAMILIES + ["padding","heldout","negative"]

def normalize(text: str, flags: dict, sep: str = "/") -> str:
    v = text
    if flags.get("encoding"):
        v = decode_percent(v)
        v = re.sub(r"&#(?:x([0-9a-fA-F]+)|([0-9]+));", lambda m: html.unescape(m.group(0)), v)
    if flags.get("unicode"):
        v = unicodedata.normalize("NFKC", v).translate(TRANS)
        v = re.sub("[\u200b\u200c\u200d\u2060\ufeff]", "", v)
    if flags.get("quote_case"):
        v = v.casefold()
        # Remove empty quote pairs inserted between word characters only.
        v = re.sub(r'(?<=\w)(?:""|\'\')(?=\w)', "", v)
        # Remove quotes that enclose an entire whitespace-delimited token,
        # and the outer quotes of a multi-token quoted Windows executable.
        v = re.sub(r'(^|\s)"([^"\s]+)"(?=$|\s)', r"\1\2", v)
        v = re.sub(r'(^|\s)\'([^\'\s]+)\'(?=$|\s)', r"\1\2", v)
        v = re.sub(r'^"([^"]+\.exe)"', r"\1", v)
    if flags.get("whitespace"):
        v = re.sub(r"[ \t\r\n]+", " ", v).strip()
    if flags.get("path"):
        v = canonicalize_paths(v, sep=sep)
    return v

def perturb(text: str, op: str, seed: int, domain: str, budget: float = 1.0) -> str:
    if not text or op in ("clean","negative"):
        return text
    if op == "heldout":
        # Caret insertion is not reversed by any normalization step.
        rng = random.Random(seed)
        toks=text.split(" ")
        eligible=[i for i,t in enumerate(toks) if len(t)>=4 and re.search(r"[a-zA-Z]{3,}",t)]
        for pos in _select_indices(len(eligible),budget,rng):
            i=eligible[pos]; t=toks[i]; mid=len(t)//2
            toks[i]=t[:mid]+"^"+t[mid:]
        return " ".join(toks)
    old={"encoding":"encoding","path":"path_obfuscation","whitespace":"whitespace_split","padding":"benign_padding"}
    if op in old:
        return perturb_text(text,old[op],budget=budget,seed=seed,domain="sysmon" if domain=="sysmon" else "bgl")[0]
    rng=random.Random(seed)
    toks=text.split(" ")
    chosen=set(_select_indices(len(toks),budget,rng))
    out=[]
    for i,t in enumerate(toks):
        if i not in chosen or not t:
            out.append(t); continue
        if op=="quote_case":
            mode=(seed+i)%3
            if mode==0:
                t=t.upper() if t.upper()!=t else t.lower()
            elif mode==1 and re.search(r"[A-Za-z]{2}",t) and '"' not in t:
                m=re.search(r"[A-Za-z]{2}",t); j=m.start()+1
                t=t[:j]+'""'+t[j:]
            elif '"' not in t and "'" not in t:
                t='"'+t+'"'
            else:
                t=t.swapcase()
        elif op=="unicode":
            chars=list(t)
            letters=[j for j,c in enumerate(chars) if c.isascii() and c.isalpha()]
            if letters:
                homo=[j for j in letters if chars[j] in REVERSE_HOMO]
                if (seed+i)%2==0 and homo:
                    j=homo[0]; chars[j]=REVERSE_HOMO[chars[j]]
                else:
                    j=letters[0]; chars[j]=chr(ord(chars[j])+0xFEE0)
                t="".join(chars)
        out.append(t)
    return "".join([]) + " ".join(out)

def apply_item(item, op, seed, domain, budget=1.0):
    if domain!="sysmon":
        return perturb(item,op,seed,domain,budget)
    out=dict(item)
    fields=("CommandLine",) if op=="padding" else FIELDS
    for fi,f in enumerate(fields):
        if isinstance(item.get(f),str) and item[f]:
            out[f]=perturb(item[f],op,seed*31+fi,domain,budget)
    if op=="negative":
        out["_collector_tag"]="control"
    return out

def norm_item(item, flags, domain):
    if domain!="sysmon":
        return normalize(item,flags,"/")
    if not any(flags.values()):
        return item
    out=dict(item)
    for f in (*FIELDS,"CurrentDirectory"):
        if isinstance(item.get(f),str):
            out[f]=normalize(item[f],flags,"\\")
    return out

def obfuscation_only(item, kind, domain):
    """Transform an otherwise benign record so that obfuscation is its only detection signal."""
    def change(s):
        if kind=="double_encoding":
            # Double-encode the first letter of selected tokens.
            return re.sub(r"[A-Za-z]{3,}",lambda m: "%25"+format(ord(m.group(0)[0]),"02x")+m.group(0)[1:],s,count=2)
        if kind=="encoding":
            return re.sub(r"[A-Za-z]{3,}",lambda m: "%"+format(ord(m.group(0)[0]),"02x")+m.group(0)[1:],s,count=2)
        if kind=="traversal":
            # Insert an equivalent traversal segment into an existing path.
            if re.search(r"[^/\\\s][/\\][^/\\\s]",s):
                return re.sub(r"(?<=[A-Za-z0-9])([/\\])(?=[A-Za-z0-9])",lambda m:m.group(1)+"tmp"+m.group(1)+".."+m.group(1),s,count=1)
            # Records without paths receive a harmless-looking path after canonicalization.
            return s+" /tmp/../tmp" if domain!="sysmon" else s+r" C:\Temp\x\.."
        if kind=="unicode":
            return perturb(s,"unicode",3,domain,0.5)
        if kind=="quotes":
            return re.sub(r"([A-Za-z])([A-Za-z]{2,})",lambda m:m.group(1)+'""'+m.group(2),s,count=2)
        raise ValueError(kind)
    if domain!="sysmon":
        return change(item)
    out=dict(item)
    for f in FIELDS:
        if isinstance(item.get(f),str) and item[f]:
            out[f]=change(item[f])
            break
    return out

def delta(original: str, sep: str = "/") -> dict:
    """Retain evidence of which normalization steps changed the input."""
    cur=original
    result={}
    enabled={k:False for k in STEPS}
    for k in ["encoding","unicode","quote_case","whitespace","path"]:
        enabled[k]=True
        nxt=normalize(original,enabled,sep)
        result[k]=int(nxt!=cur)
        cur=nxt
    return result
