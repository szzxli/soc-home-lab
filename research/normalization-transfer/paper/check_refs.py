#!/usr/bin/env python3
"""Check every refs.bib entry against its registry record.

For each entry with a DOI the record is fetched from Crossref by that DOI.
Entries without a DOI are resolved through refs_sources.json (USENIX
proceedings page, GitHub API, zbMATH). Compared fields: title (Crossref
title plus subtitle), all authors (family names, order and count), year,
venue, DOI, and pages/article number when the registry gives them. For
GitHub @misc entries the URL, pinned commit and accessed date are checked.
Any mismatch, missing record or failed fetch makes the script exit 1.

Usage: python3 check_refs.py [--bib refs.bib] [--sources refs_sources.json]
"""
import argparse, html, json, os, re, subprocess, sys, time, unicodedata
import urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (normalization-transfer refs checker)"
BT = chr(96)


def get(url, headers=None, tries=4):
    h = {"User-Agent": UA}
    h.update(headers or {})
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"fetch failed: {url}: {last}")


def parse_bib(text):
    entries = []
    i = 0
    while True:
        m = re.compile(r"@(\w+)\s*\{", re.S).search(text, i)
        if not m:
            break
        typ = m.group(1).lower()
        j = m.end()
        k = text.index(",", j)
        key = text[j:k].strip()
        depth = 1
        p = k + 1
        while depth:
            if text[p] == "{":
                depth += 1
            elif text[p] == "}":
                depth -= 1
            p += 1
        body = text[k + 1:p - 1]
        fields = {}
        q = 0
        while True:
            fm = re.compile(r"(\w+)\s*=\s*").search(body, q)
            if not fm:
                break
            name = fm.group(1).lower()
            r = fm.end()
            if body[r] == "{":
                d = 1
                s = r + 1
                while d:
                    if body[s] == "\\":
                        s += 2
                        continue
                    if body[s] == "{":
                        d += 1
                    elif body[s] == "}":
                        d -= 1
                    s += 1
                val = body[r + 1:s - 1]
                q = s
            elif body[r] == '"':
                s = body.index('"', r + 1)
                val = body[r + 1:s]
                q = s + 1
            else:
                s = r
                while s < len(body) and body[s] not in ",\n":
                    s += 1
                val = body[r:s].strip()
                q = s
            fields[name] = " ".join(val.split())
        if typ not in ("comment", "preamble", "string"):
            entries.append((typ, key, fields))
        i = p
    return entries


ACCENT_CMDS = {"'": "\u0301", BT: "\u0300", '"': "\u0308", "^": "\u0302", "~": "\u0303",
               "c": "\u0327", "v": "\u030c", "u": "\u0306", "=": "\u0304", ".": "\u0307",
               "r": "\u030a", "H": "\u030b"}
ACC_CLASS = "'\\" + BT + '"' + "^~cvu=.rH"


def delatex(s):
    s = s.replace("\\url{", "").replace("\\texttt{", "")
    def acc(m):
        cmd, ch = m.group(1), m.group(2)
        return unicodedata.normalize("NFC", ch + ACCENT_CMDS.get(cmd, ""))
    s = re.sub(r"\{\\([" + ACC_CLASS + r"])\{?(\\?\w)\}?\}", acc, s)
    s = re.sub(r"\\([" + ACC_CLASS + r"])\{?(\\?\w)\}?", acc, s)
    for c in "&%_$#":
        s = s.replace("\\" + c, c)
    s = s.replace("{", "").replace("}", "")
    s = html.unescape(s)
    return " ".join(s.split())


def norm_text(s):
    s = delatex(s).lower()
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.replace("\u2019", "'")
    s = re.sub(r"[^\w]+", " ", s)
    return " ".join(s.split())


def split_authors(a):
    a = " ".join(a.split())
    parts, depth, cur = [], 0, ""
    for t in re.split(r"(\{|\}|\band\b)", a):
        if t == "{":
            depth += 1
            cur += t
        elif t == "}":
            depth -= 1
            cur += t
        elif t == "and" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += t
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def family_of(name):
    name = name.strip()
    if name.startswith("{") and name.endswith("}"):
        return delatex(name)
    name = delatex(name)
    if "," in name:
        return name.split(",")[0].strip()
    return name.split()[-1] if name.split() else ""


def norm_family(f):
    return norm_text(f)


def norm_pages(p):
    if not p:
        return ""
    p = delatex(p).replace("\u2013", "-").replace("\u2014", "-")
    return re.sub(r"\s*-+\s*", "-", p)


def rec_crossref(doi):
    m = json.loads(get("https://api.crossref.org/works/" + urllib.parse.quote(doi)))["message"]
    title = html.unescape((m.get("title") or [""])[0])
    sub = html.unescape((m.get("subtitle") or [""])[0]) if m.get("subtitle") else ""
    titles = [" ".join(title.split())]
    if sub:
        titles.append(" ".join((title.rstrip(": ") + ": " + sub).split()))
        titles.append(" ".join((title + " " + sub).split()))
    years = set()
    for k in ("published-print", "published", "issued", "published-online", "published-other"):
        y = m.get(k, {}).get("date-parts", [[None]])[0][0]
        if y:
            years.add(str(y))
    fams = [a.get("family") or a.get("name") or "" for a in m.get("author", [])]
    venues = [html.unescape(v) for v in (m.get("container-title") or [])]
    venues += [html.unescape(v) for v in (m.get("short-container-title") or [])]
    if m.get("event", {}).get("name"):
        venues.append(html.unescape(m["event"]["name"]))
    pg = m.get("page") or m.get("article-number") or ""
    return {"source": f"Crossref {m['DOI']}", "titles": titles, "families": fams, "years": years,
            "venues": venues, "doi": m["DOI"].lower(), "pages": pg}


def meta_all(page, name):
    return [" ".join(html.unescape(x).split()) for x in re.findall(r'<meta name="' + name + r'" content="([^"]*)"', page)]


def rec_usenix(url):
    p = get(url)
    authors = meta_all(p, "citation_author")
    title = meta_all(p, "citation_title")[0]
    venue = meta_all(p, "citation_conference_title")[0]
    year = meta_all(p, "citation_publication_date")[0][:4]
    fp, lp = meta_all(p, "citation_firstpage"), meta_all(p, "citation_lastpage")
    pg = f"{fp[0]}-{lp[0]}" if fp and lp else ""
    return {"source": f"USENIX {url}", "titles": [title], "families": [a.split()[-1] for a in authors],
            "years": {year}, "venues": [venue], "doi": None, "pages": pg}


def rec_usenix_legacy(url):
    p = get(url)
    title = " ".join(html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<H2>(.*?)</H2>", p, re.S | re.I).group(1))).split())
    seg = re.search(r"</H2>(.*?)<H3>", p, re.S | re.I).group(1)
    seg = re.sub(r"<I>.*?</I>", " ", seg, flags=re.S | re.I)
    txt = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", seg)).split())
    names = [n.strip(" ;,") for n in re.split(r";|\band\b|,", txt)]
    names = [n for n in names if re.match(r"^[A-Z][\w.'-]+(\s+[A-Z][\w.'-]+)+$", n)]
    page_title = " ".join(html.unescape(re.search(r"<TITLE>(.*?)</TITLE>", p, re.S | re.I).group(1)).split())
    ym = re.search(r"'(\d\d)", page_title)
    venue = page_title.split(" Technical Program")[0].strip()
    return {"source": f"USENIX legacy {url}", "titles": [title], "families": [n.split()[-1] for n in names],
            "years": {"20" + ym.group(1)} if ym else set(), "venues": [venue], "doi": None, "pages": ""}


def gh_api(path):
    try:
        out = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
        if out.returncode == 0:
            return json.loads(out.stdout)
    except FileNotFoundError:
        pass
    h = {"Accept": "application/vnd.github+json"}
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = "Bearer " + tok
    return json.loads(get("https://api.github.com/" + path, h))


def rec_github(repo, commit):
    r = gh_api("repos/" + repo)
    c = gh_api(f"repos/{repo}/commits/{commit}")
    owner = gh_api("users/" + r["owner"]["login"])
    return {"url": r["html_url"], "full_name": r["full_name"],
            "owner_names": [n for n in (owner.get("name"), owner.get("login")) if n],
            "commit": c["sha"], "commit_year": c["commit"]["committer"]["date"][:4]}


def rec_zbmath(zid):
    d = json.loads(get(f"https://api.zbmath.org/v1/document/{zid}"))
    d = d.get("result", d)
    fams = []
    for a in d["contributors"]["authors"]:
        n = a["name"]
        fams.append(n.split(",")[0].strip() if "," in n else n.split()[-1])
    t = d["title"]
    title = t["title"] + (": " + t["subtitle"] if t.get("subtitle") else "")
    src = d["source"]["series"][0]
    return {"source": f"zbMATH {d['identifier']}", "titles": [title], "families": fams,
            "years": {str(d["year"])}, "venues": [src["title"], src.get("short_title") or src["title"]],
            "doi": None, "pages": d["source"].get("pages") or ""}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bib", default=str(HERE / "refs.bib"))
    ap.add_argument("--sources", default=str(HERE / "refs_sources.json"))
    args = ap.parse_args()
    entries = parse_bib(Path(args.bib).read_text())
    src = json.loads(Path(args.sources).read_text())["entries"]
    print(f"check_refs.py: {args.bib}")
    print(f"entries in bib: {len(entries)}")
    total_mismatch = 0
    checked = 0
    for typ, key, f in entries:
        problems = []
        s = src.get(key)
        doi = delatex(f["doi"]).lower() if "doi" in f else None
        try:
            if doi:
                rec = rec_crossref(doi); kind = "doi"
            elif s and s["registry"] == "usenix":
                rec = rec_usenix(s["url"]); kind = "usenix"
            elif s and s["registry"] == "usenix-legacy":
                rec = rec_usenix_legacy(s["url"]); kind = "usenix"
            elif s and s["registry"] == "zbmath":
                rec = rec_zbmath(s["id"]); kind = "zbmath"
            elif s and s["registry"] == "github":
                rec = rec_github(s["repo"], s["commit"]); kind = "github"
            else:
                print(f"[FAIL] {key}: no DOI and no registry identifier in refs_sources.json")
                total_mismatch += 1
                continue
        except Exception as e:
            print(f"[FAIL] {key}: registry lookup failed: {e}")
            total_mismatch += 1
            continue
        checked += 1
        if kind == "github":
            url = delatex(f.get("howpublished", "") + " " + f.get("url", ""))
            if rec["url"].lower() not in url.lower():
                problems.append(f"url: bib '{url.strip()}' vs GitHub '{rec['url']}'")
            note = (f.get("note", "") + " " + f.get("howpublished", "")).replace(chr(92) + "allowbreak{}", "")
            if rec["commit"] not in note:
                problems.append(f"commit: pinned {rec['commit']} not recorded in bib entry")
            if not re.search(r"accessed \d{4}-\d{2}-\d{2}", note):
                problems.append("accessed date missing")
            if not norm_text(f.get("title", "")).startswith(norm_text(rec["full_name"])):
                problems.append(f"title: bib '{delatex(f.get('title',''))}' does not start with repository name '{rec['full_name']}'")
            au = [delatex(x) for x in split_authors(f.get("author", ""))]
            if len(au) != 1 or norm_family(au[0]) not in {norm_family(n) for n in rec["owner_names"]}:
                problems.append(f"author: bib {au} vs GitHub owner {rec['owner_names']}")
            detail = f"GitHub {rec['full_name']} @ {rec['commit'][:7]}"
        else:
            bt = norm_text(f.get("title", ""))
            if bt not in {norm_text(t) for t in rec["titles"]}:
                problems.append(f"title: bib '{delatex(f.get('title',''))}' vs record '{rec['titles'][-1]}'")
            bf = [norm_family(family_of(x)) for x in split_authors(f.get("author", ""))]
            rf = [norm_family(x) for x in rec["families"]]
            if bf != rf:
                problems.append(f"authors: bib {bf} (n={len(bf)}) vs record {rf} (n={len(rf)})")
            by = f.get("year", "").strip()
            if by not in rec["years"]:
                problems.append(f"year: bib {by} vs record {sorted(rec['years'])}")
            bv = norm_text(f.get("booktitle") or f.get("journal") or "")
            if not any(bv == norm_text(v) or (norm_text(v) and norm_text(v) in bv) for v in rec["venues"]):
                problems.append(f"venue: bib '{delatex(f.get('booktitle') or f.get('journal') or '')}' vs record {rec['venues']}")
            if doi and doi != rec["doi"]:
                problems.append(f"doi: bib {doi} vs record {rec['doi']}")
            if rec["pages"] and f.get("pages"):
                if norm_pages(f["pages"]) != norm_pages(rec["pages"]):
                    problems.append(f"pages: bib {f['pages']} vs record {rec['pages']}")
            detail = f"{rec['source']}; authors={len(rf)}"
        if problems:
            total_mismatch += 1
            print(f"[MISMATCH] {key} ({detail})")
            for p in problems:
                print(f"    - {p}")
        else:
            print(f"[OK] {key} ({detail})")
        time.sleep(0.4)
    missing = [k for k in src if k not in {e[1] for e in entries}]
    if missing:
        print(f"[FAIL] keys in refs_sources.json missing from bib: {missing}")
        total_mismatch += len(missing)
    print(f"checked: {checked} entries; entries with mismatches: {total_mismatch}")
    print("RESULT:", "PASS (0 mismatches)" if total_mismatch == 0 else f"FAIL ({total_mismatch} mismatches)")
    sys.exit(0 if total_mismatch == 0 else 1)


if __name__ == "__main__":
    main()
