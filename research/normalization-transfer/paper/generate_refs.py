#!/usr/bin/env python3
"""Regenerate refs.bib mechanically from registry metadata.

Reads refs_sources.json (citation key -> registry identifier only) and fetches
each record from Crossref (by DOI), the USENIX proceedings page, the GitHub
API, or zbMATH. No bibliographic field (author, title, venue, year, pages,
DOI) is typed by hand. Output: refs.bib next to this script.

Usage: python3 generate_refs.py [--out refs.bib]
"""
import argparse, html, json, os, re, subprocess, sys, time, unicodedata
import urllib.parse, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UA = "Mozilla/5.0 (normalization-transfer refs generator)"


def get(url, headers=None, tries=4):
    h = {"User-Agent": UA}
    h.update(headers or {})
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:  # retry on transient errors / rate limits
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"fetch failed: {url}: {last}")


def clean(s):
    s = html.unescape(s or "")
    s = re.sub(r"<[^>]+>", "", s)
    return " ".join(s.split())


ACCENTS = {"\u0301": "'", "\u0300": chr(96), "\u0308": '"', "\u0302": "^", "\u0303": "~",
           "\u0327": "c", "\u030a": "r", "\u030c": "v", "\u0304": "=", "\u0306": "u"}


def tex(s):
    """Escape text for BibTeX (UTF-8 input; accents converted to LaTeX commands)."""
    out = []
    for ch in unicodedata.normalize("NFD", s):
        if ch in ACCENTS:
            base = out.pop() if out else ""
            out.append('{\\' + ACCENTS[ch] + "{" + base + "}}")
        elif ch in "&%$#_":
            out.append("\\" + ch)
        elif ch == "\u2013" or ch == "\u2014":
            out.append("--")
        else:
            out.append(ch)
    return "".join(out)


def protect_caps(title):
    """Brace words whose capitalisation BibTeX styles would otherwise lowercase."""
    words = title.split(" ")
    res = []
    for i, w in enumerate(words):
        core = re.sub(r"^[^\w]+|[^\w]+$", "", w)
        letters = [c for c in core if c.isalpha()]
        inner_caps = any(c.isupper() for c in core[1:])
        if letters and inner_caps and not w.startswith("{"):
            res.append("{" + w + "}")
        else:
            res.append(w)
    return " ".join(res)


def person(given, family):
    given, family = clean(given), clean(family)
    return tex(f"{given} {family}".strip())


def pages(p):
    if not p:
        return None
    p = p.replace("\u2013", "-").replace("\u2014", "-")
    return re.sub(r"\s*-\s*", "--", p)


def crossref(doi):
    m = json.loads(get("https://api.crossref.org/works/" + urllib.parse.quote(doi)))["message"]
    title = clean((m.get("title") or [""])[0])
    sub = clean((m.get("subtitle") or [""])[0]) if m.get("subtitle") else ""
    if sub and sub.lower() not in title.lower():
        title = f"{title}: {sub}"
    year = None
    for k in ("published-print", "published", "issued", "published-online"):
        if m.get(k, {}).get("date-parts", [[None]])[0][0]:
            year = m[k]["date-parts"][0][0]
            break
    authors = []
    for a in m.get("author", []):
        if "family" in a:
            authors.append(person(a.get("given", ""), a["family"]))
        elif "name" in a:
            authors.append("{" + tex(clean(a["name"])) + "}")
    venue = clean((m.get("container-title") or [""])[0])
    typ = "article" if m.get("type") == "journal-article" else "inproceedings"
    f = {"author": " and ".join(authors), "title": protect_caps(tex(title))}
    f["journal" if typ == "article" else "booktitle"] = tex(venue)
    if m.get("volume"):
        f["volume"] = m["volume"]
    if m.get("issue"):
        f["number"] = m["issue"]
    if pages(m.get("page")):
        f["pages"] = pages(m["page"])
    elif m.get("article-number"):
        f["pages"] = m["article-number"]
    f["year"] = str(year)
    f["doi"] = m["DOI"].lower()
    return typ, f, {"title": title, "authors": authors, "venue": venue, "year": year}


def meta_all(page, name):
    return [clean(x) for x in re.findall(r'<meta name="' + name + r'" content="([^"]*)"', page)]


def usenix(url):
    p = get(url)
    authors = meta_all(p, "citation_author")
    title = clean(meta_all(p, "citation_title")[0]).replace("{", "").replace("}", "")
    venue = meta_all(p, "citation_conference_title")[0]
    year = meta_all(p, "citation_publication_date")[0][:4]
    fp = meta_all(p, "citation_firstpage")
    lp = meta_all(p, "citation_lastpage")
    f = {"author": " and ".join(tex(a) for a in authors),
         "title": protect_caps(tex(title)), "booktitle": tex(venue)}
    if fp and lp:
        f["pages"] = f"{fp[0]}--{lp[0]}"
    f["year"] = year
    f["url"] = url
    return "inproceedings", f


def usenix_legacy(url):
    p = get(url)
    title = clean(re.search(r"<H2>(.*?)</H2>", p, re.S | re.I).group(1))
    seg = re.search(r"</H2>(.*?)<H3>", p, re.S | re.I).group(1)
    # drop italic affiliation blocks, then split the remaining author names
    seg = re.sub(r"<I>.*?</I>", " ", seg, flags=re.S | re.I)
    txt = clean(seg)
    names = [n.strip(" ;,") for n in re.split(r";|\band\b|,", txt)]
    names = [n for n in names if re.match(r"^[A-Z][\w.'-]+(\s+[A-Z][\w.'-]+)+$", n)]
    page_title = clean(re.search(r"<TITLE>(.*?)</TITLE>", p, re.S | re.I).group(1))
    ym = re.search(r"'(\d\d)", page_title)
    year = "20" + ym.group(1) if ym else None
    venue = page_title.split(" Technical Program")[0].strip()
    f = {"author": " and ".join(tex(n) for n in names), "title": protect_caps(tex(title)),
         "booktitle": tex(venue), "year": year, "url": url}
    return "inproceedings", f


def gh_api(path):
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        out = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=60)
        if out.returncode == 0:
            return json.loads(out.stdout)
    except FileNotFoundError:
        pass
    h = {"Accept": "application/vnd.github+json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    return json.loads(get("https://api.github.com/" + path, h))


def github(repo, commit, accessed):
    r = gh_api("repos/" + repo)
    c = gh_api(f"repos/{repo}/commits/{commit}")
    owner = gh_api("users/" + r["owner"]["login"])
    name = owner.get("name") or owner["login"]
    author = tex(name) if owner.get("type") == "User" else "{" + tex(name) + "}"
    desc = clean(r.get("description") or "")
    # extra braces keep the repository name and description in their original case
    title = "{" + tex(r['full_name']) + "}" + ("{ " + tex(desc) + "}" if desc else "")
    year = c["commit"]["committer"]["date"][:4]
    f = {"author": author, "title": title,
         "howpublished": "\\url{" + r["html_url"] + "}",
         "note": "commit \\texttt{" + "\\allowbreak{}".join(c["sha"][i:i + 8] for i in range(0, len(c["sha"]), 8)) + f"}}, accessed {accessed}",
         "year": year}
    return "misc", f


def zbmath(zid):
    d = json.loads(get(f"https://api.zbmath.org/v1/document/{zid}"))
    d = d.get("result", d)
    authors = []
    for a in d["contributors"]["authors"]:
        n = a["name"]
        if "," in n:
            fam, giv = [x.strip() for x in n.split(",", 1)]
        else:
            fam, giv = n, ""
        authors.append(person(giv, fam))
    t = d["title"]
    title = clean(t["title"] + (": " + t["subtitle"] if t.get("subtitle") else ""))
    src = d["source"]["series"][0]
    f = {"author": " and ".join(authors), "title": protect_caps(tex(title[0].upper() + title[1:])),
         "journal": tex(clean(src["title"]))}
    if src.get("volume"):
        f["volume"] = str(src["volume"])
    if src.get("issue"):
        f["number"] = str(src["issue"])
    if d["source"].get("pages"):
        f["pages"] = pages(d["source"]["pages"])
    f["year"] = str(d["year"])
    f["note"] = f"zbMATH {d['identifier']}"
    return "article", f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "refs.bib"))
    args = ap.parse_args()
    src = json.loads((HERE / "refs_sources.json").read_text())
    accessed = src["accessed"]
    blocks = ["% Generated by generate_refs.py from refs_sources.json. Do not edit by hand.\n"]
    for key, s in src["entries"].items():
        reg = s["registry"]
        if reg == "crossref":
            typ, f, _ = crossref(s["doi"])
        elif reg == "usenix":
            typ, f = usenix(s["url"])
        elif reg == "usenix-legacy":
            typ, f = usenix_legacy(s["url"])
        elif reg == "github":
            typ, f = github(s["repo"], s["commit"], accessed)
        elif reg == "zbmath":
            typ, f = zbmath(s["id"])
        else:
            raise SystemExit(f"unknown registry {reg}")
        lines = [f"@{typ}{{{key},"]
        for k, v in f.items():
            lines.append(f"  {k} = {{{v}}},")
        lines[-1] = lines[-1].rstrip(",")
        lines.append("}")
        blocks.append("\n".join(lines) + "\n")
        print(f"generated {key} from {reg}", file=sys.stderr)
        time.sleep(0.5)
    Path(args.out).write_text("\n".join(blocks))
    print(f"wrote {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
