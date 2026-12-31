"""Faithful online Drain log parser (He et al., ICWS 2017)."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

_RE_GUID = re.compile(r"\{[0-9a-fA-F-]{36}\}")
_RE_BLK = re.compile(r"\bblk_-?\d+\b")
_RE_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_RE_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_RE_NODE = re.compile(r"\b[Rr]\d+-[Mm]\d+-[Nn]\w+-[A-Za-z]:[Jj]\d+-[Uu]\d+\b")
_RE_NUM = re.compile(r"(?<![A-Za-z])\d+(?![A-Za-z])")

def preprocess_for_drain(line: str) -> List[str]:
    s = _RE_GUID.sub("<GUID>", line)
    s = _RE_BLK.sub("<BLK>", s)
    s = _RE_HEX.sub("<HEX>", s)
    s = _RE_IP.sub("<IP>", s)
    s = _RE_NODE.sub("<NODE>", s)
    s = _RE_NUM.sub("<NUM>", s)
    return s.split()

@dataclass
class LogCluster:
    cluster_id: int
    tokens: List[str]
    size: int = 1

@dataclass
class Node:
    children: Dict[str, "Node"] = field(default_factory=dict)
    clusters: List[LogCluster] = field(default_factory=list)

class DrainParser:
    """Fixed-depth prefix tree log parser (He et al., ICWS 2017)."""
    def __init__(self, depth: int = 4, st: float = 0.5, max_child: int = 100):
        self.depth = depth
        self.st = st
        self.max_child = max_child
        self.root = Node()
        self.clusters: List[LogCluster] = []
        self._cache: Dict[str, int] = {}

    @staticmethod
    def _has_digits(tok: str) -> bool:
        return any(c.isdigit() for c in tok)

    @staticmethod
    def _seq_sim(t1: List[str], t2: List[str]) -> Tuple[float, int]:
        if len(t1) != len(t2) or not t1:
            return 0.0, 0
        sim = 0
        n_param = 0
        for a, b in zip(t1, t2):
            if a == "<*>":
                n_param += 1
            elif a == b:
                sim += 1
        return sim / len(t1), n_param

    def _search_node(self, toks: List[str], create: bool) -> Node | None:
        key = str(len(toks))
        if key not in self.root.children:
            if not create:
                return None
            self.root.children[key] = Node()
        cur = self.root.children[key]
        max_d = min(self.depth - 2, len(toks))
        for i in range(max_d):
            tok = toks[i]
            k = "<*>" if (self._has_digits(tok) or tok.startswith("<")) else tok
            if k in cur.children:
                cur = cur.children[k]
            elif "<*>" in cur.children and not create:
                cur = cur.children["<*>"]
            elif create:
                if len(cur.children) < self.max_child:
                    cur.children[k] = Node()
                    cur = cur.children[k]
                else:
                    if "<*>" not in cur.children:
                        cur.children["<*>"] = Node()
                    cur = cur.children["<*>"]
            else:
                return None
        return cur

    def _best_cluster(self, node: Node, toks: List[str]) -> LogCluster | None:
        best = None
        best_sim = -1.0
        best_param = -1
        for c in node.clusters:
            sim, n_param = self._seq_sim(c.tokens, toks)
            if sim > best_sim or (sim == best_sim and n_param > best_param):
                best_sim = sim
                best_param = n_param
                best = c
        return best if best_sim >= self.st else None

    def fit_line(self, line: str) -> int:
        toks = preprocess_for_drain(line)
        if not toks:
            return 0
        node = self._search_node(toks, create=True)
        c = self._best_cluster(node, toks)
        if c is None:
            cid = len(self.clusters) + 1
            c = LogCluster(cluster_id=cid, tokens=list(toks), size=1)
            self.clusters.append(c)
            node.clusters.append(c)
        else:
            c.size += 1
            c.tokens = [a if a == b else "<*>" for a, b in zip(c.tokens, toks)]
        return c.cluster_id

    def fit(self, lines: List[str]) -> "DrainParser":
        self._cache.clear()
        for line in lines:
            self.fit_line(line)
        return self

    def transform_line(self, line: str) -> int:
        cached = self._cache.get(line)
        if cached is not None:
            return cached
        toks = preprocess_for_drain(line)
        if not toks:
            return 0
        node = self._search_node(toks, create=False)
        if node is None:
            cid = 0
        else:
            c = self._best_cluster(node, toks)
            cid = c.cluster_id if c is not None else 0
        if len(self._cache) < 200000:
            self._cache[line] = cid
        return cid

    def transform_sessions(self, sessions: List[List[str]]) -> List[List[int]]:
        return [[self.transform_line(m) for m in s] for s in sessions]

    def template_strings(self) -> List[str]:
        return [" ".join(c.tokens) for c in self.clusters]
