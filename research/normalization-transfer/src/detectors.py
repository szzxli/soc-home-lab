"""Signature (Sigma) and three unsupervised log anomaly detectors.

Detectors:
  1. SigmaDetector: wraps 02-python-ioc-analyzer/sigma_engine.py over real
     Windows Sigma YAML rules.
  2. IsolationForestDetector: Drain-style variable masking + TF-IDF cosine
     novelty & OOV ratio + IsolationForest.
  3. PCADetector: Xu et al. (SOSP 2009)-style linear subspace reconstruction
     error (TruncatedSVD) + OOV novelty, thresholded at 95th train percentile.
  4. BigramLMDetector: DeepLog-inspired probabilistic token-sequence bigram
     negative log-likelihood (add-alpha smoothed), thresholded at 95th train
     percentile.
"""

from __future__ import annotations

import math
import sys
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, List, Sequence

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "02-python-ioc-analyzer"))

from sigma_engine import load_rules, rule_matches  # noqa: E402

def _fast_match_sigma_string(sv, val_str: str, case_sensitive: bool) -> bool | None:
    """Fast O(n) exact path for plain SigmaString without single-char '?' wildcards."""
    parts = sv.s
    if not parts:
        return val_str == ""
    from sigma.types import SpecialChars
    # Check if any WILDCARD_SINGLE exists; if so fall back to regex
    if any(p is SpecialChars.WILDCARD_SINGLE for p in parts):
        return None
    s_cmp = val_str if case_sensitive else val_str.lower()
    # Pattern: [*, literal, *] -> contains
    if len(parts) == 3 and parts[0] is SpecialChars.WILDCARD_MULTI and parts[2] is SpecialChars.WILDCARD_MULTI and isinstance(parts[1], str):
        needle = parts[1] if case_sensitive else parts[1].lower()
        return needle in s_cmp
    # Pattern: [*, literal] -> endswith
    if len(parts) == 2 and parts[0] is SpecialChars.WILDCARD_MULTI and isinstance(parts[1], str):
        needle = parts[1] if case_sensitive else parts[1].lower()
        return s_cmp.endswith(needle)
    # Pattern: [literal, *] -> startswith
    if len(parts) == 2 and parts[1] is SpecialChars.WILDCARD_MULTI and isinstance(parts[0], str):
        needle = parts[0] if case_sensitive else parts[0].lower()
        return s_cmp.startswith(needle)
    # Pattern: [literal] -> exact
    if len(parts) == 1 and isinstance(parts[0], str):
        needle = parts[0] if case_sensitive else parts[0].lower()
        return s_cmp == needle
    return None


def _install_fast_sigma_matcher():
    """Patch sigma_engine._match_value with an exact O(n) fast path to avoid .* backtracking on long PowerShell cmdlines."""
    import sigma_engine
    from sigma.types import SigmaString
    if getattr(sigma_engine, "_fast_patched", False):
        return
    orig = sigma_engine._match_value
    def _wrapped(sigma_value, record_value, case_sensitive, windash):
        if isinstance(sigma_value, SigmaString) and record_value is not None and not windash:
            res = _fast_match_sigma_string(sigma_value, str(record_value), case_sensitive)
            if res is not None:
                return res
        return orig(sigma_value, record_value, case_sensitive, windash)
    sigma_engine._match_value = _wrapped
    sigma_engine._fast_patched = True



class SigmaDetector:
    """Real Sigma YAML rule matcher using pysigma + sigma_engine."""

    def __init__(self, rules_dir: Path, prefix: str = "win_"):
        _install_fast_sigma_matcher()
        all_rules, problems = load_rules(str(rules_dir))
        if prefix:
            # Filter to Windows rules by filename stem or product
            self.rules = [
                r for r in all_rules
                if getattr(r, "logsource", None) and getattr(r.logsource, "product", None) == "windows"
            ]
        else:
            self.rules = list(all_rules)
        self.problems = problems

    def predict(self, records: Sequence[dict]) -> np.ndarray:
        """Return binary array (1 = alert fired, 0 = no alert) per record."""
        out = np.zeros(len(records), dtype=int)
        for idx, rec in enumerate(records):
            for rule in self.rules:
                if rule_matches(rule, rec):
                    out[idx] = 1
                    break
        return out


def _tokenize_ws(text: str) -> List[str]:
    return [t for t in text.split() if t]


class IsolationForestDetector:
    """Unsupervised IsolationForest over TF-IDF cosine-distance & OOV features."""

    def __init__(
        self,
        mask_fn: Callable[[str], str],
        contamination: float = 0.05,
        seed: int = 42,
    ):
        self.mask_fn = mask_fn
        self.contamination = contamination
        self.seed = seed
        self.vec = TfidfVectorizer(
            lowercase=False,
            min_df=2,
            token_pattern=r"(?u)\S+",
            ngram_range=(1, 2),
        )
        self.vocab: set[str] = set()
        self.centroid: np.ndarray | None = None
        self.model: IsolationForest | None = None

    def _featurize(self, texts: Sequence[str], fit: bool = False) -> np.ndarray:
        masked = [self.mask_fn(t) for t in texts]
        if fit:
            X = self.vec.fit_transform(masked)
            self.vocab = set(self.vec.vocabulary_.keys())
            mean_vec = np.asarray(X.mean(axis=0)).ravel()
            norm = np.linalg.norm(mean_vec)
            self.centroid = mean_vec / norm if norm > 0 else mean_vec
        else:
            X = self.vec.transform(masked)

        # Cosine distance to normal centroid
        sims = np.asarray(X.dot(self.centroid)).ravel()
        cos_dist = 1.0 - sims

        # Token-level OOV ratio & length
        oov = np.zeros(len(masked), dtype=float)
        log_len = np.zeros(len(masked), dtype=float)
        for i, m in enumerate(masked):
            toks = _tokenize_ws(m)
            log_len[i] = math.log1p(len(toks))
            if toks:
                oov[i] = sum(1 for t in toks if t not in self.vocab) / len(toks)
            else:
                oov[i] = 1.0
        # Row L2 norm (drops to 0 when all tokens are OOV)
        row_norm = np.sqrt(np.asarray(X.multiply(X).sum(axis=1)).ravel())
        return np.column_stack([cos_dist, oov, 1.0 - row_norm, log_len])

    def fit(self, normal_texts: Sequence[str]) -> "IsolationForestDetector":
        F = self._featurize(normal_texts, fit=True)
        self.model = IsolationForest(
            n_estimators=200,
            contamination=self.contamination,
            random_state=self.seed,
        )
        self.model.fit(F)
        return self

    def predict(self, texts: Sequence[str]) -> np.ndarray:
        F = self._featurize(texts, fit=False)
        preds = self.model.predict(F)
        return (preds == -1).astype(int)


class PCADetector:
    """Unsupervised PCA / TruncatedSVD subspace reconstruction detector."""

    def __init__(
        self,
        mask_fn: Callable[[str], str],
        n_components: int = 16,
        quantile: float = 0.95,
        seed: int = 42,
    ):
        self.mask_fn = mask_fn
        self.n_components = n_components
        self.quantile = quantile
        self.seed = seed
        self.vec = TfidfVectorizer(
            lowercase=False,
            min_df=2,
            token_pattern=r"(?u)\S+",
            ngram_range=(1, 1),
        )
        self.vocab: set[str] = set()
        self.svd: TruncatedSVD | None = None
        self.threshold: float = 0.0

    def _scores(self, texts: Sequence[str], fit: bool = False) -> np.ndarray:
        masked = [self.mask_fn(t) for t in texts]
        if fit:
            X = self.vec.fit_transform(masked)
            self.vocab = set(self.vec.vocabulary_.keys())
            k = max(2, min(self.n_components, X.shape[1] - 1, X.shape[0] - 1))
            self.svd = TruncatedSVD(n_components=k, random_state=self.seed)
            Z = self.svd.fit_transform(X)
        else:
            X = self.vec.transform(masked)
            Z = self.svd.transform(X)

        X_dense = X.toarray()
        X_hat = self.svd.inverse_transform(Z)
        recon_err = np.sum((X_dense - X_hat) ** 2, axis=1)

        oov = np.zeros(len(masked), dtype=float)
        for i, m in enumerate(masked):
            toks = _tokenize_ws(m)
            oov[i] = (
                sum(1 for t in toks if t not in self.vocab) / len(toks)
                if toks
                else 1.0
            )
        return recon_err + 0.5 * oov

    def fit(self, normal_texts: Sequence[str]) -> "PCADetector":
        scores = self._scores(normal_texts, fit=True)
        self.threshold = float(np.quantile(scores, self.quantile))
        return self

    def predict(self, texts: Sequence[str]) -> np.ndarray:
        scores = self._scores(texts, fit=False)
        return (scores > self.threshold).astype(int)


class BigramLMDetector:
    """Unsupervised token-bigram negative log-likelihood detector (DeepLog-style)."""

    def __init__(
        self,
        mask_fn: Callable[[str], str],
        alpha: float = 0.1,
        quantile: float = 0.95,
    ):
        self.mask_fn = mask_fn
        self.alpha = alpha
        self.quantile = quantile
        self.unigrams: Counter[str] = Counter()
        self.bigrams: Counter[tuple[str, str]] = Counter()
        self.vocab_size: int = 1
        self.threshold: float = 0.0

    def _score_one(self, text: str) -> float:
        toks = ["<BOS>"] + _tokenize_ws(self.mask_fn(text)) + ["<EOS>"]
        nll = 0.0
        steps = max(1, len(toks) - 1)
        V = self.vocab_size + 1
        for a, b in zip(toks[:-1], toks[1:]):
            c_ab = self.bigrams.get((a, b), 0)
            c_a = self.unigrams.get(a, 0)
            prob = (c_ab + self.alpha) / (c_a + self.alpha * V)
            nll += -math.log(prob)
        return nll / steps

    def fit(self, normal_texts: Sequence[str]) -> "BigramLMDetector":
        self.unigrams.clear()
        self.bigrams.clear()
        for t in normal_texts:
            toks = ["<BOS>"] + _tokenize_ws(self.mask_fn(t)) + ["<EOS>"]
            for tok in toks:
                self.unigrams[tok] += 1
            for a, b in zip(toks[:-1], toks[1:]):
                self.bigrams[(a, b)] += 1
        self.vocab_size = len(self.unigrams)
        train_scores = np.array([self._score_one(t) for t in normal_texts], dtype=float)
        self.threshold = float(np.quantile(train_scores, self.quantile))
        return self

    def predict(self, texts: Sequence[str]) -> np.ndarray:
        scores = np.array([self._score_one(t) for t in texts], dtype=float)
        return (scores > self.threshold).astype(int)
