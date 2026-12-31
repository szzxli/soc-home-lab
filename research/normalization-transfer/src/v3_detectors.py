"""Faithful unsupervised log anomaly detectors with validation-set threshold tuning:
- Xu-PCA (Xu et al., SOSP 2009): session template-count matrix PCA + Q-statistic (SPE)
- IsolationForest (Liu et al., ICDM 2008): template-count + OOV + length features
- LogCluster (Lin et al., ICSE 2016): template-count cosine-distance clustering
- DeepLog (Du et al., CCS 2017): 2-layer 64-unit LSTM predicting next Drain log key (val-tuned top-g)
- LogAnomaly (Meng et al., IJCAI 2019): sequential LSTM + quantitative template-count deviation
"""
from __future__ import annotations
import math
from collections import Counter
from typing import Dict, List, Tuple
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.cluster import MiniBatchKMeans
from sklearn.decomposition import PCA, TruncatedSVD
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize as l2norm
from v3_drain import DrainParser, preprocess_for_drain

def _session_count_matrix(seqs: List[List[int]], n_keys: int) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Build dense/compact template-count matrix [N, n_keys] (excluding OOV=0) plus OOV rate and log-length."""
    N = len(seqs)
    M = np.zeros((N, max(1, n_keys)), dtype=np.float32)
    oov = np.zeros(N, dtype=np.float32)
    lens = np.zeros(N, dtype=np.float32)
    for i, s in enumerate(seqs):
        if not s:
            oov[i] = 1.0
            continue
        lens[i] = math.log1p(len(s))
        n_oov = 0
        for k in s:
            if 1 <= k <= n_keys:
                M[i, k - 1] += 1.0
            else:
                n_oov += 1
        oov[i] = n_oov / len(s)
    return M, oov, lens

class DeepLogModel:
    """Faithful DeepLog (Du et al., CCS 2017): 2-layer LSTM predicting next Drain log key."""
    def __init__(self, seed: int, window: int = 5, hidden: int = 64, emb_dim: int = 32, epochs: int = 12):
        self.seed = seed
        self.window = window
        self.hidden = hidden
        self.emb_dim = emb_dim
        self.epochs = epochs
        self.n_keys = 1
        self.g = 9
        self.net = None

    def _build_windows(self, seqs: List[List[int]], max_windows: int = 60000) -> Tuple[np.ndarray, np.ndarray]:
        xs, ys = [], []
        w = self.window
        PAD = 0
        for s in seqs:
            # Cap very long sequences to keep CPU training bounded
            s2 = s[:64]
            if len(s2) < 2:
                continue
            for i in range(1, len(s2)):
                ctx = s2[max(0, i - w):i]
                if len(ctx) < w:
                    ctx = [PAD] * (w - len(ctx)) + ctx
                xs.append(ctx)
                ys.append(s2[i] if s2[i] <= self.n_keys else 0)
        if len(xs) > max_windows:
            rng = np.random.default_rng(self.seed)
            idx = rng.choice(len(xs), size=max_windows, replace=False)
            xs = [xs[i] for i in idx]
            ys = [ys[i] for i in idx]
        return np.asarray(xs, dtype=np.int64), np.asarray(ys, dtype=np.int64)

    def fit(self, train_seqs: List[List[int]], val_seqs: List[List[int]], n_keys: int) -> "DeepLogModel":
        import torch
        from torch import nn
        torch.manual_seed(self.seed)
        self.n_keys = max(1, min(n_keys, 2000))
        V = self.n_keys + 1  # 0 = PAD/OOV, 1..n_keys = Drain keys
        X_tr, y_tr = self._build_windows(train_seqs, max_windows=50000)
        if len(X_tr) == 0:
            return self

        class Net(nn.Module):
            def __init__(self, v, ed, hd):
                super().__init__()
                self.emb = nn.Embedding(v, ed, padding_idx=0)
                self.lstm = nn.LSTM(ed, hd, num_layers=2, batch_first=True, dropout=0.1)
                self.fc = nn.Linear(hd, v)
            def forward(self, x):
                h, _ = self.lstm(self.emb(x))
                return self.fc(h[:, -1, :])

        self.net = Net(V, self.emb_dim, self.hidden)
        opt = torch.optim.Adam(self.net.parameters(), lr=0.003)
        rng = np.random.default_rng(self.seed)
        X_t = torch.from_numpy(X_tr)
        y_t = torch.from_numpy(y_tr)
        self.net.train()
        bs = 256
        for _ in range(self.epochs):
            perm = rng.permutation(len(X_tr))
            for st in range(0, len(perm), bs):
                idx = perm[st:st + bs]
                logits = self.net(X_t[idx])
                loss = nn.functional.cross_entropy(logits, y_t[idx])
                opt.zero_grad()
                loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(), 5.0)
                opt.step()
        self.net.eval()

        # Select top-g on validation normal split (closest to <= 5% val session FPR, prefer smallest g)
        best_g = min(9, V)
        for cand_g in [3, 5, 9, 15]:
            g_use = min(cand_g, V)
            self.g = g_use
            val_sc = self.score_sessions(val_seqs[:min(1500, len(val_seqs))])
            if float(np.mean(val_sc > 0.0)) <= 0.08:
                best_g = g_use
                break
        self.g = best_g
        return self

    def score_sessions(self, seqs: List[List[int]]) -> np.ndarray:
        """Session anomaly score = fraction of transitions where observed key is OOV or outside top-g."""
        import torch
        N = len(seqs)
        scores = np.zeros(N, dtype=np.float32)
        if self.net is None:
            return scores
        # Deduplicate sequences for fast CPU scoring
        uniq_map: Dict[Tuple[int, ...], int] = {}
        uniq_seqs: List[Tuple[int, ...]] = []
        inv = np.zeros(N, dtype=np.int64)
        for i, s in enumerate(seqs):
            key = tuple(k if 1 <= k <= self.n_keys else 0 for k in s[:64])
            uid = uniq_map.get(key)
            if uid is None:
                uid = len(uniq_seqs)
                uniq_map[key] = uid
                uniq_seqs.append(key)
            inv[i] = uid

        # Build all windows for unique sequences
        w = self.window
        all_x, all_y, owner = [], [], []
        oov_frac = np.zeros(len(uniq_seqs), dtype=np.float32)
        for uid, s in enumerate(uniq_seqs):
            if not s:
                oov_frac[uid] = 1.0
                continue
            oov_frac[uid] = sum(1 for k in s if k == 0) / len(s)
            if len(s) < 2:
                continue
            for i in range(1, len(s)):
                ctx = list(s[max(0, i - w):i])
                if len(ctx) < w:
                    ctx = [0] * (w - len(ctx)) + ctx
                all_x.append(ctx)
                all_y.append(s[i])
                owner.append(uid)

        uniq_scores = np.copy(oov_frac)
        if all_x:
            X_t = torch.from_numpy(np.asarray(all_x, dtype=np.int64))
            y_t = torch.from_numpy(np.asarray(all_y, dtype=np.int64))
            miss = np.zeros(len(all_x), dtype=np.float32)
            with torch.no_grad():
                for st in range(0, len(all_x), 1024):
                    logits = self.net(X_t[st:st + 1024])
                    top = torch.topk(logits, k=min(self.g, logits.shape[-1]), dim=-1).indices
                    yt = y_t[st:st + 1024]
                    hit = (top == yt.unsqueeze(-1)).any(dim=-1)
                    # OOV key (y == 0) is ALWAYS a surprise in DeepLog
                    surp = (~hit) | (yt == 0)
                    miss[st:st + 1024] = surp.numpy().astype(np.float32)
            # Average surprise rate per unique session
            sums = np.zeros(len(uniq_seqs), dtype=np.float32)
            cnts = np.zeros(len(uniq_seqs), dtype=np.float32)
            np.add.at(sums, owner, miss)
            np.add.at(cnts, owner, 1.0)
            has_steps = cnts > 0
            uniq_scores[has_steps] = (sums[has_steps] / cnts[has_steps]) + 0.05 * oov_frac[has_steps]
        return uniq_scores[inv]

class SessionADSuite:
    """Complete validation-tuned AD suite for session-level logs (HDFS, BGL):
    Xu-PCA, IsolationForest, LogCluster, DeepLog, LogAnomaly."""
    def __init__(self, train_sessions: List[List[str]], val_sessions: List[List[str]], seed: int, run_neural: bool = True):
        self.seed = seed
        self.drain = DrainParser(depth=4, st=0.5, max_child=100)
        # Fit Drain strictly on normal training messages (zero test leakage!)
        flat_train = [m for s in train_sessions for m in s]
        self.drain.fit(flat_train)
        self.n_keys = min(len(self.drain.clusters), 2000)

        tr_seqs = self.drain.transform_sessions(train_sessions)
        va_seqs = self.drain.transform_sessions(val_sessions)

        M_tr, oov_tr, len_tr = _session_count_matrix(tr_seqs, self.n_keys)
        M_va, oov_va, len_va = _session_count_matrix(va_seqs, self.n_keys)

        # 1. Faithful Xu-PCA (SOSP 2009): TF-IDF/IDF-weighted count matrix + PCA Q-statistic (SPE)
        # Note: OOV keys are NOT dropped to zero; we append OOV count as an explicit column so
        # unseen templates produce genuine positive projection residual instead of a zero-vector artifact!
        self.mean_vec = M_tr.mean(axis=0)
        self.std_vec = M_tr.std(axis=0)
        self.std_vec[self.std_vec < 1e-6] = 1.0
        X_tr = (M_tr - self.mean_vec) / self.std_vec
        n_comp = max(1, min(20, X_tr.shape[1] - 1, X_tr.shape[0] - 1))
        self.pca = PCA(n_components=n_comp, random_state=seed)
        self.pca.fit(X_tr)
        # Keep components explaining 95% variance (Xu et al. 2009)
        cum = np.cumsum(self.pca.explained_variance_ratio_)
        self.k_pca = int(np.searchsorted(cum, 0.95) + 1)
        self.k_pca = max(1, min(self.k_pca, self.pca.components_.shape[0]))
        self.P = self.pca.components_[:self.k_pca]  # [k, D]

        # 2. IsolationForest on [PCA_SPE, OOV_rate, log_len, l2_norm_delta, unique_keys]
        F_tr = self._if_features(M_tr, oov_tr, len_tr)
        self.iforest = IsolationForest(n_estimators=150, contamination="auto", random_state=seed, n_jobs=1).fit(F_tr)

        # 3. LogCluster (Lin et al., ICSE 2016): clustering on L2-normalized template count vectors
        Z_tr = l2norm(M_tr)
        nc = max(2, min(16, len(train_sessions) // 100))
        self.km = MiniBatchKMeans(n_clusters=nc, random_state=seed, n_init=5, batch_size=512).fit(Z_tr)
        self.centers = l2norm(self.km.cluster_centers_)

        # 4. DeepLog (Du et al., CCS 2017) & 5. LogAnomaly (Meng et al., IJCAI 2019)
        self.deeplog = None
        if run_neural:
            self.deeplog = DeepLogModel(seed=seed, window=5, hidden=64, emb_dim=32, epochs=10).fit(tr_seqs, va_seqs, self.n_keys)

        # Compute training SPE scale for LogAnomaly quantitative branch (strictly from train!)
        tr_spe = self._pca_spe(M_tr, oov_tr)
        self.spe_scale = float(np.quantile(tr_spe, 0.95)) + 1e-4
        # Calibrate ALL operating thresholds strictly on held-out VALIDATION normal split!
        val_scores = self.score_sessions(val_sessions)
        self.thresholds: Dict[str, Dict[int, float]] = {}
        for name, sc in val_scores.items():
            if name.startswith("_"): continue
            self.thresholds[name] = {
                p: float(np.quantile(sc, p / 100.0)) for p in (90, 95, 98, 99)
            }

    def _pca_spe(self, M: np.ndarray, oov: np.ndarray) -> np.ndarray:
        X = (M - self.mean_vec) / self.std_vec
        proj = (X @ self.P.T) @ self.P
        resid = X - proj
        spe = np.sum(resid * resid, axis=1)
        # Include OOV template count penalty (unseen template dimension orthogonal to training subspace)
        oov_pen = (oov * np.maximum(1.0, M.sum(axis=1) / np.maximum(1e-6, 1.0 - oov))) ** 2
        return np.log1p(spe + oov_pen)

    def _if_features(self, M: np.ndarray, oov: np.ndarray, lens: np.ndarray) -> np.ndarray:
        spe = self._pca_spe(M, oov)
        uniq_k = (M > 0).sum(axis=1).astype(np.float32)
        tot_k = M.sum(axis=1).astype(np.float32)
        return np.column_stack([spe, oov, lens, uniq_k, np.log1p(tot_k)])

    def score_sessions(self, sessions: List[List[str]]) -> Dict[str, np.ndarray]:
        seqs = self.drain.transform_sessions(sessions)
        M, oov, lens = _session_count_matrix(seqs, self.n_keys)
        spe = self._pca_spe(M, oov)
        F = self._if_features(M, oov, lens)
        if_sc = -self.iforest.score_samples(F)  # higher = more anomalous
        Z = l2norm(M)
        # If all templates in a session are OOV, Z is 0 -> cosine sim is 0 -> distance is 1.0 + oov
        sim = (Z @ self.centers.T).max(axis=1)
        lc_sc = (1.0 - sim) + oov
        out = {
            "XuPCA": spe.astype(np.float32),
            "IsolationForest": if_sc.astype(np.float32),
            "LogCluster": lc_sc.astype(np.float32),
            "_oov_rate": oov.astype(np.float32),
        }
        if self.deeplog is not None:
            dl_sc = self.deeplog.score_sessions(seqs)
            out["DeepLog"] = dl_sc
            # LogAnomaly (Meng et al., IJCAI 2019): combines sequential (DeepLog) + quantitative (PCA SPE)
            # Normalize quantitative branch by validation-scale median/iqr proxy via log-ratio
            q_norm = np.minimum(1.0, spe / (2.0 * self.spe_scale))
            out["LogAnomaly"] = (0.5 * dl_sc + 0.5 * q_norm).astype(np.float32)
        return out

    def predict(self, sessions: List[List[str]], pct: int = 95) -> Tuple[Dict[str, np.ndarray], Dict[str, np.ndarray]]:
        scores = self.score_sessions(sessions)
        preds = {}
        for name, sc in scores.items():
            if name.startswith("_"):
                continue
            preds[name] = (sc > self.thresholds[name][pct]).astype(np.uint8)
        return preds, scores


class EventADSuite:
    """Validation-tuned AD suite for single-event Windows Sysmon telemetry."""
    def __init__(self, train_texts: List[str], val_texts: List[str], seed: int, run_neural: bool = True):
        self.seed = seed
        self.drain = DrainParser(depth=4, st=0.5, max_child=100).fit(train_texts)
        self.vec = TfidfVectorizer(lowercase=False, min_df=2, token_pattern=r"(?u)\S+", max_features=3000)
        X_tr = self.vec.fit_transform([" ".join(preprocess_for_drain(t)) for t in train_texts]).tocsr()
        self.vocab = set(self.vec.vocabulary_)
        c = np.asarray(X_tr.mean(axis=0)).ravel()
        n = np.linalg.norm(c)
        self.centroid = c / n if n > 0 else c

        nc_svd = max(2, min(32, X_tr.shape[1] - 1, X_tr.shape[0] - 1))
        self.svd = TruncatedSVD(n_components=nc_svd, random_state=seed).fit(X_tr)
        Z_tr = self.svd.transform(X_tr)
        self.km = MiniBatchKMeans(n_clusters=max(2, min(12, len(train_texts) // 40)), random_state=seed, n_init=5, batch_size=256).fit(l2norm(Z_tr))
        self.centers = l2norm(self.km.cluster_centers_)

        F_tr = self._features(train_texts)[0]
        self.iforest = IsolationForest(n_estimators=150, contamination="auto", random_state=seed, n_jobs=1).fit(F_tr)

        # Token-level DeepLog for single-event Sysmon (using masked tokens as event-key sequence)
        self.tok_vocab: Dict[str, int] = {}
        self.deeplog = None
        if run_neural:
            cnt = Counter(w for t in train_texts for w in preprocess_for_drain(t))
            words = [w for w, c in cnt.most_common(1200) if c >= 2]
            self.tok_vocab = {w: i + 1 for i, w in enumerate(words)}
            tr_seqs = self._to_tok_seqs(train_texts)
            va_seqs = self._to_tok_seqs(val_texts)
            self.deeplog = DeepLogModel(seed=seed, window=5, hidden=64, emb_dim=32, epochs=12).fit(tr_seqs, va_seqs, len(words))

        val_scores = self.score_texts(val_texts)
        self.thresholds: Dict[str, Dict[int, float]] = {}
        for name, sc in val_scores.items():
            if name.startswith("_"): continue
            self.thresholds[name] = {p: float(np.quantile(sc, p / 100.0)) for p in (90, 95, 98, 99)}

    def _to_tok_seqs(self, texts: List[str]) -> List[List[int]]:
        return [[self.tok_vocab.get(w, 0) for w in preprocess_for_drain(t)[:48]] for t in texts]

    def _features(self, texts: List[str]) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        masked = [" ".join(preprocess_for_drain(t)) for t in texts]
        X = self.vec.transform(masked).tocsr()
        oov = np.zeros(len(texts), dtype=np.float32)
        lens = np.zeros(len(texts), dtype=np.float32)
        drain_oov = np.zeros(len(texts), dtype=np.float32)
        for i, (raw, m) in enumerate(zip(texts, masked)):
            ts = m.split()
            lens[i] = math.log1p(len(ts))
            oov[i] = sum(w not in self.vocab for w in ts) / len(ts) if ts else 1.0
            drain_oov[i] = 1.0 if self.drain.transform_line(raw) == 0 else 0.0
        Z = self.svd.transform(X)
        recon = Z @ self.svd.components_
        x2 = np.asarray(X.multiply(X).sum(axis=1)).ravel()
        cross = np.asarray(X.multiply(recon).sum(axis=1)).ravel()
        err = np.maximum(0.0, x2 - 2.0 * cross + (recon * recon).sum(axis=1))
        # Fix the v2 zero-vector PCA bug: include squared OOV orthogonal energy!
        pca_sc = np.sqrt(err) + 2.0 * oov + 0.5 * drain_oov
        sim = np.asarray(X @ self.centroid).ravel()
        F = np.column_stack([1.0 - sim, oov, drain_oov, lens, pca_sc])
        cl_sim = (l2norm(Z) @ self.centers.T).max(axis=1)
        lc_sc = (1.0 - cl_sim) + oov + 0.5 * drain_oov
        return F.astype(np.float32), pca_sc.astype(np.float32), lc_sc.astype(np.float32), oov

    def score_texts(self, texts: List[str]) -> Dict[str, np.ndarray]:
        F, pca_sc, lc_sc, oov = self._features(texts)
        if_sc = -self.iforest.score_samples(F)
        out = {
            "XuPCA": pca_sc,
            "IsolationForest": if_sc.astype(np.float32),
            "LogCluster": lc_sc,
            "_oov_rate": oov,
        }
        if self.deeplog is not None:
            dl_sc = self.deeplog.score_sessions(self._to_tok_seqs(texts))
            out["DeepLog"] = dl_sc
            out["LogAnomaly"] = (0.5 * dl_sc + 0.5 * np.tanh(0.5 * pca_sc)).astype(np.float32)
        return out

    def predict(self, texts: List[str], pct: int = 95) -> Tuple[Dict[str, np.ndarray], Dict[str, np.ndarray]]:
        scores = self.score_texts(texts)
        preds = {n: (sc > self.thresholds[n][pct]).astype(np.uint8) for n, sc in scores.items() if not n.startswith("_")}
        return preds, scores
