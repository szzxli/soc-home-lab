
"""CPU detectors for the revised study: IF, PCA, LogCluster-style, and a small LSTM."""
from __future__ import annotations
import math, re
from collections import Counter
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.cluster import MiniBatchKMeans
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize as l2norm

def mask(text: str) -> str:
    s=re.sub(r"\{[0-9a-fA-F-]{36}\}","GUIDVAL",text)
    s=re.sub(r"0x[0-9a-fA-F]+","HEXVAL",s)
    s=re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b","ADDRVAL",s)
    s=re.sub(r"\b[Rr]\d+-[Mm]\d+-[Nn]\w+-[A-Za-z]:[Jj]\d+-[Uu]\d+\b","NODEVAL",s)
    return re.sub(r"\d+","NUMVAL",s)

class TextFeatures:
    def __init__(self):
        self.vec=TfidfVectorizer(lowercase=False,min_df=2,token_pattern=r"(?u)\S+",ngram_range=(1,1))
    def fit(self,texts):
        X=self.vec.fit_transform([mask(t) for t in texts]).tocsr()
        self.vocab=set(self.vec.vocabulary_)
        c=np.asarray(X.mean(axis=0)).ravel()
        n=np.linalg.norm(c)
        self.centroid=c/n if n else c
        return X
    def transform(self,texts):
        ms=[mask(t) for t in texts]
        X=self.vec.transform(ms).tocsr()
        oov=np.zeros(len(ms)); lens=np.zeros(len(ms))
        for i,m in enumerate(ms):
            ts=m.split(); lens[i]=math.log1p(len(ts))
            oov[i]=sum(t not in self.vocab for t in ts)/len(ts) if ts else 1.0
        return X,oov,lens

class LSTMDetector:
    def __init__(self,seed):
        self.seed=seed
    def _batch(self,texts):
        import torch
        seqs=[]
        for t in texts:
            ts=mask(t).split()
            # Keep beginning and end of long sessions.
            if len(ts)>48: ts=ts[:24]+ts[-24:]
            ids=[2]+[self.vocab.get(x,1) for x in ts]+[3]
            seqs.append(ids)
        L=max(len(s) for s in seqs)
        a=np.zeros((len(seqs),L),dtype=np.int64)
        for i,s in enumerate(seqs): a[i,:len(s)]=s
        return torch.from_numpy(a)
    def fit(self,texts):
        import torch
        from torch import nn
        torch.manual_seed(self.seed)
        cnt=Counter(w for t in texts for w in mask(t).split())
        words=[w for w,c in cnt.most_common(1500) if c>=2]
        self.vocab={w:i+4 for i,w in enumerate(words)}
        V=len(words)+4
        class Net(nn.Module):
            def __init__(self):
                super().__init__()
                self.emb=nn.Embedding(V,16,padding_idx=0)
                self.lstm=nn.LSTM(16,24,batch_first=True)
                self.out=nn.Linear(24,V)
            def forward(self,x):
                h,_=self.lstm(self.emb(x))
                return self.out(h)
        self.net=Net()
        opt=torch.optim.Adam(self.net.parameters(),lr=0.02)
        data=self._batch(texts)
        rng=np.random.default_rng(self.seed)
        self.net.train()
        for epoch in range(6):
            order=rng.permutation(len(texts))
            for st in range(0,len(order),128):
                b=data[order[st:st+128]]
                # Trim unused padding in this batch.
                n=int((b!=0).sum(dim=1).max())
                b=b[:,:n]
                logits=self.net(b[:,:-1])
                loss=nn.functional.cross_entropy(logits.reshape(-1,V),b[:,1:].reshape(-1),ignore_index=0)
                opt.zero_grad(); loss.backward()
                nn.utils.clip_grad_norm_(self.net.parameters(),5.0)
                opt.step()
        self.net.eval()
        return self
    def scores(self,texts):
        import torch
        out=[]
        with torch.no_grad():
            for st in range(0,len(texts),256):
                b=self._batch(texts[st:st+256])
                logits=self.net(b[:,:-1]); y=b[:,1:]
                valid=(y!=0)
                # DeepLog-style: a step is surprising if the observed token is outside top-g candidates.
                top=torch.topk(logits,k=min(9,logits.shape[-1]),dim=-1).indices
                miss=(top!=y.unsqueeze(-1)).all(dim=-1)&valid
                nll=torch.nn.functional.cross_entropy(logits.reshape(-1,logits.shape[-1]),y.reshape(-1),ignore_index=0,reduction="none").reshape(y.shape)
                den=valid.sum(dim=1).clamp(min=1)
                score=(0.5*miss.sum(dim=1)/den + 0.5*(nll*valid).sum(dim=1)/den/10.0)
                out.extend(score.cpu().numpy().tolist())
        return np.asarray(out)

class Suite:
    """Fit four detectors on one training split; deduplicate identical evaluation strings."""
    names=["IsolationForest","PCA","LogCluster","LSTM"]
    def __init__(self,train,seed,neural=True):
        self.feat=TextFeatures()
        self.feat.fit(train)
        X,oov,lens=self.feat.transform(train)
        k=max(2,min(16,X.shape[1]-1,X.shape[0]-1))
        self.svd=TruncatedSVD(n_components=k,random_state=seed,n_iter=5).fit(X)
        Z=self.svd.transform(X)
        nc=max(2,min(12,len(train)//20))
        self.km=MiniBatchKMeans(n_clusters=nc,random_state=seed,n_init=3,batch_size=256)
        self.km.fit(Z)
        base=self._base(X,oov,lens)
        self.iforest=IsolationForest(n_estimators=100,contamination=0.05,random_state=seed,n_jobs=1).fit(base["if"])
        self.th={}
        for n in ["PCA","LogCluster"]:
            self.th[n]=float(np.quantile(base[n],0.95))
        self.lstm=None
        if neural:
            self.lstm=LSTMDetector(seed).fit(train)
            self.th["LSTM"]=float(np.quantile(self.lstm.scores(train),0.95))
    def _base(self,X,oov,lens):
        Z=self.svd.transform(X)
        # Reconstruction residual, computed without densifying the full matrix.
        recon=Z @ self.svd.components_
        x2=np.asarray(X.multiply(X).sum(axis=1)).ravel()
        cross=np.asarray(X.multiply(recon).sum(axis=1)).ravel()
        err=np.maximum(0.0,x2-2*cross+(recon*recon).sum(axis=1))
        sim=np.asarray(X @ self.feat.centroid).ravel()
        F=np.column_stack([1-sim,oov,1-np.sqrt(x2),lens])
        # LogCluster-style: distance to the nearest cluster learned from normal logs.
        A=l2norm(Z); C=l2norm(self.km.cluster_centers_)
        cluster=1-(A@C.T).max(axis=1)+oov
        return {"if":F,"PCA":err+0.5*oov,"LogCluster":cluster}
    def predict(self,texts):
        uniq=list(dict.fromkeys(texts))
        index={t:i for i,t in enumerate(uniq)}
        inv=np.fromiter((index[t] for t in texts),dtype=int,count=len(texts))
        X,oov,lens=self.feat.transform(uniq)
        b=self._base(X,oov,lens)
        out={"IsolationForest":(self.iforest.predict(b["if"])==-1).astype(np.uint8)}
        for n in ["PCA","LogCluster"]:
            out[n]=(b[n]>self.th[n]).astype(np.uint8)
        if self.lstm is not None:
            out["LSTM"]=(self.lstm.scores(uniq)>self.th["LSTM"]).astype(np.uint8)
        return {k:v[inv] for k,v in out.items()}
