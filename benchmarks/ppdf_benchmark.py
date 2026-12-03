"""Synthetic staged PPDF surrogate: AES-GCM records and HMAC blind index.
Not homomorphic encryption. Run: python ppdf_benchmark.py > ppdf_results.csv
"""
import csv, hashlib, hmac, os, platform, random, statistics, sys, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import __version__

def corpus(n):
    r=random.Random(20260910+n); out=[]
    for i in range(n):
        relevant=r.random()<.05; sensitive=r.random()<.30
        a=relevant or r.random()<.20; b=relevant or r.random()<.10
        words=['record',str(i)]+(['invoice'] if a else [])+(['transfer'] if b else [])+(['private'] if sensitive else [])
        out.append((' '.join(words).encode(),relevant,sensitive))
    return out

def run(rows,mode):
    start=time.perf_counter_ns(); key=AESGCM.generate_key(bit_length=256); aes=AESGCM(key); ik=os.urandom(32)
    tag=lambda w:hmac.digest(ik,w,'sha256')
    q=[b'invoice',b'transfer']; qt=[tag(w) for w in q]; prepared=time.perf_counter_ns()
    candidates=[]; size=0
    for i,(data,_,_) in enumerate(rows):
        words=set(data.split())
        if mode=='staged' and not any(w in words for w in q): continue
        if mode=='plain': candidates.append((i,data,words)); size+=len(data)
        else:
            nonce=os.urandom(12); enc=nonce+aes.encrypt(nonce,data,i.to_bytes(8,'big'))
            tags={tag(w) for w in q if w in words} # fixed vocabulary, leaks presence
            candidates.append((i,enc,tags)); size+=len(enc)+32*len(tags)
    preserved=time.perf_counter_ns()
    hits=[(i,d) for i,d,t in candidates if all(w in t for w in (q if mode=='plain' else qt))]
    queried=time.perf_counter_ns()
    if mode!='plain':
        for i,d in hits: assert aes.decrypt(d[:12],d[12:],i.to_bytes(8,'big'))==rows[i][0]
    end=time.perf_counter_ns(); ids={i for i,_ in hits}; truth={i for i,(_,r,_) in enumerate(rows) if r}
    tp=len(ids&truth); exposure=sum(rows[i][2] and not rows[i][1] for i in ids)
    return [len(candidates),len(ids),tp,exposure,size,sum(len(d) for d,_,_ in rows),*[round((b-a)/1e6,6) for a,b in [(start,prepared),(prepared,preserved),(preserved,queried),(queried,end),(start,end)]]]

if __name__=='__main__':
    print(f'{platform.platform()} Python {platform.python_version()} cryptography {__version__}',file=sys.stderr)
    w=csv.writer(sys.stdout); w.writerow(['n','mode','repeat','candidates','hits','tp','unrelated_sensitive_released','stored_bytes','plain_bytes','prep_ms','preserve_ms','query_ms','release_ms','total_ms','truth'])
    for n in [1000,5000,10000]:
        rows=corpus(n); truth=sum(r for _,r,_ in rows); order=['plain','full','staged']
        for m in order: run(rows,m)
        for rep in range(20):
            for m in random.Random(rep).sample(order,3): w.writerow([n,m,rep,*run(rows,m),truth])
