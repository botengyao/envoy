"""Paired CPU-time comparison. usage: ab.py reps min_time out.json name=binary[:og] ...
Each rep runs every arm back to back per case in rotating order; ratios are to the first arm."""
import sys, subprocess, json, statistics, random, re
reps=int(sys.argv[1]); mt=sys.argv[2]; out=sys.argv[3]
arms=[]
for a in sys.argv[4:]:
    n,b=a.split('=',1); b,og=b.rsplit(':',1); arms.append((n,b,og))
cases={
 'headers/1':'streams:1/req:0/resp:0/writes:0/trailers:0',
 'headers/100':'streams:100/req:0/resp:0/writes:0/trailers:0',
 'unary/1':'streams:1/req:256/resp:1024/writes:1/trailers:1',
 'unary/100':'streams:100/req:256/resp:1024/writes:1/trailers:1',
 'stream/10x100':'streams:10/req:256/resp:6400/writes:100/trailers:1',
 'download/1M':'streams:1/req:0/resp:1048576/writes:16/trailers:0',
 'upload/1M':'streams:1/req:1048576/resp:0/writes:0/trailers:0'}
def run(b,og,c):
    r=subprocess.run([b,f'--benchmark_filter=^codecRoundTrip/og:{og}/{c}$',f'--benchmark_min_time={mt}s','--benchmark_format=json'],capture_output=True,text=True)
    s=r.stdout; j=json.loads(s[s.index('{'):s.rindex('}')+1])
    return j['benchmarks'][0]['cpu_time']
data={c:{a[0]:[] for a in arms} for c in cases}
for r in range(reps):
    for cn,c in cases.items():
        k=r%len(arms); order=arms[k:]+arms[:k]
        if r%2: order=order[::-1]
        for n,b,og in order: data[cn][n].append(run(b,og,c))
json.dump(data,open(out,'w'))
def ci(x):
    random.seed(1); m=sorted(statistics.median(random.choices(x,k=len(x))) for _ in range(4000))
    return m[100],m[3899]
base=arms[0][0]
print(f"{'case':15}{base+' ns':>12}"+''.join(f"{n+' vs '+base:>34}" for n,_,_ in arms[1:]))
for cn in cases:
    l=f"{cn:15}{statistics.median(data[cn][base]):12.0f}"
    for n,_,_ in arms[1:]:
        x=[(b/a-1)*100 for a,b in zip(data[cn][base],data[cn][n])]
        lo,hi=ci(x); l+=f"{statistics.median(x):+10.1f}% [{lo:+.1f},{hi:+.1f}]".rjust(34)
    print(l)
