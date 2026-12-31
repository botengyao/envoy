"""Paired CPU-time comparison. usage: ab.py reps min_time out.json name=binary[:og] ...
Each rep runs every arm back to back per pattern in rotating order; ratios are to the first arm. ONLY=a,b selects patterns."""
import os, sys, subprocess, json, statistics, random
reps=int(sys.argv[1]); mt=sys.argv[2]; out=sys.argv[3]
arms=[]
for a in sys.argv[4:]:
    n,b=a.split('=',1); b,og=b.rsplit(':',1); arms.append((n,b,og))
names="minimal headers headers_100_streams unary unary_100_streams browser issue_40070 many_headers server_stream client_stream download upload download_64k_window new_connections".split()
only=os.environ.get('ONLY','').split(',') if os.environ.get('ONLY') else names
cases={n:f'pattern:{names.index(n)}' for n in only}
def bench(b,og,c,min_time):
    r=subprocess.run([b,f'--benchmark_filter=^codecRoundTrip/og:{og}/{c}$',f'--benchmark_min_time={min_time}','--benchmark_format=json'],capture_output=True,text=True)
    s=r.stdout; return json.loads(s[s.index('{'):s.rindex('}')+1])['benchmarks'][0]
# A fixed number of iterations skips the calibration of the benchmark library in every run.
iterations={}
def run(b,og,c):
    if c not in iterations: iterations[c]=max(1,int(float(mt)*1e9/bench(b,og,c,'0.02s')['cpu_time']))
    return bench(b,og,c,f'{iterations[c]}x')['cpu_time']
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
print(f"{'case':20}{base+' ns':>12}"+''.join(f"{n+' vs '+base:>34}" for n,_,_ in arms[1:]))
for cn in cases:
    l=f"{cn:20}{statistics.median(data[cn][base]):12.0f}"
    for n,_,_ in arms[1:]:
        x=[(b/a-1)*100 for a,b in zip(data[cn][base],data[cn][n])]
        lo,hi=ci(x); l+=f"{statistics.median(x):+10.1f}% [{lo:+.1f},{hi:+.1f}]".rjust(34)
    print(l)
