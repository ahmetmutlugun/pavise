# Resolve and download ~12 recent minor releases per SDK, in parallel.
import hashlib,json,subprocess,sys,re,os
from concurrent.futures import ThreadPoolExecutor as P
root=sys.argv[1]; N=12
pods="AppLovinSDK UnityAds IronSourceSDK VungleAds MintegralAdSDK BigoADS Smartlook FullStory".split()
def curl(*a): return subprocess.run(["curl","-sfL","-A","claude-code-client",*a],capture_output=True)
key=lambda v:[int(x) for x in v.split(".")]
def resolve(a):
    p,v=a; h=hashlib.md5(p.encode()).hexdigest()
    try: d=json.loads(curl("--max-time","20",f"https://cdn.cocoapods.org/Specs/{h[0]}/{h[1]}/{h[2]}/{p}/{v}/{p}.podspec.json").stdout)
    except Exception: return None
    u=d.get("source",{}).get("http"); return (p,v,u) if u and "bintray" not in u else None
def get(t):
    p,v,u=t; ext=".zip" if u.endswith(".zip") else ".tar"; f=f"{root}/dl/{p}@{v}{ext}"
    if not os.path.exists(f):
        r=curl("--max-time","100","--max-filesize","90000000",u,"-o",f+".part")
        if r.returncode: return f"{p}@{v} FAILED {r.returncode}"
        os.rename(f+".part",f)
    return f"{p}@{v} ok {os.path.getsize(f)/1e6:.0f}MB"
c=[]
for p in pods:
    s="_".join(hashlib.md5(p.encode()).hexdigest()[:3])
    line=[l for l in open(f"{root}/specs/all_pods_versions_{s}.txt") if l.startswith(p+"/")][0].strip()
    m={}
    for v in sorted((v for v in line.split("/")[1:] if re.fullmatch(r"\d+(\.\d+)+",v)),key=key): m[tuple(key(v)[:2])]=v
    c+=[(p,v) for v in list(m.values())[-N:]]
with P(16) as x: t=[r for r in x.map(resolve,c) if r]
print(len(t),"resolved")
with P(12) as x:
    for r in x.map(get,t): print(r)
