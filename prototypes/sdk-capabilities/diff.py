import json,os,sys,collections
root=sys.argv[1]; g=collections.defaultdict(list)
for f in os.listdir(root+"/facts"):
    p,v=f[:-5].split("@"); g[p].append(v)
tot=q=capn=0
for p in sorted(g):
    vs=sorted(g[p],key=lambda v:[int(x) for x in v.split(".")]); prev=None
    print("==",p)
    for v in vs:
        d=json.load(open(f"{root}/facts/{p}@{v}.json"))
        if d.get("error"): print(v,"ERR");prev=None;continue
        if prev:
            tot+=1
            a=sorted(set(d["caps"])-set(prev["caps"])); r=sorted(set(prev["caps"])-set(d["caps"]))
            ha=sorted(set(d["hosts"])-set(prev["hosts"])); 
            if a or r: capn+=1
            if not(a or r or ha): q+=1
            print(f"  {pv} -> {v}:", " ".join([f"+[{k}: {', '.join(d['caps'][k])}]" for k in a]+[f"-[{k}]" for k in r]) or "no capability change", f"| hosts +{len(ha)} {ha[:4]}" if ha else "")
        else: print(f"  {v}: base {len(d['caps'])} caps, {len(d['hosts'])} hosts, {[b[0] for b in d['binaries']][:6]}")
        prev=d;pv=v
print(f"\nupdates={tot} capability-changing={capn} completely-quiet={q}")
