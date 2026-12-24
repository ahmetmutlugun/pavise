# Attribute capabilities in a linked arm64 app to the static library they came from.
# Inputs: stripped binary + link map. No debug info, no symbol table needed for the callers.
import sys,re,os,json,struct,subprocess,bisect,collections
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from caps import CLS,FN,SEL,SW
def module(p):
    m=re.search(r"([^/]+)\.framework/",p) or re.search(r"lib([^/]+)\.a\(",p)
    return m[1] if m else ("App" if re.search(r"/main[^/]*\.o$",p) else "("+os.path.basename(p)+")")
def cap(s):
    if s.startswith("_OBJC_CLASS_$_"): return CLS.get(s[14:])
    if s.startswith("_objc_msgSend$"): return SEL.get(s[14:])
    return FN.get(s) or next((v for q,v in SW if s.startswith(q)),None)
def analyse(app,mp):
    files={}; syms=[]; targets={}; mode=""
    for l in open(mp,errors="replace"):
        if l.startswith("# "):
            if l.rstrip().endswith(":"): mode=l[2:].strip().rstrip(":")
            continue
        if mode=="Object files":
            m=re.match(r"\[\s*(\d+)\] (.*)",l); 
            if m: files[int(m[1])]=module(m[2])
        elif mode=="Symbols":
            m=re.match(r"0x([0-9A-F]+)\s+0x([0-9A-F]+)\s+\[\s*(\d+)\] (.*)",l)
            if m: syms.append((int(m[1],16),int(m[2],16),int(m[3]),m[4]))
    for a,s,f,n in syms:
        if n.startswith("_objc_msgSend$") and cap(n): targets[a]=n
    supers=[]; sels={a:n[16:] for a,s,f,n in syms if n.startswith("literal string: ") and n[16:] in SEL}
    # Pointer slots bound to imports (GOT, class references)
    for l in subprocess.run(["xcrun","dyld_info","-fixups",app],capture_output=True,text=True).stdout.split("\n"):
        m=re.search(r"0x([0-9A-F]+)\s+.*bind.*?(\S+)/(\S+)",l)
        if m and cap(m[3]): targets[int(m[1],16)]=m[3]
        if m and cap(m[3]) and "__objc_data" in l: supers.append((int(m[1],16),m[3]))
        m=re.search(r"__objc_selrefs\s+0x([0-9A-F]+)\s+rebase\s+0x([0-9A-F]+)",l)
        if m and int(m[2],16) in sels: targets[int(m[1],16)]="_objc_msgSend$"+sels[int(m[2],16)]
    d=open(app,"rb").read(); lc=subprocess.run(["otool","-l",app],capture_output=True,text=True).stdout
    sec={}
    for m in re.finditer(r"sectname (\S+)\s+segname (\S+)\s+addr 0x(\w+)\s+size 0x(\w+)\s+offset (\d+)",lc): sec[m[1]]=(int(m[3],16),int(m[4],16),int(m[5]))
    text=sorted((a,s,f) for a,s,f,n in syms if sec["__text"][0]<=a<sum(sec["__text"][:2]) and s); keys=[t[0] for t in text]
    # Import stubs: resolve each stub to the pointer slot it loads
    slots=dict(targets)
    def refs(a0,size,off):
        reg={}; starts=set(keys)
        for i,(w,) in enumerate(struct.iter_unpack("<I",d[off:off+(size&~3)])):
            pc=a0+4*i
            if pc in starts: reg.clear()
            if w&0x9f000000==0x90000000:
                imm=((w>>5&0x7ffff)<<2|(w>>29&3)); imm-= (imm>>20&1)<<21; reg[w&31]=(pc&~0xfff)+(imm<<12)
            elif w&0xffc00000==0xf9400000:
                b=reg.get(w>>5&31)
                if b is not None: yield pc,b+((w>>10&0xfff)<<3)
                reg.pop(w&31,None)
            elif w&0xff800000==0x91000000:
                b=reg.get(w>>5&31)
                if b is not None: yield pc,b+(w>>10&0xfff)
                reg.pop(w&31,None)
            elif w&0xff000000==0x58000000 or w&0x9f000000==0x10000000:
                if w>>24==0x58: imm=(w>>5&0x7ffff)<<2
                else: imm=(w>>5&0x7ffff)<<2|(w>>29&3)
                imm-=(imm>>20&1)<<21; yield pc,pc+imm
            elif w&0x7c000000==0x14000000:
                o=w&0x3ffffff; o-=(o>>25)<<26; yield pc,pc+4*o
                if w>>31:
                    for r in range(18): reg.pop(r,None)
            else:
                # Any other instruction may write Rd (or Rt2 of a pair): forget it.
                reg.pop(w&31,None)
                if w&0x3e000000==0x28000000: reg.pop(w>>10&31,None)
    if "__stubs" in sec:
        for pc,t in refs(*sec["__stubs"]):
            if t in slots:
                a=sec["__stubs"][0]; targets[a+(pc-a)//12*12]=slots[t]
    out=collections.defaultdict(lambda:collections.defaultdict(collections.Counter)); un=0
    for pc,t in refs(*sec["__text"]):
        n=targets.get(t)
        if not n: continue
        i=bisect.bisect_right(keys,pc)-1
        if i<0 or pc>=text[i][0]+text[i][1]: un+=1; continue
        out[files[text[i][2]]][cap(n)][n.replace("_OBJC_CLASS_$_","").replace("_objc_msgSend$","")]+=1
    every=sorted((a,s,f) for a,s,f,n in syms if s); ek=[t[0] for t in every]
    for a,n in supers:
        i=bisect.bisect_right(ek,a)-1
        if i>=0 and a<every[i][0]+every[i][1]: out[files[every[i][2]]][cap(n)]["subclass of "+n[14:]]+=1
    return {m:{c:dict(x) for c,x in sorted(v.items())} for m,v in sorted(out.items())},un
if __name__=="__main__":
    r,un=analyse(*sys.argv[1:3]); json.dump({"modules":r,"unattributed":un},open(sys.argv[3],"w"),indent=1)
