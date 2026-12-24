# Capability facts from an SDK archive: imports, names used for run-time lookup, hosts.
import sys,re,os,json,zipfile,tarfile,subprocess,tempfile
from concurrent.futures import ProcessPoolExecutor as P
C={ # capability -> (classes, C functions, selectors, swift symbol prefixes)
"contacts":("CNContactStore ABAddressBook CNContactPickerViewController","_ABAddressBookCreateWithOptions _ABAddressBookCopyArrayOfAllPeople","",""),
"calendar":("EKEventStore","","",""),
"photos":("PHPhotoLibrary PHAsset PHImageManager","_UIImageWriteToSavedPhotosAlbum","",""),
"camera/mic capture":("AVCaptureDevice AVCaptureSession","","",""),
"audio recording":("AVAudioRecorder","","requestRecordPermission:",""),
"location":("CLLocationManager","","",""),
"geocoding":("CLGeocoder","","",""),
"bluetooth":("CBCentralManager CBPeripheralManager","","",""),
"motion":("CMMotionManager CMPedometer CMMotionActivityManager CMAltimeter","","",""),
"health":("HKHealthStore","","",""),
"local network discovery":("NSNetServiceBrowser NWBrowser","_nw_browser_create","","_$s7Network9NWBrowserC"),
"wifi name":("NEHotspotNetwork","_CNCopyCurrentNetworkInfo","",""),
"network interfaces":("","_getifaddrs","",""),
"carrier info":("CTTelephonyNetworkInfo","","",""),
"advertising id":("ASIdentifierManager","","",""),
"tracking prompt":("ATTrackingManager","","",""),
"clipboard":("UIPasteboard","","",""),
"screen recording":("RPScreenRecorder","","",""),
"view snapshots":("","","drawViewHierarchyInRect:afterScreenUpdates: snapshotViewAfterScreenUpdates:",""),
"keychain":("","_SecItemCopyMatching _SecItemAdd","",""),
"installed-app probing":("LSApplicationWorkspace","","canOpenURL:",""),
"process/system info":("","_sysctl _sysctlbyname","",""),
"dynamic library loading":("","_dlopen _dlsym","",""),
"class lookup by name":("","_NSClassFromString _objc_getClass _objc_lookUpClass","",""),
"method swizzling":("","_method_exchangeImplementations _method_setImplementation _class_replaceMethod","",""),
"javascript engine":("JSContext","_JSEvaluateScript","",""),
"web view":("WKWebView","","",""),
"http interception":("NSURLProtocol","","",""),
"raw sockets":("","_socket _nw_connection_create","","_$s7Network12NWConnectionC"),
"custom tls trust":("","_SecTrustSetAnchorCertificates _SecTrustSetExceptions _SecTrustCopyExceptions","",""),
"speech recognition":("SFSpeechRecognizer","","",""),
"biometrics":("LAContext","","",""),
"nfc":("NFCNDEFReaderSession NFCTagReaderSession","","",""),
"notifications":("UNUserNotificationCenter","","",""),
"background tasks":("BGTaskScheduler","","",""),
"purchases":("SKPaymentQueue SKProductsRequest","","","_$s8StoreKit11TransactionV _$s8StoreKit7ProductV"),
"in-app messages":("MFMessageComposeViewController MFMailComposeViewController","","",""),
"device attestation":("DCDevice DCAppAttestService","","",""),
"on-device ml":("MLModel VNRecognizeTextRequest VNImageRequestHandler","","","_$s16FoundationModels"),
"disk space":("","_statfs _statvfs","",""),
}
CLS={c:k for k,v in C.items() for c in v[0].split()}
FN={c:k for k,v in C.items() for c in v[1].split()}
SEL={c:k for k,v in C.items() for c in v[2].split()}
SW=[(c,k) for k,v in C.items() for c in v[3].split()]
names=re.compile(b"(?<![A-Za-z0-9_:@\"$./-])("+b"|".join(re.escape(n.encode()) for n in sorted([*CLS,*SEL],key=len,reverse=True))+b")(?=\0)")
MAGIC=(b"\xcf\xfa\xed\xfe",b"\xca\xfe\xba\xbe",b"!<arch>\n")
def members(p):
    if zipfile.is_zipfile(p):
        z=zipfile.ZipFile(p)
        for i in z.infolist():
            if not i.is_dir(): yield i.filename,(lambda i=i:z.open(i))
    else:
        t=tarfile.open(p)
        for i in t:
            if i.isfile(): yield i.name,(lambda i=i:t.extractfile(i))
def facts(p):
    out={"binaries":[], "caps":{}, "hosts":[]}; hosts=set(); caps={}
    seen=set()
    for n,o in members(p):
        l=n.lower()
        if any(x in l for x in("simulator","maccatalyst","tvos","__macosx","dsym","macos","xros","watchos","sample","demo","example","adapter")): continue
        if ".framework/" not in l and not l.endswith(".a"): continue
        with o() as f:
            h=f.read(8)
            if not h.startswith(MAGIC): continue
            d=h+f.read()
        with tempfile.TemporaryDirectory() as td:
            b=td+"/b"; open(b,"wb").write(d)
            r=subprocess.run(["lipo",b,"-thin","arm64","-output",td+"/t"],capture_output=True)
            if r.returncode==0: b=td+"/t"; d=open(b,"rb").read()
            u=subprocess.run(["nm","-u","-j",b],capture_output=True).stdout.decode(errors="replace").split("\n")
        name=os.path.basename(n); out["binaries"].append([name,len(d)])
        U=set(u)
        for s in U:
            k=None
            if s.startswith("_OBJC_CLASS_$_"): k=CLS.get(s[14:])
            if s.startswith("_objc_msgSend$"): k=SEL.get(s[14:])
            k=k or FN.get(s) or next((v for q,v in SW if s.startswith(q)),None)
            if k: caps.setdefault(k,set()).add(s.replace("_OBJC_CLASS_$_","").replace("_objc_msgSend$",""))
        for m in set(names.findall(d)):
            m=m.decode()
            if m in SEL: caps.setdefault(SEL[m],set()).add(m)
            elif "_OBJC_CLASS_$_"+m not in U: caps.setdefault(CLS[m],set()).add(m+" (by name)")
        hosts|={h.decode().lower() for h in re.findall(rb"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",d)}
    out["caps"]={k:sorted(v) for k,v in sorted(caps.items())}; out["hosts"]=sorted(hosts)
    return out
def run(a):
    p,o=a
    try: r=facts(p)
    except Exception as e: r={"error":repr(e)}
    json.dump(r,open(o,"w")); return os.path.basename(p),r
if __name__=="__main__":
    root=sys.argv[1]; fs=[f for f in sorted(os.listdir(root+"/dl")) if not f.endswith(".part")]
    fs.sort(key=lambda f:-os.path.getsize(f"{root}/dl/{f}"))
    with P(8) as x:
        for n,r in x.map(run,[(f"{root}/dl/{f}",f"{root}/facts/{f.rsplit('.',1)[0]}.json") for f in fs]):
            if r.get("error") or not r["binaries"]: print("PROBLEM",n,r.get("error"),r.get("binaries"))
