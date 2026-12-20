#!/usr/bin/env python3
"""av_guard - cross-platform antivirus / protection status checker.
Read-only. Windows, macOS, Linux. By smallrug2."""
import argparse, hashlib, json, os, platform, re, shutil, subprocess, sys
__version__ = "1.2.0"
def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return (r.stdout + r.stderr).strip()
    except Exception as e:
        return f"error: {e}"
def check():
    osname = platform.system()
    out = {"tool": "av_guard", "version": __version__, "os": osname, "release": platform.release(), "checks": []}
    def add(name, status, detail): out["checks"].append({"name": name, "status": status, "detail": detail[:500]})
    if osname == "Windows":
        s = run(["powershell","-NoProfile","-Command","Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json"])
        add("Windows Defender", "ok" if "true" in s.lower() else "check", s or "no output")
        add("Firewall", "info", run(["powershell","-NoProfile","-Command","Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json"]))
    elif osname == "Darwin":
        add("Gatekeeper", "info", run(["spctl","--status"]))
        add("XProtect", "info", run(["system_profiler","SPInstallHistoryDataType"])[:300])
        add("Firewall", "info", run(["/usr/libexec/ApplicationFirewall/socketfilterfw","--getglobalstate"]))
    else:
        clam = shutil.which("clamscan") or shutil.which("clamdscan")
        add("ClamAV", "ok" if clam else "missing", clam or "ClamAV not found - install clamav for Linux antivirus scanning")
        add("Firewall (ufw)", "info", run(["ufw","status"]) if shutil.which("ufw") else "ufw not found")
    add("Python", "ok", sys.version.split()[0])
    return out

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
BAD_PATTERNS = [rb"powershell.*-enc", rb"Invoke-Expression", rb"iex\s*\(", rb"certutil.*-urlcache", rb"bitsadmin.*/transfer"]
SUSPICIOUS_EXT = {".exe",".scr",".bat",".cmd",".ps1",".vbs",".js",".jar",".msi",".dll"}
def scan_path(root):
    hits=[]
    for dirpath,_,files in os.walk(root):
        for f in files:
            fp=os.path.join(dirpath,f)
            try:
                data=open(fp,"rb").read(2000000)
            except Exception: continue
            reasons=[]
            if EICAR in data: reasons.append("EICAR test signature")
            for pat in BAD_PATTERNS:
                if re.search(pat,data,re.I): reasons.append("pattern "+pat.decode(errors="ignore"))
            if f.count(".")>=2 and os.path.splitext(f)[1].lower() in SUSPICIOUS_EXT: reasons.append("double extension")
            if reasons: hits.append({"file":fp,"sha256":hashlib.sha256(data).hexdigest(),"reasons":reasons})
    return hits
def main():
    p = argparse.ArgumentParser(description="Cross-platform antivirus status checker (read-only)")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--json", action="store_true")
    p.add_argument("--scan", metavar="PATH", help="scan a folder for known signatures/patterns (read-only, no delete)")
    a = p.parse_args()
    r = check()
    if a.scan:
        r["scan_hits"]=scan_path(a.scan)
        clam=shutil.which("clamscan")
        r["clamav"] = run([clam,"-r","--infected",a.scan]) if clam else "ClamAV not installed - install it for the full signature database (millions of signatures, updated daily)"
    if a.json: print(json.dumps(r, indent=2))
    else:
        print(f"av_guard {__version__} - {r['os']} {r['release']}")
        for c in r["checks"]: print(f"[{c['status']}] {c['name']}: {c['detail']}")
        print("\nTip: keep antivirus + OS updated, enable firewall, don't run fix scripts from strangers.")
if __name__ == "__main__": main()
