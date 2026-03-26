#!/usr/bin/env python3
"""
CELL-7 :: DEEP AUDIT SENSOR + SIEM LITE
Gathers system state, network info, CVE data, and reads Windows Security Event Logs.
"""
import os, sys, json, subprocess, platform, socket
import concurrent.futures
import urllib.request, urllib.parse
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

PORT = 5000
IS_WIN = sys.platform == "win32"
IN_DOCKER = Path("/.dockerenv").exists()

def safe_run(cmd, timeout=10):
    """Executes a shell command safely and returns the output."""
    try:
        if IS_WIN and not cmd.lower().startswith("powershell"):
            cmd = f'powershell -NoProfile -Command "{cmd}"'
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception as e: 
        return f"Error executing command: {str(e)}"

def probe_system():
    """Gathers basic OS, user, and domain environment information."""
    data = {"os": platform.system(), "release": platform.release(), "is_docker": IN_DOCKER, "user": safe_run("whoami")}
    if IS_WIN:
        data["domain"] = os.environ.get("USERDOMAIN", "")
        data["logonserver"] = os.environ.get("LOGONSERVER", "")
    return data

def probe_security():
    """Checks the status of endpoint protection (e.g., Windows Defender)."""
    data = {}
    if IS_WIN:
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection")
            data["defender_active"] = not bool(winreg.QueryValueEx(k,"DisableRealtimeMonitoring")[0])
        except: 
            data["defender_active"] = "Unknown or Access Denied"
    return data

def probe_network():
    """Gathers listening ports and active network connections."""
    if IS_WIN: 
        return {"open_ports": safe_run('netstat -ano | Select-String "LISTENING" | Select-Object -First 10')}
    return {"open_ports": safe_run('ss -tuln | head -n 10')}

def probe_active_sweep():
    """Actively pings the local subnet to identify potential lateral movement targets."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        my_ip = s.getsockname()[0]
        s.close()
    except: 
        my_ip = "192.168.1.1"

    base_ip = '.'.join(my_ip.split('.')[:-1])
    active_hosts = []

    def ping_host(ip):
        cmd = f"ping -n 1 -w 500 {ip}" if IS_WIN else f"ping -c 1 -W 1 {ip}"
        if subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL).returncode == 0: 
            return ip
        return None

    # Multi-threaded ping sweep for speed
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        ips_to_test = [f"{base_ip}.{i}" for i in range(1, 255)]
        results = executor.map(ping_host, ips_to_test)
        for r in results:
            if r: active_hosts.append(r)

    return {"subnet_scanned": f"{base_ip}.0/24", "active_hosts_found": active_hosts}

def probe_cve_lookup():
    """Queries the NIST NVD database for recent CVEs matching the target OS."""
    os_name = "Windows Server 2022" if IS_WIN else platform.system()
    keyword = urllib.parse.quote(os_name)
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=3"
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'CELL-7-Auditor/1.0'})
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            vulns = [{"id": v.get("cve",{}).get("id"), "desc": v.get("cve",{}).get("descriptions",[{}])[0].get("value")} for v in data.get("vulnerabilities", [])]
            return {"target_os": os_name, "recent_cves_from_nvd": vulns}
    except Exception as e:
        return {"target_os": os_name, "error": f"Failed to connect to NIST NVD API: {str(e)}"}

def probe_eventlogs():
    """Fetches critical Windows Security event logs (e.g., brute-force, new users)."""
    if not IS_WIN: return {"error": "Event logs are only supported on Windows."}
    
    # Fetch max 10 critical events (4625: Failed Logon, 4720: User Created, 1102: Audit Log Cleared)
    ps_cmd = (
        "$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4720,1102} "
        "-MaxEvents 10 -ErrorAction SilentlyContinue; "
        "if ($events) { "
        "$events | Select-Object Id, TimeCreated, @{Name='Summary';Expression={$_.Message.Split(\"`n\")[0]}} | ConvertTo-Json -Compress "
        "} else { '[{\"info\": \"No critical security events found recently.\"}]' }"
    )
    
    result = safe_run(ps_cmd)
    try:
        parsed_json = json.loads(result)
        return {"suspicious_event_logs": parsed_json}
    except:
        return {"suspicious_event_logs": result}

PROBE_MAP = {
    "system": probe_system, 
    "security": probe_security, 
    "network": probe_network,
    "active_sweep": probe_active_sweep,
    "cve_lookup": probe_cve_lookup,
    "eventlogs": probe_eventlogs
}

class ProbeHandler(BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
    
    def do_OPTIONS(self): 
        self.send_response(204)
        self._cors()
        self.end_headers()
        
    def do_GET(self):
        parts = urlparse(self.path).path.strip("/").split("/")
        if parts[0] == "probe" and len(parts) >= 2 and parts[1] in PROBE_MAP:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._cors()
            self.end_headers()
            self.wfile.write(json.dumps(PROBE_MAP[parts[1]](), indent=2).encode('utf-8'))
            return
        self.send_response(404)
        self.end_headers()
        
    def log_message(self, format, *args): 
        pass # Keep console clean

if __name__ == "__main__":
    print("="*60)
    print(f" CELL-7 PROBE + SIEM SENSOR LISTENING ON PORT {PORT}")
    print("="*60)
    HTTPServer(("0.0.0.0", PORT), ProbeHandler).serve_forever()