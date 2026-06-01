#!/usr/bin/env python3

import os
import sys
import re
import json
import time
import signal
import argparse
import ipaddress
import subprocess
import threading
import socket
import shutil
import datetime
from pathlib import Path
from collections import defaultdict

# ─────────────────────────────────────────────
#  ANSI Color Codes
# ─────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

# ─────────────────────────────────────────────
#  Banner
# ─────────────────────────────────────────────
BANNER = f"""
{C.RED}{C.BOLD}
 █████╗ ██╗   ██╗████████╗ ██████╗ ██████╗ ██╗    ██╗███╗   ██╗██╗  ██╗
██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗██╔══██╗██║    ██║████╗  ██║╚██╗██╔╝
███████║██║   ██║   ██║   ██║   ██║██████╔╝██║ █╗ ██║██╔██╗ ██║ ╚███╔╝ 
██╔══██║██║   ██║   ██║   ██║   ██║██╔═══╝ ██║███╗██║██║╚██╗██║ ██╔██╗ 
██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║     ╚███╔███╔╝██║ ╚████║██╔╝ ██╗
╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝      ╚══╝╚══╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
{C.RESET}{C.CYAN}
          Advanced Automated Security Assessment Tool v2.0
          ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
          [!] For Authorized Penetration Testing Only
{C.RESET}"""

# ─────────────────────────────────────────────
#  Logging Helper
# ─────────────────────────────────────────────
class Logger:
    log_file = None

    @staticmethod
    def setup(target):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        safe = re.sub(r'[^\w\-.]', '_', target)
        log_dir = Path(f"autopwnx_results/{safe}_{ts}")
        log_dir.mkdir(parents=True, exist_ok=True)
        Logger.log_file = log_dir / "report.txt"
        Logger.log_dir  = log_dir
        return log_dir

    @staticmethod
    def _write(msg):
        clean = re.sub(r'\033\[[0-9;]*m', '', msg)
        if Logger.log_file:
            with open(Logger.log_file, "a") as f:
                f.write(clean + "\n")

    @staticmethod
    def info(msg):
        out = f"{C.CYAN}[*]{C.RESET} {msg}"
        print(out); Logger._write(f"[INFO] {msg}")

    @staticmethod
    def success(msg):
        out = f"{C.GREEN}[+]{C.RESET} {msg}"
        print(out); Logger._write(f"[SUCCESS] {msg}")

    @staticmethod
    def warn(msg):
        out = f"{C.YELLOW}[!]{C.RESET} {msg}"
        print(out); Logger._write(f"[WARN] {msg}")

    @staticmethod
    def error(msg):
        out = f"{C.RED}[-]{C.RESET} {msg}"
        print(out); Logger._write(f"[ERROR] {msg}")

    @staticmethod
    def section(title):
        bar = "═" * 60
        out = f"\n{C.BOLD}{C.BLUE}{bar}\n  {title}\n{bar}{C.RESET}"
        print(out); Logger._write(f"\n{'='*60}\n  {title}\n{'='*60}")

    @staticmethod
    def data(msg):
        out = f"  {C.WHITE}{msg}{C.RESET}"
        print(out); Logger._write(f"  {msg}")

log = Logger()

# ─────────────────────────────────────────────
#  Spinner
# ─────────────────────────────────────────────
class Spinner:
    CHARS = ['⠋','⠙','⠹','⠸','⠼','⠴','⠦','⠧','⠇','⠏']

    def __init__(self, label="Working"):
        self.label   = label
        self._stop   = threading.Event()
        self._thread = threading.Thread(target=self._spin, daemon=True)

    def _spin(self):
        i = 0
        while not self._stop.is_set():
            ch = self.CHARS[i % len(self.CHARS)]
            sys.stdout.write(f"\r{C.CYAN}{ch}{C.RESET} {self.label}...")
            sys.stdout.flush()
            time.sleep(0.08)
            i += 1
        sys.stdout.write("\r" + " " * (len(self.label) + 6) + "\r")
        sys.stdout.flush()

    def start(self): self._thread.start()
    def stop(self):  self._stop.set(); self._thread.join()

    def __enter__(self): self.start(); return self
    def __exit__(self, *_): self.stop()

# ─────────────────────────────────────────────
#  Tool Checker
# ─────────────────────────────────────────────
REQUIRED_TOOLS = {
    "nmap":       "sudo apt-get install -y nmap",
    "msfconsole": "sudo apt-get install -y metasploit-framework",
    "msfvenom":   "sudo apt-get install -y metasploit-framework",
    "searchsploit":"sudo apt-get install -y exploitdb",
    "nikto":      "sudo apt-get install -y nikto",
    "hydra":      "sudo apt-get install -y hydra",
    "enum4linux":  "sudo apt-get install -y enum4linux",
    "smbclient":   "sudo apt-get install -y samba-client",
    "curl":        "sudo apt-get install -y curl",
    "whatweb":     "sudo apt-get install -y whatweb",
    "gobuster":    "sudo apt-get install -y gobuster",
}

OPTIONAL_TOOLS = {
    "masscan":    "sudo apt-get install -y masscan",
    "wpscan":     "sudo gem install wpscan",
    "nuclei":     "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
}

def check_tools():
    log.section("TOOL DEPENDENCY CHECK")
    missing_required = []
    missing_optional = []

    for tool, install_cmd in REQUIRED_TOOLS.items():
        if shutil.which(tool):
            log.success(f"{tool:<15} {C.GREEN}INSTALLED{C.RESET}")
        else:
            log.error(f"{tool:<15} {C.RED}MISSING{C.RESET}  → {install_cmd}")
            missing_required.append((tool, install_cmd))

    for tool, install_cmd in OPTIONAL_TOOLS.items():
        if shutil.which(tool):
            log.success(f"{tool:<15} {C.CYAN}INSTALLED (optional){C.RESET}")
        else:
            log.warn(f"{tool:<15} {C.YELLOW}MISSING (optional){C.RESET} → {install_cmd}")
            missing_optional.append((tool, install_cmd))

    if missing_required:
        log.warn(f"\n{len(missing_required)} required tool(s) missing. Auto-installing...")
        for tool, cmd in missing_required:
            log.info(f"Installing {tool}...")
            ret = subprocess.run(cmd, shell=True, capture_output=True)
            if ret.returncode == 0:
                log.success(f"{tool} installed successfully.")
            else:
                log.error(f"Failed to install {tool}. Please run: {cmd}")

    return len(missing_required) == 0

# ─────────────────────────────────────────────
#  Target Resolver
# ─────────────────────────────────────────────
def resolve_target(target: str) -> dict:
    info = {"original": target, "ip": None, "hostname": None, "is_ip": False}
    try:
        ipaddress.ip_address(target)
        info["ip"]       = target
        info["is_ip"]    = True
        info["hostname"] = target
        try:
            info["hostname"] = socket.gethostbyaddr(target)[0]
        except Exception:
            pass
    except ValueError:
        # It's a hostname/URL — strip protocol
        clean = re.sub(r'^https?://', '', target).split('/')[0]
        info["hostname"] = clean
        try:
            info["ip"] = socket.gethostbyname(clean)
        except socket.gaierror:
            log.error(f"Cannot resolve hostname: {clean}")
            sys.exit(1)
    return info

# ─────────────────────────────────────────────
#  NMAP Scanner
# ─────────────────────────────────────────────
class NmapScanner:
    def __init__(self, target_ip: str, output_dir: Path, fast: bool = False):
        self.ip         = target_ip
        self.out_dir    = output_dir
        self.fast       = fast
        self.open_ports = []        # list of dicts
        self.os_guess   = ""
        self.services   = {}        # port → {name, version, product}

    def run_quick(self):
        log.section("PHASE 1 — QUICK PORT DISCOVERY (Top 1000)")
        xml_out = self.out_dir / "nmap_quick.xml"
        cmd = [
            "nmap", "-sV", "--version-intensity", "5",
            "-T4", "--open", "-oX", str(xml_out),
            "--script", "default,vuln",
            self.ip
        ]
        log.info(f"CMD: {' '.join(cmd)}")
        self._execute(cmd, "nmap_quick.txt")
        self._parse_xml(xml_out)

    def run_full(self):
        log.section("PHASE 2 — FULL PORT SCAN (All 65535 Ports)")
        xml_out = self.out_dir / "nmap_full.xml"
        cmd = [
            "nmap", "-sV", "-sC", "-p-",
            "--version-intensity", "9",
            "-T4", "--open",
            "-oX", str(xml_out),
            "--script", "default,safe,vuln,auth,discovery",
            self.ip
        ]
        log.info(f"CMD: {' '.join(cmd)}")
        self._execute(cmd, "nmap_full.txt")
        self._parse_xml(xml_out)

    def run_os_detect(self):
        log.section("PHASE 3 — OS + AGGRESSIVE DETECTION")
        xml_out = self.out_dir / "nmap_os.xml"
        cmd = [
            "nmap", "-A", "-O", "--osscan-guess",
            "-T4", "-oX", str(xml_out),
            self.ip
        ]
        log.info(f"CMD: {' '.join(cmd)}")
        self._execute(cmd, "nmap_os.txt")
        self._parse_os(xml_out)

    def run_udp_top(self):
        log.section("PHASE 4 — UDP TOP-100 SCAN")
        xml_out = self.out_dir / "nmap_udp.xml"
        cmd = [
            "nmap", "-sU", "--top-ports", "100",
            "-sV", "-T4", "-oX", str(xml_out),
            self.ip
        ]
        log.info(f"CMD: {' '.join(cmd)}")
        self._execute(cmd, "nmap_udp.txt")

    def run_vuln_scripts(self):
        log.section("PHASE 5 — NSE VULNERABILITY SCRIPTS")
        xml_out = self.out_dir / "nmap_vuln.xml"
        scripts = (
            "vuln,exploit,auth,brute,default,discovery,"
            "http-sql-injection,http-xssed,ftp-anon,ftp-proftpd-backdoor,"
            "smb-vuln*,ms17-010,ms08-067,http-shellshock,"
            "ssl-heartbleed,ssl-poodle,rdp-vuln-ms12-020,"
            "smtp-vuln*,snmp-brute,mysql-empty-password,"
            "http-wordpress-users,http-drupal-enum"
        )
        port_str = ",".join(str(p["port"]) for p in self.open_ports) if self.open_ports else "-"
        cmd = [
            "nmap", "-sV", f"-p{port_str}",
            "--script", scripts,
            "--script-timeout", "60",
            "-T4", "-oX", str(xml_out),
            self.ip
        ]
        log.info(f"CMD: {' '.join(cmd)}")
        self._execute(cmd, "nmap_vuln.txt")

    def _execute(self, cmd, txt_filename):
        txt_out = self.out_dir / txt_filename
        with Spinner(f"nmap {txt_filename.replace('.txt','')}"):
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True, text=True, timeout=600
                )
                with open(txt_out, "w") as f:
                    f.write(result.stdout)
                    if result.stderr:
                        f.write("\n[STDERR]\n" + result.stderr)
                # Print condensed live output
                for line in result.stdout.splitlines():
                    if any(k in line for k in ["open", "filtered", "PORT", "SERVICE", "VERSION", "OS:", "Warning"]):
                        log.data(line)
            except subprocess.TimeoutExpired:
                log.warn("nmap scan timed out (600s)")
            except FileNotFoundError:
                log.error("nmap not found — please install it")

    def _parse_xml(self, xml_path: Path):
        if not xml_path.exists():
            return
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(xml_path)
            root = tree.getroot()
            for host in root.findall("host"):
                for port_el in host.findall(".//port"):
                    state = port_el.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    portid   = int(port_el.get("portid"))
                    protocol = port_el.get("protocol", "tcp")
                    svc      = port_el.find("service")
                    svc_name = svc.get("name", "unknown")    if svc is not None else "unknown"
                    product  = svc.get("product", "")        if svc is not None else ""
                    version  = svc.get("version", "")        if svc is not None else ""
                    extra    = svc.get("extrainfo", "")      if svc is not None else ""

                    full_ver = " ".join(filter(None, [product, version, extra]))

                    entry = {
                        "port": portid, "protocol": protocol,
                        "service": svc_name, "version": full_ver
                    }
                    # Deduplicate
                    if not any(p["port"] == portid for p in self.open_ports):
                        self.open_ports.append(entry)
                        self.services[portid] = entry

        except Exception as e:
            log.warn(f"XML parse error: {e}")

    def _parse_os(self, xml_path: Path):
        if not xml_path.exists():
            return
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(xml_path)
            root = tree.getroot()
            for os_el in root.findall(".//osmatch"):
                name = os_el.get("name", "")
                acc  = os_el.get("accuracy", "0")
                if int(acc) >= 70:
                    self.os_guess = f"{name} (accuracy: {acc}%)"
                    log.success(f"OS Detected: {self.os_guess}")
                    break
        except Exception as e:
            log.warn(f"OS XML parse error: {e}")

    def print_summary(self):
        log.section("NMAP RESULTS SUMMARY")
        if not self.open_ports:
            log.warn("No open ports found.")
            return
        log.success(f"Found {len(self.open_ports)} open port(s):\n")
        print(f"  {C.BOLD}{'PORT':<10}{'PROTO':<8}{'SERVICE':<20}{'VERSION'}{C.RESET}")
        print(f"  {'─'*70}")
        for p in sorted(self.open_ports, key=lambda x: x["port"]):
            col = C.GREEN if p["protocol"] == "tcp" else C.YELLOW
            print(f"  {col}{p['port']:<10}{p['protocol']:<8}{p['service']:<20}{p['version']}{C.RESET}")
            log._write(f"  {p['port']:<10}{p['protocol']:<8}{p['service']:<20}{p['version']}")
        if self.os_guess:
            print(f"\n  {C.CYAN}OS Guess: {self.os_guess}{C.RESET}")

# ─────────────────────────────────────────────
#  CVE / Exploit Search Engine
# ─────────────────────────────────────────────
class ExploitSearch:
    # Service → list of known CVE tags / Metasploit module keywords
    SERVICE_EXPLOIT_MAP = {
        "ftp":      ["ftp", "vsftpd", "proftpd", "filezilla", "ftp_backdoor"],
        "ssh":      ["ssh", "openssh", "libssh", "ssh_login"],
        "telnet":   ["telnet"],
        "smtp":     ["smtp", "sendmail", "postfix", "exim", "haraka"],
        "http":     ["http", "apache", "nginx", "iis", "tomcat", "webdav", "cgi",
                     "struts", "shellshock", "wordpress", "drupal", "joomla", "phpmyadmin"],
        "https":    ["http", "ssl", "heartbleed", "poodle", "apache", "nginx",
                     "iis", "tomcat", "struts"],
        "smb":      ["smb", "samba", "ms17_010", "eternalblue", "ms08_067", "ms10_061"],
        "rdp":      ["rdp", "ms12_020", "bluekeep", "ms19_0708"],
        "mysql":    ["mysql", "mariadb"],
        "mssql":    ["mssql", "ms_sql"],
        "postgres": ["postgres", "postgresql"],
        "oracle":   ["oracle"],
        "mongodb":  ["mongodb"],
        "redis":    ["redis"],
        "vnc":      ["vnc"],
        "snmp":     ["snmp"],
        "ldap":     ["ldap"],
        "nfs":      ["nfs", "mountd"],
        "rpc":      ["portmap", "rpcbind", "rpc_dcom"],
        "pop3":     ["pop3", "dovecot"],
        "imap":     ["imap", "dovecot"],
        "dns":      ["dns", "bind"],
        "netbios":  ["netbios", "smb"],
    }

    def __init__(self, open_ports: list, out_dir: Path):
        self.open_ports = open_ports
        self.out_dir    = out_dir
        self.findings   = []        # list of exploit dicts

    def search_searchsploit(self):
        log.section("EXPLOIT-DB SEARCH (searchsploit)")
        if not shutil.which("searchsploit"):
            log.warn("searchsploit not installed — skipping ExploitDB search")
            return

        for p in self.open_ports:
            service = p["service"]
            version = p["version"]
            queries = [service]
            if version:
                # Try "apache 2.4", "vsftpd 2.3.4" style queries
                for word in version.split():
                    if re.match(r'[\d\.]+', word):
                        queries.append(f"{service} {word}")
                        break

            for q in queries:
                try:
                    result = subprocess.run(
                        ["searchsploit", "--json", q],
                        capture_output=True, text=True, timeout=15
                    )
                    data = json.loads(result.stdout)
                    exploits = data.get("RESULTS_EXPLOIT", [])
                    if exploits:
                        log.success(f"Port {p['port']} ({service}): {len(exploits)} exploit(s) in ExploitDB")
                        for exp in exploits[:5]:  # show top 5
                            log.data(f"  [{exp.get('EDB-ID','?')}] {exp.get('Title','?')}")
                            self.findings.append({
                                "port": p["port"], "service": service,
                                "source": "exploitdb",
                                "id": exp.get("EDB-ID"),
                                "title": exp.get("Title"),
                                "path": exp.get("Path")
                            })
                except (json.JSONDecodeError, subprocess.TimeoutExpired):
                    pass

    def get_msf_modules(self) -> list:
        """Build Metasploit module search list from open services."""
        modules = []
        for p in self.open_ports:
            svc = p["service"].lower()
            ver = p["version"].lower()
            keywords = []
            for key, kws in self.SERVICE_EXPLOIT_MAP.items():
                if key in svc or key in ver:
                    keywords.extend(kws)
            # Also add raw version strings
            for word in ver.split():
                if re.match(r'[a-z]', word, re.I):
                    keywords.append(word)
            for kw in set(keywords):
                modules.append({
                    "port": p["port"], "service": svc,
                    "keyword": kw
                })
        return modules

# ─────────────────────────────────────────────
#  Metasploit Automation Engine
# ─────────────────────────────────────────────
class MetasploitEngine:
    def __init__(self, target_ip: str, open_ports: list, out_dir: Path):
        self.ip         = target_ip
        self.open_ports = open_ports
        self.out_dir    = out_dir
        self.rc_files   = []

    def _run_msf_rc(self, rc_path: Path, label: str):
        """Run a Metasploit RC file and save output."""
        out_file = self.out_dir / f"msf_{label}.txt"
        log.info(f"Running MSF: {label}")
        with Spinner(f"Metasploit — {label}"):
            try:
                result = subprocess.run(
                    ["msfconsole", "-q", "-r", str(rc_path)],
                    capture_output=True, text=True, timeout=300
                )
                with open(out_file, "w") as f:
                    f.write(result.stdout)
                    if result.stderr:
                        f.write("\n[STDERR]\n" + result.stderr)
                # Print interesting lines
                for line in result.stdout.splitlines():
                    if any(k in line.lower() for k in [
                        "exploit", "session", "meterpreter", "shell",
                        "success", "vulnerable", "found", "error", "fail",
                        "banner", "version", "info"
                    ]):
                        log.data(line.strip())
            except subprocess.TimeoutExpired:
                log.warn(f"MSF task timed out: {label}")
            except FileNotFoundError:
                log.error("msfconsole not found")

    def db_nmap_import(self, nmap_xml: Path):
        """Import nmap results into MSF DB."""
        rc = self.out_dir / "msf_import.rc"
        rc.write_text(f"""
db_nmap -sV -p- {self.ip}
hosts
services
vulns
exit
""")
        log.section("METASPLOIT — DB IMPORT & HOST RECON")
        self._run_msf_rc(rc, "db_import")

    def search_and_run_modules(self, keyword_list: list):
        """Search for matching MSF modules and auto-run viable ones."""
        log.section("METASPLOIT — AUTO MODULE SEARCH & EXECUTION")
        if not shutil.which("msfconsole"):
            log.error("msfconsole not found — skipping MSF automation")
            return

        # Build one big RC that searches for all keywords
        rc_lines = ["spool /tmp/autopwnx_msf_search.txt\n"]
        seen_kw  = set()
        for item in keyword_list:
            kw = item["keyword"]
            if kw in seen_kw:
                continue
            seen_kw.add(kw)
            rc_lines.append(f"search type:exploit {kw}\n")
        rc_lines.append("exit\n")

        rc_search = self.out_dir / "msf_search.rc"
        rc_search.write_text("".join(rc_lines))
        self._run_msf_rc(rc_search, "module_search")

        # Now run specific high-value / common exploits per open port
        self._run_targeted_modules()

    def _run_targeted_modules(self):
        """Run well-known exploit/auxiliary modules based on open ports."""
        port_set = {p["port"] for p in self.open_ports}
        svc_map  = {p["port"]: p["service"].lower() for p in self.open_ports}

        rc_lines = [f"setg RHOSTS {self.ip}\nsetg RHOST {self.ip}\n"]

        # ── FTP ──
        if 21 in port_set:
            rc_lines += [
                "use auxiliary/scanner/ftp/ftp_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/ftp/anonymous\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use exploit/unix/ftp/vsftpd_234_backdoor\n",
                f"set RHOST {self.ip}\nset LHOST 0.0.0.0\ncheck\n",
            ]

        # ── SSH ──
        if 22 in port_set:
            rc_lines += [
                "use auxiliary/scanner/ssh/ssh_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/ssh/ssh_login\n",
                f"set RHOSTS {self.ip}\nset USERNAME root\n",
                "set PASS_FILE /usr/share/metasploit-framework/data/wordlists/unix_passwords.txt\n",
                "set VERBOSE false\nrun\n",
            ]

        # ── SMTP ──
        if 25 in port_set or 587 in port_set:
            rc_lines += [
                "use auxiliary/scanner/smtp/smtp_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/smtp/smtp_enum\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── HTTP/HTTPS ──
        for port, svc in svc_map.items():
            if "http" in svc or port in (80, 8080, 443, 8443, 8000, 8888):
                ssl_flag = "true" if port in (443, 8443) or "https" in svc else "false"
                rc_lines += [
                    "use auxiliary/scanner/http/http_version\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\nset SSL {ssl_flag}\nrun\n",
                    "use auxiliary/scanner/http/title\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\nset SSL {ssl_flag}\nrun\n",
                    "use auxiliary/scanner/http/dir_scanner\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\nset SSL {ssl_flag}\nrun\n",
                    "use auxiliary/scanner/http/http_put\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\nrun\n",
                    # Apache Struts
                    "use exploit/multi/http/struts2_content_type_ognl\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\ncheck\n",
                    # Shellshock
                    "use exploit/multi/http/apache_mod_cgi_bash_env_exec\n",
                    f"set RHOSTS {self.ip}\nset RPORT {port}\ncheck\n",
                ]

        # ── SMB ──
        if 445 in port_set or 139 in port_set:
            rc_lines += [
                "use auxiliary/scanner/smb/smb_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/smb/smb_enumusers\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/smb/smb_enumshares\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/smb/smb_ms17_010\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use exploit/windows/smb/ms17_010_eternalblue\n",
                f"set RHOSTS {self.ip}\ncheck\n",
                "use exploit/windows/smb/ms08_067_netapi\n",
                f"set RHOSTS {self.ip}\ncheck\n",
            ]

        # ── RDP ──
        if 3389 in port_set:
            rc_lines += [
                "use auxiliary/scanner/rdp/rdp_scanner\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/rdp/ms12_020_check\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use exploit/windows/rdp/cve_2019_0708_bluekeep_rce\n",
                f"set RHOSTS {self.ip}\ncheck\n",
            ]

        # ── MySQL ──
        if 3306 in port_set:
            rc_lines += [
                "use auxiliary/scanner/mysql/mysql_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/mysql/mysql_login\n",
                f"set RHOSTS {self.ip}\nset USERNAME root\nset BLANK_PASSWORDS true\nrun\n",
                "use auxiliary/scanner/mysql/mysql_writable_dirs\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── MSSQL ──
        if 1433 in port_set:
            rc_lines += [
                "use auxiliary/scanner/mssql/mssql_ping\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/mssql/mssql_login\n",
                f"set RHOSTS {self.ip}\nset USERNAME sa\nset BLANK_PASSWORDS true\nrun\n",
            ]

        # ── PostgreSQL ──
        if 5432 in port_set:
            rc_lines += [
                "use auxiliary/scanner/postgres/postgres_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/postgres/postgres_login\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── VNC ──
        if 5900 in port_set or 5901 in port_set:
            rc_lines += [
                "use auxiliary/scanner/vnc/vnc_none_auth\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/vnc/vnc_login\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── Redis ──
        if 6379 in port_set:
            rc_lines += [
                "use auxiliary/scanner/redis/redis_server\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── MongoDB ──
        if 27017 in port_set:
            rc_lines += [
                "use auxiliary/scanner/mongodb/mongodb_login\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── SNMP ──
        if 161 in port_set:
            rc_lines += [
                "use auxiliary/scanner/snmp/snmp_enum\n",
                f"set RHOSTS {self.ip}\nrun\n",
                "use auxiliary/scanner/snmp/snmp_enumusers\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        # ── LDAP ──
        if 389 in port_set or 636 in port_set:
            rc_lines += [
                "use auxiliary/scanner/ldap/ldap_version\n",
                f"set RHOSTS {self.ip}\nrun\n",
            ]

        rc_lines.append("exit\n")

        rc_target = self.out_dir / "msf_targeted.rc"
        rc_target.write_text("".join(rc_lines))
        self._run_msf_rc(rc_target, "targeted_modules")

# ─────────────────────────────────────────────
#  Additional Scanners
# ─────────────────────────────────────────────
class AdditionalScanners:
    def __init__(self, target, ip, open_ports, out_dir):
        self.target     = target
        self.ip         = ip
        self.open_ports = open_ports
        self.out_dir    = out_dir
        self.port_set   = {p["port"] for p in open_ports}
        self.svc_map    = {p["port"]: p["service"].lower() for p in open_ports}

    def run_nikto(self):
        http_ports = [p for p in self.open_ports
                      if "http" in p["service"].lower()
                      or p["port"] in (80, 443, 8080, 8443)]
        if not http_ports or not shutil.which("nikto"):
            return
        log.section("NIKTO WEB VULNERABILITY SCAN")
        for p in http_ports[:3]:  # limit to 3 HTTP ports
            out = self.out_dir / f"nikto_{p['port']}.txt"
            ssl = "-ssl" if p["port"] in (443, 8443) else ""
            cmd = f"nikto -h {self.ip} -p {p['port']} {ssl} -o {out} -Format txt -timeout 30 -maxtime 300"
            log.info(f"nikto → port {p['port']}")
            with Spinner(f"nikto port {p['port']}"):
                subprocess.run(cmd, shell=True, capture_output=True, timeout=360)
            log.success(f"Nikto output: {out}")

    def run_whatweb(self):
        http_ports = [p for p in self.open_ports
                      if "http" in p["service"].lower()
                      or p["port"] in (80, 443, 8080, 8443)]
        if not http_ports or not shutil.which("whatweb"):
            return
        log.section("WHATWEB — TECH FINGERPRINTING")
        for p in http_ports[:3]:
            scheme = "https" if p["port"] in (443, 8443) else "http"
            url    = f"{scheme}://{self.target}:{p['port']}"
            out    = self.out_dir / f"whatweb_{p['port']}.txt"
            cmd    = f"whatweb -a 3 {url} --log-verbose={out}"
            log.info(f"whatweb → {url}")
            with Spinner(f"whatweb {url}"):
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
                with open(out, "w") as f:
                    f.write(result.stdout)
            log.success(f"WhatWeb output: {out}")

    def run_gobuster(self):
        wordlist_candidates = [
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/dirb/wordlists/common.txt",
            "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        ]
        wordlist = next((w for w in wordlist_candidates if os.path.exists(w)), None)
        http_ports = [p for p in self.open_ports
                      if "http" in p["service"].lower()
                      or p["port"] in (80, 443, 8080, 8443)]
        if not http_ports or not shutil.which("gobuster") or not wordlist:
            return
        log.section("GOBUSTER — DIRECTORY BRUTEFORCE")
        for p in http_ports[:2]:
            scheme = "https" if p["port"] in (443, 8443) else "http"
            url    = f"{scheme}://{self.target}:{p['port']}"
            out    = self.out_dir / f"gobuster_{p['port']}.txt"
            cmd    = (f"gobuster dir -u {url} -w {wordlist} "
                      f"-t 50 -q -o {out} "
                      f"--timeout 10s -k 2>/dev/null")
            log.info(f"gobuster → {url}")
            with Spinner(f"gobuster {url}"):
                subprocess.run(cmd, shell=True, capture_output=True, timeout=300)
            log.success(f"Gobuster output: {out}")

    def run_enum4linux(self):
        if (139 not in self.port_set and 445 not in self.port_set) or not shutil.which("enum4linux"):
            return
        log.section("ENUM4LINUX — SMB/SAMBA ENUMERATION")
        out = self.out_dir / "enum4linux.txt"
        cmd = f"enum4linux -a {self.ip} > {out} 2>&1"
        log.info(f"enum4linux -a {self.ip}")
        with Spinner("enum4linux"):
            subprocess.run(cmd, shell=True, timeout=120)
        log.success(f"Enum4linux output: {out}")

    def run_all(self):
        threads = []
        for fn in [self.run_nikto, self.run_whatweb, self.run_gobuster, self.run_enum4linux]:
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=400)

# ─────────────────────────────────────────────
#  Final Report Generator
# ─────────────────────────────────────────────
def generate_final_report(target_info, nmap, exploit_search, out_dir):
    log.section("GENERATING FINAL ASSESSMENT REPORT")
    ts      = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    rep_path = out_dir / "FINAL_REPORT.txt"

    lines = []
    def w(s=""): lines.append(s)

    w("=" * 70)
    w("  ADVANCED SECURITY ASSESSMENT REPORT — AutoPwnX v2.0")
    w("=" * 70)
    w(f"  Target    : {target_info['original']}")
    w(f"  IP Address: {target_info['ip']}")
    w(f"  Hostname  : {target_info['hostname']}")
    w(f"  Date/Time : {ts}")
    w(f"  Output Dir: {out_dir}")
    w("=" * 70)
    w()
    w("[EXECUTIVE SUMMARY]")
    w(f"  Open Ports Found  : {len(nmap.open_ports)}")
    w(f"  OS Guess          : {nmap.os_guess or 'Unknown'}")
    w(f"  Exploit Findings  : {len(exploit_search.findings)}")
    w()
    w("[OPEN PORTS & SERVICES]")
    w(f"  {'PORT':<10}{'PROTO':<8}{'SERVICE':<20}{'VERSION'}")
    w(f"  {'─'*65}")
    for p in sorted(nmap.open_ports, key=lambda x: x["port"]):
        w(f"  {p['port']:<10}{p['protocol']:<8}{p['service']:<20}{p['version']}")
    w()
    w("[EXPLOITDB FINDINGS]")
    if exploit_search.findings:
        for f in exploit_search.findings:
            w(f"  Port {f['port']} [{f['service']}] — [{f['id']}] {f['title']}")
    else:
        w("  No ExploitDB results found for detected services.")
    w()
    w("[FILES GENERATED]")
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and p.suffix in (".txt", ".xml", ".rc"):
            w(f"  {p.name}")
    w()
    w("[DISCLAIMER]")
    w("  This report is for authorized security testing only.")
    w("  Unauthorized use is illegal.")
    w("=" * 70)

    rep_path.write_text("\n".join(lines))
    log.success(f"Final report saved → {rep_path}")
    return rep_path

# ─────────────────────────────────────────────
#  Main Orchestrator
# ─────────────────────────────────────────────
def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="AutoPwnX — Advanced Automated Security Assessment Tool",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--set-target",  required=True, metavar="IP/URL",
                        help="Target IP address or hostname/URL")
    parser.add_argument("--fast",        action="store_true",
                        help="Fast mode: skip full port scan, UDP, and slow scripts")
    parser.add_argument("--no-msf",     action="store_true",
                        help="Skip Metasploit automation")
    parser.add_argument("--no-extras",  action="store_true",
                        help="Skip Nikto, gobuster, enum4linux, whatweb")
    parser.add_argument("--check-tools", action="store_true",
                        help="Only check tool dependencies and exit")

    args   = parser.parse_args()
    target = args.set_target

    # ── 0. Disclaimer confirmation ──
    print(f"{C.RED}{C.BOLD}")
    print("  ╔══════════════════════════════════════════════════════════╗")
    print("  ║  ⚠  LEGAL NOTICE & AUTHORIZATION REQUIRED               ║")
    print("  ║                                                          ║")
    print("  ║  You must have EXPLICIT written authorization to test    ║")
    print("  ║  the target. Unauthorized scanning/exploitation is       ║")
    print("  ║  a CRIMINAL OFFENSE under the Computer Fraud and         ║")
    print("  ║  Abuse Act (CFAA) and equivalent laws worldwide.         ║")
    print("  ╚══════════════════════════════════════════════════════════╝")
    print(f"{C.RESET}")

    confirm = input(f"  {C.YELLOW}Do you have authorization to test {target}? [yes/NO]{C.RESET}: ").strip().lower()
    if confirm not in ("yes", "y"):
        log.error("Authorization not confirmed. Exiting.")
        sys.exit(0)

    # ── 1. Tool Check ──
    tools_ok = check_tools()
    if args.check_tools:
        sys.exit(0 if tools_ok else 1)

    # ── 2. Resolve Target ──
    log.section("TARGET RESOLUTION")
    target_info = resolve_target(target)
    log.success(f"Original  : {target_info['original']}")
    log.success(f"IP Address: {target_info['ip']}")
    log.success(f"Hostname  : {target_info['hostname']}")

    # ── 3. Setup output directory ──
    out_dir = log.setup(target_info["ip"])
    log.success(f"Output dir: {out_dir}")

    # ── 4. NMAP Scanning ──
    nmap = NmapScanner(target_info["ip"], out_dir, fast=args.fast)

    nmap.run_quick()

    if not args.fast:
        nmap.run_full()
        nmap.run_os_detect()
        nmap.run_udp_top()

    if nmap.open_ports:
        nmap.run_vuln_scripts()

    nmap.print_summary()

    if not nmap.open_ports:
        log.warn("No open ports detected. The target may be firewalled or down.")
        log.warn("Generating minimal report...")
        exploit_search = ExploitSearch([], out_dir)
        generate_final_report(target_info, nmap, exploit_search, out_dir)
        return

    # ── 5. Exploit Search ──
    log.section("CVE & EXPLOIT SEARCH")
    exploit_search = ExploitSearch(nmap.open_ports, out_dir)
    exploit_search.search_searchsploit()
    msf_keywords = exploit_search.get_msf_modules()
    log.success(f"Identified {len(msf_keywords)} potential Metasploit keyword(s)")

    # ── 6. Metasploit Automation ──
    if not args.no_msf and shutil.which("msfconsole"):
        msf = MetasploitEngine(target_info["ip"], nmap.open_ports, out_dir)
        msf.db_nmap_import(out_dir / "nmap_full.xml")
        msf.search_and_run_modules(msf_keywords)
    elif args.no_msf:
        log.warn("Metasploit skipped (--no-msf flag)")
    else:
        log.warn("msfconsole not found — skipping Metasploit")

    # ── 7. Additional Scanners ──
    if not args.no_extras:
        extras = AdditionalScanners(
            target_info["hostname"], target_info["ip"],
            nmap.open_ports, out_dir
        )
        extras.run_all()

    # ── 8. Final Report ──
    generate_final_report(target_info, nmap, exploit_search, out_dir)

    log.section("ASSESSMENT COMPLETE")
    log.success(f"All results saved to: {out_dir}")
    log.success("Review FINAL_REPORT.txt for a complete summary.")
    print(f"\n{C.DIM}  AutoPwnX v2.0 — For Authorized Testing Only{C.RESET}\n")

# ─────────────────────────────────────────────
if __name__ == "__main__":
    def _sigint(sig, frame):
        print(f"\n\n{C.YELLOW}[!] Interrupted by user. Exiting cleanly...{C.RESET}\n")
        sys.exit(0)
    signal.signal(signal.SIGINT, _sigint)
    main()
