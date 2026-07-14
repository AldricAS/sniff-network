#!/usr/bin/env python3
"""
sniff - Simple CLI recon & networking tool
Author: AldX

Features:
   1. Track IP address location/ISP info
   2. Resolve a domain to its IP address
   3. Whois lookup for a domain/URL
   4. Fetch content from a URL/website
   5. Screenshot a website from a URL
   6. Phishing check (5x checks across different platforms)
   7. Port scanner (common ports)
   8. Ping / latency test
   9. Traceroute
  10. DNS records lookup (A, AAAA, MX, NS, TXT, CNAME, SOA)
  11. Subdomain finder (certificate transparency)
  12. HTTP security headers checker
  13. SSL/TLS certificate checker
  14. Public IP checker ("What's my IP")
  15. Reverse DNS (PTR) lookup
  16. HTTP redirect chain tracer
  17. Website uptime / availability checker
  18. CDN / WAF detection
  19. Email security check (MX / SPF / DMARC)
  20. Banner grabber (service banner on an open port)
"""

import ssl
import sys
import time
import socket
import platform
import subprocess
import argparse
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    print("[!] The 'requests' module is not installed. Run: pip install -r requirements.txt")
    sys.exit(1)

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

    class _Dummy:
        def __getattr__(self, _):
            return ""
    Fore = _Dummy()
    Style = _Dummy()

try:
    import whois as pywhois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

try:
    import dns.resolver as dns_resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


# ---------- Color helpers ----------

C_TITLE = Fore.CYAN + Style.BRIGHT
C_LABEL = Fore.YELLOW
C_VALUE = Fore.WHITE
C_OK = Fore.GREEN + Style.BRIGHT
C_ERR = Fore.RED + Style.BRIGHT
C_WARN = Fore.MAGENTA
C_MENU = Fore.CYAN
C_PROMPT = Fore.GREEN + Style.BRIGHT
C_DIM = Style.DIM
RESET = Style.RESET_ALL

# gradient palette for the banner
GRADIENT = [Fore.MAGENTA, Fore.RED, Fore.YELLOW, Fore.GREEN, Fore.CYAN, Fore.BLUE]

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1723: "PPTP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]

CDN_WAF_SIGNATURES = [
    ("cf-ray", "Cloudflare"),
    ("cf-cache-status", "Cloudflare"),
    ("x-akamai-transformed", "Akamai"),
    ("akamai-", "Akamai"),
    ("x-sucuri-id", "Sucuri"),
    ("x-sucuri-cache", "Sucuri"),
    ("x-cdn", "Generic CDN"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("x-fastly-request-id", "Fastly"),
    ("x-vercel-id", "Vercel"),
    ("server:cloudflare", "Cloudflare"),
    ("server:awselb", "AWS Elastic Load Balancer"),
    ("server:nginx", "nginx (generic, not necessarily a CDN/WAF)"),
]


def ok(msg):
    print(f"{C_OK}[+]{RESET} {msg}")


def err(msg):
    print(f"{C_ERR}[!]{RESET} {msg}")


def warn(msg):
    print(f"{C_WARN}[*]{RESET} {msg}")


def print_header(title: str):
    line = "=" * 50
    print(f"\n{C_TITLE}{line}")
    print(f" {title}")
    print(f"{line}{RESET}")


def print_field(label: str, value):
    if value in (None, "", [], {}):
        return
    print(f"{C_LABEL}{label:<20}{RESET}: {C_VALUE}{value}{RESET}")


# ---------- General helpers ----------

def clean_domain(raw: str) -> str:
    """Extract a clean hostname from input, whether it's a plain domain or full URL."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    return parsed.netloc.split(":")[0]


def normalize_url(raw: str) -> str:
    """Ensure the URL has a scheme (http/https)."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def as_host(target: str) -> str:
    """Return a bare hostname whether given a URL, domain, or IP."""
    if "://" in target or "/" in target:
        return clean_domain(target)
    return target.strip()


# ---------- Feature 1: Track IP Address ----------

def track_ip(ip: str):
    print_header(f"Track IP: {ip}")
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
        data = resp.json()
        if data.get("status") == "fail":
            err(f"Failed: {data.get('message', 'unknown error')}")
            return
        print_field("IP", data.get("query"))
        print_field("Country", data.get("country"))
        print_field("Country Code", data.get("countryCode"))
        print_field("Region", data.get("regionName"))
        print_field("City", data.get("city"))
        print_field("ZIP", data.get("zip"))
        print_field("Latitude", data.get("lat"))
        print_field("Longitude", data.get("lon"))
        print_field("Timezone", data.get("timezone"))
        print_field("ISP", data.get("isp"))
        print_field("Organization", data.get("org"))
        print_field("AS", data.get("as"))
        ok("Done.")
    except requests.exceptions.Timeout:
        err("Timeout: ip-api.com server did not respond.")
    except requests.RequestException as e:
        err(f"Connection error: {e}")


# ---------- Feature 2: Domain -> IP ----------

def domain_to_ip(domain: str):
    host = clean_domain(domain)
    print_header(f"Resolve domain: {host}")
    try:
        ip = socket.gethostbyname(host)
        print_field("Domain", host)
        print_field("IP", ip)
        try:
            ips = socket.gethostbyname_ex(host)[2]
            if len(ips) > 1:
                print_field("All IPs", ", ".join(ips))
        except socket.error:
            pass
        ok("Done.")
    except socket.gaierror:
        err(f"Domain '{host}' could not be resolved. Double-check the spelling.")


# ---------- Feature 3: Whois ----------

def whois_lookup(domain: str, timeout: int = 10):
    host = clean_domain(domain)
    print_header(f"Whois: {host}")
    if not HAS_WHOIS:
        err("The 'python-whois' module is not installed. Run: pip install -r requirements.txt")
        return

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        w = pywhois.whois(host)

        def get(key):
            if isinstance(w, dict):
                return w.get(key)
            return getattr(w, key, None)

        print_field("Domain Name", get("domain_name"))
        print_field("Registrar", get("registrar"))
        print_field("Creation Date", get("creation_date"))
        print_field("Expiration Date", get("expiration_date"))
        print_field("Updated Date", get("updated_date"))
        print_field("Name Servers", get("name_servers"))
        print_field("Status", get("status"))
        print_field("Emails", get("emails"))
        print_field("Org", get("org"))
        print_field("Country", get("country"))

        if not any([get("domain_name"), get("registrar"), get("creation_date")]):
            warn("Whois data is empty. The domain may not be publicly registered, or the whois")
            warn("server for this TLD is unsupported / restricts access.")
        else:
            ok("Done.")
    except socket.timeout:
        err(f"Timeout: whois server did not respond within {timeout} seconds.")
        warn("Some TLDs (e.g. certain .id domains) restrict automated whois queries.")
    except ConnectionResetError:
        err("Connection to the whois server was forcibly closed (likely blocked/rate-limited).")
    except Exception as e:
        err(f"Whois failed: {e}")
    finally:
        socket.setdefaulttimeout(old_timeout)


# ---------- Feature 4: Fetch URL ----------

def fetch_url(url: str, save: bool = False):
    target = normalize_url(url)
    print_header(f"Fetch: {target}")
    try:
        resp = requests.get(target, timeout=15, headers={"User-Agent": "sniff-cli/1.0"})
        print_field("Status Code", resp.status_code)
        print_field("Final URL", resp.url)
        print_field("Content-Type", resp.headers.get("Content-Type", "-"))
        print_field("Size", f"{len(resp.content)} bytes")
        print(f"\n{C_DIM}--- Preview (first 500 characters) ---{RESET}")
        print(resp.text[:500])
        if save:
            fname = "fetch_output.html"
            with open(fname, "w", encoding="utf-8") as f:
                f.write(resp.text)
            ok(f"Full content saved to: {fname}")
        else:
            ok("Done.")
    except requests.exceptions.ConnectionError as e:
        if "NameResolutionError" in str(e) or "Failed to resolve" in str(e):
            err("Domain could not be resolved. Double-check the URL.")
        else:
            err("Failed to connect to the server: connection refused / server down.")
    except requests.exceptions.Timeout:
        err("Timeout: server did not respond within the given time.")
    except requests.RequestException as e:
        err(f"Fetch error: {e}")


# ---------- Feature 5: Screenshot ----------

def screenshot_url(url: str, output: str = None, max_retry: int = 5, delay: int = 4):
    target = normalize_url(url)
    print_header(f"Screenshot: {target}")
    if not output:
        host = clean_domain(target).replace(".", "_")
        output = f"screenshot_{host}.png"

    shot_url = f"https://s0.wp.com/mshots/v1/{requests.utils.quote(target, safe='')}?w=1280&h=800"

    # The mshots "Generating Preview..." placeholder is small and consistent in size,
    # while a real screenshot is much larger. We use that to detect + retry.
    PLACEHOLDER_MAX_SIZE = 15000  # bytes, rough threshold

    for attempt in range(1, max_retry + 1):
        try:
            resp = requests.get(shot_url, timeout=30)
            if resp.status_code == 200 and resp.headers.get("Content-Type", "").startswith("image"):
                size = len(resp.content)
                if size > PLACEHOLDER_MAX_SIZE:
                    with open(output, "wb") as f:
                        f.write(resp.content)
                    ok(f"Screenshot saved to: {output} ({size} bytes)")
                    return
                else:
                    warn(f"Attempt {attempt}/{max_retry}: page is still rendering (placeholder), waiting {delay}s...")
                    time.sleep(delay)
            else:
                err(f"Failed to capture screenshot. Status: {resp.status_code}")
                return
        except requests.RequestException as e:
            err(f"Screenshot error: {e}")
            return

    warn("Retried several times but the result is still a placeholder.")
    with open(output, "wb") as f:
        f.write(resp.content)
    warn(f"Placeholder image saved anyway to: {output} — try running it again in a moment.")


# ---------- Feature 6: Phishing Check (5x across different platforms) ----------

def _dns_blacklist_check(host: str, zone: str, timeout: int = 5):
    """
    Generic check against a public DNS blacklist (RBL/DBL).
    If the host is listed as malicious, a DNS query for '<host>.<zone>' will resolve
    to an IP (usually 127.0.0.x). If clean, the DNS query returns NXDOMAIN.
    This is a pure DNS lookup against the zone.
    """
    query = f"{host}.{zone}"
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        result_ip = socket.gethostbyname(query)
        return {"listed": True, "detail": f"listed (response: {result_ip})"}
    except socket.gaierror:
        return {"listed": False, "detail": "not listed"}
    except socket.timeout:
        return {"listed": None, "detail": "DNS query timed out"}
    finally:
        socket.setdefaulttimeout(old_timeout)


def _check_urlhaus(url: str):
    """abuse.ch URLhaus - malware/phishing URL database."""
    try:
        resp = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            timeout=10,
        )
        data = resp.json()
        status = data.get("query_status")
        if status == "ok":
            threat = data.get("threat", "malicious")
            tags = ", ".join(data.get("tags") or []) or "-"
            return {"listed": True, "detail": f"listed as {threat} (tags: {tags})"}
        elif status == "no_results":
            return {"listed": False, "detail": "not found in database"}
        else:
            return {"listed": None, "detail": f"unknown status: {status}"}
    except requests.RequestException as e:
        return {"listed": None, "detail": f"connection failed: {e}"}


def _check_phishtank(url: str):
    """PhishTank - crowdsourced phishing URL database (rate-limited public query)."""
    try:
        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json"},
            headers={"User-Agent": "phishtank/sniff-cli"},
            timeout=10,
        )
        if resp.status_code != 200:
            return {"listed": None, "detail": f"HTTP {resp.status_code} (possibly rate-limited)"}
        data = resp.json()
        results = data.get("results", {})
        in_db = results.get("in_database", False)
        if not in_db:
            return {"listed": False, "detail": "not found in database"}
        is_phish = results.get("valid")
        if is_phish:
            return {"listed": True, "detail": "confirmed as phishing"}
        else:
            return {"listed": False, "detail": "reported previously, not confirmed"}
    except (requests.RequestException, ValueError) as e:
        return {"listed": None, "detail": f"connection/parsing failed: {e}"}


def _check_openphish(url: str):
    """OpenPhish community feed - public list of phishing URLs (updated periodically)."""
    try:
        resp = requests.get("https://openphish.com/feed.txt", timeout=15)
        feed_urls = set(line.strip() for line in resp.text.splitlines() if line.strip())
        target = url.rstrip("/")
        matched = any(u.rstrip("/") == target for u in feed_urls)
        if matched:
            return {"listed": True, "detail": "exact match found in community feed"}
        # also check by host, since OpenPhish entries are often exact URLs
        host = clean_domain(url)
        host_match = any(host in u for u in feed_urls)
        if host_match:
            return {"listed": True, "detail": f"domain '{host}' appears in community feed"}
        return {"listed": False, "detail": "not found in community feed"}
    except requests.RequestException as e:
        return {"listed": None, "detail": f"failed to fetch feed: {e}"}


def _check_spamhaus_dbl(url: str):
    """Spamhaus DBL - domain blocklist (spam/malware/phishing domains)."""
    host = clean_domain(url)
    return _dns_blacklist_check(host, "dbl.spamhaus.org")


def _check_surbl(url: str):
    """SURBL - multi-category domain/URL blocklist (including phishing)."""
    host = clean_domain(url)
    return _dns_blacklist_check(host, "multi.surbl.org")


def check_phishing(url: str):
    target = normalize_url(url)
    host = clean_domain(target)
    print_header(f"Phishing Check (5x): {target}")

    checks = [
        ("URLhaus (abuse.ch)", _check_urlhaus, target),
        ("PhishTank", _check_phishtank, target),
        ("OpenPhish", _check_openphish, target),
        ("Spamhaus DBL", _check_spamhaus_dbl, target),
        ("SURBL", _check_surbl, target),
    ]

    listed_count = 0
    clean_count = 0
    unknown_count = 0

    print()
    for i, (name, fn, arg) in enumerate(checks, start=1):
        color = GRADIENT[i % len(GRADIENT)]
        print(f"{color}[{i}/5]{RESET} Checking via {C_LABEL}{name}{RESET}...", end=" ", flush=True)
        result = fn(arg)
        listed = result["listed"]
        detail = result["detail"]

        if listed is True:
            listed_count += 1
            print(f"{C_ERR}FLAGGED{RESET} - {detail}")
        elif listed is False:
            clean_count += 1
            print(f"{C_OK}CLEAN{RESET} - {detail}")
        else:
            unknown_count += 1
            print(f"{C_WARN}UNKNOWN{RESET} - {detail}")

        time.sleep(1)  # small delay to be polite to public servers

    print()
    print_header("Summary")
    print_field("Target", target)
    print_field("Host", host)
    print_field("Flagged as phishing/malicious", f"{listed_count}/5")
    print_field("Reported clean", f"{clean_count}/5")
    print_field("Unknown/failed", f"{unknown_count}/5")

    print()
    if listed_count >= 2:
        print(f"{C_ERR}[!] VERDICT: LIKELY PHISHING / DANGEROUS{RESET}")
        print(f"{C_WARN}    Do not enter credentials or personal data on this site.{RESET}")
    elif listed_count == 1:
        print(f"{C_WARN}[*] VERDICT: SUSPICIOUS{RESET}")
        print(f"{C_WARN}    Flagged by 1 source, proceed with caution and verify manually.{RESET}")
    elif clean_count >= 4:
        print(f"{C_OK}[+] VERDICT: LOOKS SAFE{RESET}")
        print(f"{C_DIM}    Not found in the public phishing databases checked.{RESET}")
    else:
        print(f"{C_WARN}[*] VERDICT: INCONCLUSIVE{RESET}")
        print(f"{C_DIM}    Too many sources failed/unknown, try running it again.{RESET}")

    ok("Done.")


# ---------- Feature 7: Port Scanner ----------

def port_scan(target: str, ports=None, timeout: float = 1.0):
    host = as_host(target)
    print_header(f"Port Scan: {host}")

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        err(f"Host '{host}' could not be resolved.")
        return

    print_field("Host", host)
    print_field("IP", ip)

    scan_ports = sorted(set(ports)) if ports else sorted(COMMON_PORTS.keys())

    warn(f"Scanning {len(scan_ports)} port(s). Only scan hosts you own or have permission to test.")
    print()

    open_ports = []
    for port in scan_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        service = COMMON_PORTS.get(port, "unknown")
        if result == 0:
            open_ports.append(port)
            print(f"{C_OK}[OPEN]{RESET}   port {C_VALUE}{port:<6}{RESET} ({service})")
        sock.close()

    print()
    if open_ports:
        ok(f"{len(open_ports)} open port(s) found: {', '.join(str(p) for p in open_ports)}")
    else:
        warn("No open ports found among those scanned.")
    ok("Done.")


# ---------- Feature 8: Ping / Latency Test ----------

def ping_host(target: str, count: int = 4):
    host = as_host(target)
    print_header(f"Ping: {host}")

    system = platform.system().lower()
    cmd = ["ping", "-n", str(count), host] if system == "windows" else ["ping", "-c", str(count), host]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=count * 5 + 10)
        output = result.stdout.strip() or result.stderr.strip()
        if output:
            print(f"{C_DIM}{output}{RESET}")
        if result.returncode == 0:
            ok("Host is reachable.")
        else:
            err("Host did not respond (unreachable, or ICMP is blocked by a firewall).")
    except FileNotFoundError:
        err("The 'ping' command was not found on this system.")
    except subprocess.TimeoutExpired:
        err("Ping timed out.")
    except Exception as e:
        err(f"Ping error: {e}")


# ---------- Feature 9: Traceroute ----------

def traceroute_host(target: str, max_hops: int = 30):
    host = as_host(target)
    print_header(f"Traceroute: {host}")

    system = platform.system().lower()
    cmd = ["tracert", "-h", str(max_hops), host] if system == "windows" else ["traceroute", "-m", str(max_hops), host]

    try:
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        for line in process.stdout:
            print(f"{C_VALUE}{line.rstrip()}{RESET}")
        process.wait(timeout=120)
        if process.returncode == 0:
            ok("Done.")
        else:
            warn("Traceroute finished with a non-zero exit code (some hops may have timed out).")
    except FileNotFoundError:
        err(f"The '{cmd[0]}' command was not found on this system.")
        if system != "windows":
            warn("On Debian/Ubuntu you can install it with: sudo apt install traceroute")
    except subprocess.TimeoutExpired:
        err("Traceroute timed out.")
    except Exception as e:
        err(f"Traceroute error: {e}")


# ---------- Feature 10: DNS Records Lookup ----------

def dns_lookup(domain: str):
    host = clean_domain(domain)
    print_header(f"DNS Records: {host}")

    if not HAS_DNSPYTHON:
        warn("The 'dnspython' module is not installed, falling back to basic A record lookup only.")
        warn("For full record types (MX, TXT, NS, etc.), run: pip install dnspython")
        try:
            ip = socket.gethostbyname(host)
            print_field("A", ip)
            ok("Done.")
        except socket.gaierror:
            err(f"Domain '{host}' could not be resolved.")
        return

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    found_any = False

    for rtype in record_types:
        try:
            answers = dns_resolver.resolve(host, rtype, lifetime=8)
            values = [str(r).strip() for r in answers]
            print_field(rtype, "; ".join(values))
            found_any = True
        except dns_resolver.NoAnswer:
            continue
        except dns_resolver.NXDOMAIN:
            err(f"Domain '{host}' does not exist.")
            return
        except dns_resolver.NoNameservers:
            warn(f"{rtype}: no nameservers responded.")
        except Exception as e:
            warn(f"{rtype}: lookup failed ({e})")

    if found_any:
        ok("Done.")
    else:
        warn("No DNS records found for this domain.")


# ---------- Feature 11: Subdomain Finder ----------

def find_subdomains(domain: str, limit: int = 100):
    host = clean_domain(domain)
    print_header(f"Subdomain Finder: {host}")
    warn("Source: crt.sh (certificate transparency logs).")

    try:
        resp = requests.get(f"https://crt.sh/?q=%25.{host}&output=json", timeout=30)
        if resp.status_code != 200:
            err(f"crt.sh returned HTTP {resp.status_code} (it may be temporarily overloaded).")
            return
        data = resp.json()
    except requests.exceptions.Timeout:
        err("Timeout while querying crt.sh (the service can be slow, try again).")
        return
    except (requests.RequestException, ValueError) as e:
        err(f"Failed to query/parse crt.sh: {e}")
        return

    subdomains = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        for line in name_value.split("\n"):
            line = line.strip().lower()
            if line and "*" not in line and line.endswith(host):
                subdomains.add(line)

    if not subdomains:
        warn("No subdomains found in certificate transparency logs.")
        return

    sorted_subs = sorted(subdomains)
    print()
    for sub in sorted_subs[:limit]:
        print(f"{C_OK}-{RESET} {C_VALUE}{sub}{RESET}")

    print()
    ok(f"{len(sorted_subs)} unique subdomain(s) found" + (f" (showing first {limit})" if len(sorted_subs) > limit else ""))


# ---------- Feature 12: HTTP Security Headers Checker ----------

def check_security_headers(url: str):
    target = normalize_url(url)
    print_header(f"Security Headers: {target}")

    try:
        resp = requests.get(target, timeout=15, headers={"User-Agent": "sniff-cli/1.0"}, allow_redirects=True)
    except requests.RequestException as e:
        err(f"Failed to fetch the page: {e}")
        return

    headers = resp.headers
    present = 0
    print()
    for h in SECURITY_HEADERS:
        value = headers.get(h)
        if value:
            present += 1
            display_value = value if len(value) <= 60 else value[:57] + "..."
            print(f"{C_OK}[PRESENT]{RESET} {C_LABEL}{h:<28}{RESET}: {C_VALUE}{display_value}{RESET}")
        else:
            print(f"{C_ERR}[MISSING]{RESET} {C_LABEL}{h}{RESET}")

    print()
    score = present
    total = len(SECURITY_HEADERS)
    print_field("Score", f"{score}/{total} headers present")

    if score == total:
        print(f"{C_OK}[+] Excellent security header coverage.{RESET}")
    elif score >= total // 2:
        print(f"{C_WARN}[*] Decent coverage, but some important headers are missing.{RESET}")
    else:
        print(f"{C_ERR}[!] Weak security header coverage, consider hardening this site.{RESET}")
    ok("Done.")


# ---------- Feature 13: SSL/TLS Certificate Checker ----------

def check_ssl_certificate(domain: str, port: int = 443):
    host = clean_domain(domain)
    print_header(f"SSL/TLS Certificate: {host}:{port}")

    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()
    except socket.gaierror:
        err(f"Domain '{host}' could not be resolved.")
        return
    except (socket.timeout, ConnectionRefusedError):
        err(f"Could not connect to {host}:{port} (timeout or connection refused).")
        return
    except ssl.SSLCertVerificationError as e:
        err(f"Certificate verification failed: {e.verify_message if hasattr(e, 'verify_message') else e}")
        return
    except ssl.SSLError as e:
        err(f"TLS/SSL error: {e}")
        return
    except Exception as e:
        err(f"Unexpected error: {e}")
        return

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    san = cert.get("subjectAltName", [])

    print_field("Common Name", subject.get("commonName"))
    print_field("Issuer", issuer.get("commonName") or issuer.get("organizationName"))
    print_field("Valid From", not_before)
    print_field("Valid Until", not_after)
    print_field("TLS Version", tls_version)
    print_field("Cipher Suite", cipher[0] if cipher else None)
    if san:
        print_field("Alt Names", ", ".join(name for _, name in san[:10]) + (" ..." if len(san) > 10 else ""))

    try:
        expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry_dt - datetime.utcnow()).days
        print()
        if days_left < 0:
            print(f"{C_ERR}[!] Certificate EXPIRED {abs(days_left)} day(s) ago.{RESET}")
        elif days_left <= 14:
            print(f"{C_WARN}[*] Certificate expires soon: {days_left} day(s) left.{RESET}")
        else:
            print(f"{C_OK}[+] Certificate is valid for {days_left} more day(s).{RESET}")
    except (ValueError, TypeError):
        warn("Could not parse the certificate expiry date.")

    ok("Done.")


# ---------- Feature 14: Public IP Checker ----------

def my_public_ip():
    print_header("What's My Public IP")
    try:
        resp = requests.get("https://api.ipify.org?format=json", timeout=10)
        ip = resp.json().get("ip")
        if not ip:
            err("Could not determine public IP.")
            return
        print_field("Public IP", ip)
    except requests.RequestException as e:
        err(f"Failed to fetch public IP: {e}")
        return

    try:
        info_resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
        info = info_resp.json()
        if info.get("status") != "fail":
            print_field("ISP", info.get("isp"))
            print_field("Organization", info.get("org"))
            print_field("Country", info.get("country"))
            print_field("Region", info.get("regionName"))
            print_field("City", info.get("city"))
    except requests.RequestException:
        pass

    ok("Done.")


# ---------- Feature 15: Reverse DNS (PTR) Lookup ----------

def reverse_dns(ip: str):
    print_header(f"Reverse DNS: {ip}")
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip)
        print_field("PTR Record", hostname)
        if aliases:
            print_field("Aliases", ", ".join(aliases))
        ok("Done.")
    except socket.herror:
        warn("No PTR record found for this IP.")
    except socket.gaierror:
        err(f"'{ip}' does not look like a valid IP address.")


# ---------- Feature 16: HTTP Redirect Chain Tracer ----------

def trace_redirects(url: str):
    target = normalize_url(url)
    print_header(f"Redirect Chain: {target}")

    try:
        resp = requests.get(target, timeout=15, headers={"User-Agent": "sniff-cli/1.0"}, allow_redirects=True)
    except requests.RequestException as e:
        err(f"Failed to fetch the URL: {e}")
        return

    chain = list(resp.history) + [resp]
    print()
    for i, step in enumerate(chain, start=1):
        arrow = "  ->" if i > 1 else "Start"
        color = C_WARN if step.status_code in (301, 302, 303, 307, 308) else C_OK
        print(f"{C_DIM}{arrow}{RESET} {color}[{step.status_code}]{RESET} {C_VALUE}{step.url}{RESET}")

    print()
    print_field("Total Hops", len(chain) - 1)
    print_field("Final URL", resp.url)
    print_field("Final Status", resp.status_code)
    ok("Done.")


# ---------- Feature 17: Website Uptime / Availability Checker ----------

def check_uptime(url: str):
    target = normalize_url(url)
    print_header(f"Uptime Check: {target}")

    try:
        start = time.perf_counter()
        resp = requests.get(target, timeout=15, headers={"User-Agent": "sniff-cli/1.0"})
        elapsed_ms = (time.perf_counter() - start) * 1000
    except requests.exceptions.Timeout:
        err("UP: NO - request timed out.")
        return
    except requests.RequestException as e:
        err(f"UP: NO - {e}")
        return

    print_field("Status Code", resp.status_code)
    print_field("Response Time", f"{elapsed_ms:.0f} ms")

    if resp.status_code < 400:
        print(f"{C_OK}[+] Site is UP.{RESET}")
    else:
        print(f"{C_WARN}[*] Site responded, but with an error status code.{RESET}")

    if elapsed_ms < 500:
        print(f"{C_OK}[+] Response time is fast.{RESET}")
    elif elapsed_ms < 2000:
        print(f"{C_WARN}[*] Response time is moderate.{RESET}")
    else:
        print(f"{C_ERR}[!] Response time is slow.{RESET}")
    ok("Done.")


# ---------- Feature 18: CDN / WAF Detection ----------

def detect_cdn_waf(url: str):
    target = normalize_url(url)
    print_header(f"CDN / WAF Detection: {target}")

    try:
        resp = requests.get(target, timeout=15, headers={"User-Agent": "sniff-cli/1.0"})
    except requests.RequestException as e:
        err(f"Failed to fetch the page: {e}")
        return

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    server_header = headers_lower.get("server", "").lower()

    matches = []
    for key, name in CDN_WAF_SIGNATURES:
        if ":" in key:
            hkey, hval = key.split(":", 1)
            if hkey == "server" and hval in server_header:
                matches.append(name)
        elif key in headers_lower:
            matches.append(name)

    matches = sorted(set(matches))

    if matches:
        for m in matches:
            print(f"{C_OK}[DETECTED]{RESET} {C_VALUE}{m}{RESET}")
        ok(f"{len(matches)} signature(s) matched.")
    else:
        warn("No known CDN/WAF signatures detected (this doesn't guarantee there isn't one).")

    print()
    print_field("Server Header", resp.headers.get("Server", "-"))
    ok("Done.")


# ---------- Feature 19: Email Security Check (MX / SPF / DMARC) ----------

def check_email_security(domain: str):
    host = clean_domain(domain)
    print_header(f"Email Security Check: {host}")

    if not HAS_DNSPYTHON:
        err("The 'dnspython' module is required for this feature. Run: pip install dnspython")
        return

    # MX records
    try:
        mx_answers = dns_resolver.resolve(host, "MX", lifetime=8)
        mx_records = sorted(str(r.exchange).rstrip(".") for r in mx_answers)
        print_field("MX Records", "; ".join(mx_records))
    except dns_resolver.NoAnswer:
        warn("No MX records found (this domain may not receive email directly).")
    except dns_resolver.NXDOMAIN:
        err(f"Domain '{host}' does not exist.")
        return
    except Exception as e:
        warn(f"MX lookup failed: {e}")

    # SPF record (in TXT)
    spf_found = None
    try:
        txt_answers = dns_resolver.resolve(host, "TXT", lifetime=8)
        for r in txt_answers:
            txt_value = "".join(s.decode() if isinstance(s, bytes) else s for s in r.strings) \
                if hasattr(r, "strings") else str(r).strip('"')
            if txt_value.lower().startswith("v=spf1"):
                spf_found = txt_value
                break
    except Exception:
        pass

    if spf_found:
        print_field("SPF Record", spf_found)
    else:
        warn("No SPF record found.")

    # DMARC record
    dmarc_found = None
    try:
        dmarc_answers = dns_resolver.resolve(f"_dmarc.{host}", "TXT", lifetime=8)
        for r in dmarc_answers:
            txt_value = "".join(s.decode() if isinstance(s, bytes) else s for s in r.strings) \
                if hasattr(r, "strings") else str(r).strip('"')
            if txt_value.lower().startswith("v=dmarc1"):
                dmarc_found = txt_value
                break
    except dns_resolver.NXDOMAIN:
        pass
    except Exception:
        pass

    if dmarc_found:
        print_field("DMARC Record", dmarc_found)
    else:
        warn("No DMARC record found.")

    print()
    score = sum([bool(spf_found), bool(dmarc_found)])
    if score == 2:
        print(f"{C_OK}[+] Good email security posture (SPF + DMARC present).{RESET}")
    elif score == 1:
        print(f"{C_WARN}[*] Partial email security (only one of SPF/DMARC present).{RESET}")
    else:
        print(f"{C_ERR}[!] Weak email security (no SPF/DMARC found), domain may be spoofable.{RESET}")
    ok("Done.")


# ---------- Feature 20: Banner Grabber ----------

def banner_grab(target: str, port: int, timeout: float = 5.0):
    host = as_host(target)
    print_header(f"Banner Grab: {host}:{port}")

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        err(f"Host '{host}' could not be resolved.")
        return

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))

            if port in (80, 8080, 443, 8443):
                request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sniff-cli/1.0\r\nConnection: close\r\n\r\n"
                if port in (443, 8443):
                    context = ssl.create_default_context()
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        ssock.sendall(request.encode())
                        data = ssock.recv(4096)
                else:
                    sock.sendall(request.encode())
                    data = sock.recv(4096)
            else:
                # many services (SSH, FTP, SMTP, etc.) send a banner right after connecting
                data = sock.recv(4096)

        banner = data.decode(errors="replace").strip()
        if banner:
            print(f"\n{C_DIM}--- Raw banner ---{RESET}")
            print(banner[:1000])
            ok("Banner captured.")
        else:
            warn("Connected, but no banner data was received.")
    except socket.timeout:
        err(f"Timeout connecting to or reading from {host}:{port}.")
    except ConnectionRefusedError:
        err(f"Connection refused on {host}:{port} (port likely closed).")
    except ssl.SSLError as e:
        err(f"TLS error: {e}")
    except Exception as e:
        err(f"Banner grab error: {e}")


# ---------- Interactive Menu ----------

def print_banner():
    art = [
        r" ███████╗███╗   ██╗██╗███████╗███████╗",
        r" ██╔════╝████╗  ██║██║██╔════╝██╔════╝",
        r" ███████╗██╔██╗ ██║██║█████╗  █████╗  ",
        r" ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ",
        r" ███████║██║ ╚████║██║██║     ██║     ",
        r" ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ",
    ]
    tagline = "CLI Recon & Networking Toolkit  •  20 Features"
    author = "Author: AldX"

    inner_width = max(max(len(line) for line in art), len(tagline), len(author)) + 2

    def grad_line(text, offset=0):
        out = ""
        for i, ch in enumerate(text):
            out += GRADIENT[(i // 3 + offset) % len(GRADIENT)] + Style.BRIGHT + ch
        return out + RESET

    print()
    print(f"{Fore.CYAN}{Style.DIM}  ┌{'─' * inner_width}┐{RESET}")
    for i, line in enumerate(art):
        padded = line.center(inner_width)
        print(f"{Fore.CYAN}{Style.DIM}  │{RESET}{grad_line(padded, offset=i * 2)}{Fore.CYAN}{Style.DIM}│{RESET}")
    print(f"{Fore.CYAN}{Style.DIM}  ├{'─' * inner_width}┤{RESET}")
    print(f"{Fore.CYAN}{Style.DIM}  │{RESET}{Fore.WHITE}{Style.BRIGHT}{tagline.center(inner_width)}{RESET}{Fore.CYAN}{Style.DIM}│{RESET}")
    print(f"{Fore.CYAN}{Style.DIM}  │{RESET}{Fore.GREEN}{Style.BRIGHT}{author.center(inner_width)}{RESET}{Fore.CYAN}{Style.DIM}│{RESET}")
    print(f"{Fore.CYAN}{Style.DIM}  └{'─' * inner_width}┘{RESET}")


MENU_ITEMS = [
    ("1", "Track an IP address"),
    ("2", "Resolve a domain to its IP"),
    ("3", "Whois lookup for a domain/URL"),
    ("4", "Fetch a URL/website"),
    ("5", "Screenshot a website from a URL"),
    ("6", "Phishing check (5x checks across platforms)"),
    ("7", "Port scanner (common ports)"),
    ("8", "Ping / latency test"),
    ("9", "Traceroute"),
    ("10", "DNS records lookup"),
    ("11", "Subdomain finder"),
    ("12", "HTTP security headers checker"),
    ("13", "SSL/TLS certificate checker"),
    ("14", "What's my public IP"),
    ("15", "Reverse DNS (PTR) lookup"),
    ("16", "HTTP redirect chain tracer"),
    ("17", "Website uptime / availability checker"),
    ("18", "CDN / WAF detection"),
    ("19", "Email security check (MX/SPF/DMARC)"),
    ("20", "Banner grabber (service banner on a port)"),
]


def interactive_menu():
    print_banner()
    while True:
        print(f"\n{C_MENU}Select a menu option:{RESET}")
        for key, label in MENU_ITEMS:
            print(f"  {C_LABEL}{key:<3}{RESET} {label}")
        print(f"  {C_LABEL}0  {RESET} Exit")
        choice = input(f"\n{C_PROMPT}> Choice: {RESET}").strip()

        if choice == "1":
            ip = input("Enter IP address: ").strip()
            if ip:
                track_ip(ip)
        elif choice == "2":
            domain = input("Enter domain: ").strip()
            if domain:
                domain_to_ip(domain)
        elif choice == "3":
            domain = input("Enter domain/URL: ").strip()
            if domain:
                whois_lookup(domain)
        elif choice == "4":
            url = input("Enter URL: ").strip()
            if url:
                save = input("Save result to file? (y/n): ").strip().lower() == "y"
                fetch_url(url, save)
        elif choice == "5":
            url = input("Enter URL: ").strip()
            if url:
                screenshot_url(url)
        elif choice == "6":
            url = input("Enter URL to check: ").strip()
            if url:
                check_phishing(url)
        elif choice == "7":
            target = input("Enter host/IP/domain to scan: ").strip()
            if target:
                port_scan(target)
        elif choice == "8":
            target = input("Enter host/IP/domain to ping: ").strip()
            if target:
                ping_host(target)
        elif choice == "9":
            target = input("Enter host/IP/domain to trace: ").strip()
            if target:
                traceroute_host(target)
        elif choice == "10":
            domain = input("Enter domain: ").strip()
            if domain:
                dns_lookup(domain)
        elif choice == "11":
            domain = input("Enter domain: ").strip()
            if domain:
                find_subdomains(domain)
        elif choice == "12":
            url = input("Enter URL: ").strip()
            if url:
                check_security_headers(url)
        elif choice == "13":
            domain = input("Enter domain: ").strip()
            if domain:
                check_ssl_certificate(domain)
        elif choice == "14":
            my_public_ip()
        elif choice == "15":
            ip = input("Enter IP address: ").strip()
            if ip:
                reverse_dns(ip)
        elif choice == "16":
            url = input("Enter URL: ").strip()
            if url:
                trace_redirects(url)
        elif choice == "17":
            url = input("Enter URL: ").strip()
            if url:
                check_uptime(url)
        elif choice == "18":
            url = input("Enter URL: ").strip()
            if url:
                detect_cdn_waf(url)
        elif choice == "19":
            domain = input("Enter domain: ").strip()
            if domain:
                check_email_security(domain)
        elif choice == "20":
            target = input("Enter host/IP/domain: ").strip()
            port_str = input("Enter port: ").strip()
            if target and port_str.isdigit():
                banner_grab(target, int(port_str))
            elif target:
                err("Invalid port.")
        elif choice == "0":
            print(f"{C_OK}Bye!{RESET}")
            break
        else:
            err("Invalid choice.")


# ---------- Entry point (menu OR direct arguments) ----------

def main():
    parser = argparse.ArgumentParser(
        description="sniff - CLI recon & networking tool (20 features: IP lookup, DNS, whois, fetch, "
                     "screenshot, phishing check, port scan, ping, traceroute, subdomains, SSL, and more) "
                     "| Author: AldX"
    )
    sub = parser.add_subparsers(dest="command")

    p1 = sub.add_parser("ip", help="Track information from an IP address")
    p1.add_argument("target", help="IP address")

    p2 = sub.add_parser("resolve", help="Resolve a domain to its IP")
    p2.add_argument("target", help="Domain")

    p3 = sub.add_parser("whois", help="Whois lookup")
    p3.add_argument("target", help="Domain/URL")
    p3.add_argument("--timeout", type=int, default=10, help="Timeout in seconds (default 10)")

    p4 = sub.add_parser("fetch", help="Fetch content from a URL")
    p4.add_argument("target", help="URL")
    p4.add_argument("--save", action="store_true", help="Save the result to an HTML file")

    p5 = sub.add_parser("shot", help="Screenshot a website")
    p5.add_argument("target", help="URL")
    p5.add_argument("-o", "--output", help="Output filename (default auto-generated)")
    p5.add_argument("--retry", type=int, default=5, help="Number of retries (default 5)")

    p6 = sub.add_parser("phish", help="Check a URL for phishing across 5 platforms")
    p6.add_argument("target", help="URL to check")

    p7 = sub.add_parser("portscan", help="Scan common ports on a host")
    p7.add_argument("target", help="Host/IP/domain")
    p7.add_argument("-p", "--ports", help="Comma-separated list of ports (default: common ports)")
    p7.add_argument("--timeout", type=float, default=1.0, help="Timeout per port in seconds (default 1.0)")

    p8 = sub.add_parser("ping", help="Ping a host to test latency/reachability")
    p8.add_argument("target", help="Host/IP/domain")
    p8.add_argument("-c", "--count", type=int, default=4, help="Number of pings (default 4)")

    p9 = sub.add_parser("traceroute", help="Trace the network path to a host")
    p9.add_argument("target", help="Host/IP/domain")
    p9.add_argument("--max-hops", type=int, default=30, help="Maximum hops (default 30)")

    p10 = sub.add_parser("dns", help="Look up DNS records for a domain")
    p10.add_argument("target", help="Domain")

    p11 = sub.add_parser("subdomains", help="Find subdomains via certificate transparency logs")
    p11.add_argument("target", help="Domain")
    p11.add_argument("--limit", type=int, default=100, help="Max subdomains to display (default 100)")

    p12 = sub.add_parser("headers", help="Check HTTP security headers")
    p12.add_argument("target", help="URL")

    p13 = sub.add_parser("sslcheck", help="Check SSL/TLS certificate info")
    p13.add_argument("target", help="Domain")
    p13.add_argument("--port", type=int, default=443, help="Port (default 443)")

    sub.add_parser("myip", help="Show your public IP and its info")

    p15 = sub.add_parser("rdns", help="Reverse DNS (PTR) lookup")
    p15.add_argument("target", help="IP address")

    p16 = sub.add_parser("redirects", help="Trace the HTTP redirect chain of a URL")
    p16.add_argument("target", help="URL")

    p17 = sub.add_parser("uptime", help="Check if a website is up and measure response time")
    p17.add_argument("target", help="URL")

    p18 = sub.add_parser("cdncheck", help="Detect CDN/WAF in front of a website")
    p18.add_argument("target", help="URL")

    p19 = sub.add_parser("emailsec", help="Check MX/SPF/DMARC records for a domain")
    p19.add_argument("target", help="Domain")

    p20 = sub.add_parser("banner", help="Grab the service banner on a specific port")
    p20.add_argument("target", help="Host/IP/domain")
    p20.add_argument("port", type=int, help="Port number")

    args = parser.parse_args()

    if args.command == "ip":
        track_ip(args.target)
    elif args.command == "resolve":
        domain_to_ip(args.target)
    elif args.command == "whois":
        whois_lookup(args.target, args.timeout)
    elif args.command == "fetch":
        fetch_url(args.target, args.save)
    elif args.command == "shot":
        screenshot_url(args.target, args.output, args.retry)
    elif args.command == "phish":
        check_phishing(args.target)
    elif args.command == "portscan":
        ports = None
        if args.ports:
            try:
                ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
            except ValueError:
                err("Invalid port list. Use a comma-separated list, e.g. -p 22,80,443")
                return
        port_scan(args.target, ports, args.timeout)
    elif args.command == "ping":
        ping_host(args.target, args.count)
    elif args.command == "traceroute":
        traceroute_host(args.target, args.max_hops)
    elif args.command == "dns":
        dns_lookup(args.target)
    elif args.command == "subdomains":
        find_subdomains(args.target, args.limit)
    elif args.command == "headers":
        check_security_headers(args.target)
    elif args.command == "sslcheck":
        check_ssl_certificate(args.target, args.port)
    elif args.command == "myip":
        my_public_ip()
    elif args.command == "rdns":
        reverse_dns(args.target)
    elif args.command == "redirects":
        trace_redirects(args.target)
    elif args.command == "uptime":
        check_uptime(args.target)
    elif args.command == "cdncheck":
        detect_cdn_waf(args.target)
    elif args.command == "emailsec":
        check_email_security(args.target)
    elif args.command == "banner":
        banner_grab(args.target, args.port)
    else:
        # No arguments -> interactive menu mode
        interactive_menu()


if __name__ == "__main__":
    main()
