"""
Security tool functions for the Azure AI Foundry Security Agent.
These functions are auto-invoked by the agent when it decides to use them.
"""

import json
import os
import platform
import socket
import subprocess
import re
from datetime import datetime, timezone


def check_open_ports(host: str, ports: str = "22,80,443,8080,3306,5432,27017,6379,9200") -> str:
    """Scan a host for open ports using nmap. Returns which ports are open, their services, and versions.

    :param host: The hostname or IP address to scan.
    :param ports: Comma-separated list of port numbers to check. Defaults to common service ports.
    :return: JSON string with scan results.
    """
    import xml.etree.ElementTree as ET

    HIGH_RISK_PORTS = {21, 23, 3389, 6379, 27017, 9200}

    results: dict = {
        "host": host,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "open_ports": [],
        "closed_ports": [],
        "warnings": [],
    }

    port_arg = ports.replace(" ", "")
    cmd = ["nmap", "-sV", "-p", port_arg, "-oX", "-", host]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        results["warnings"].append("nmap is not installed. Install it with: brew install nmap (macOS) or apt install nmap (Linux)")
        return json.dumps(results, indent=2)
    except subprocess.TimeoutExpired:
        results["warnings"].append("nmap scan timed out after 120 seconds")
        return json.dumps(results, indent=2)

    if proc.returncode != 0 and not proc.stdout:
        results["warnings"].append(f"nmap exited with code {proc.returncode}: {proc.stderr.strip()}")
        return json.dumps(results, indent=2)

    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError as e:
        results["warnings"].append(f"Failed to parse nmap XML output: {e}")
        return json.dumps(results, indent=2)

    host_el = root.find(".//host")
    if host_el is None:
        results["warnings"].append("nmap returned no host results — the host may be down or unreachable")
        return json.dumps(results, indent=2)

    status_el = host_el.find("status")
    if status_el is not None:
        results["host_status"] = status_el.get("state", "unknown")

    for port_el in host_el.findall(".//port"):
        port_num = int(port_el.get("portid", 0))
        protocol = port_el.get("protocol", "tcp")
        state_el = port_el.find("state")
        state = state_el.get("state", "unknown") if state_el is not None else "unknown"
        service_el = port_el.find("service")

        service_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
        product = service_el.get("product", "") if service_el is not None else ""
        version = service_el.get("version", "") if service_el is not None else ""

        entry = {
            "port": port_num,
            "protocol": protocol,
            "state": state,
            "service": service_name,
        }
        if product:
            entry["product"] = product
        if version:
            entry["version"] = version
        if port_num in HIGH_RISK_PORTS and state == "open":
            entry["risk"] = "HIGH - This service is often targeted by attackers"

        if state == "open":
            results["open_ports"].append(entry)
        else:
            results["closed_ports"].append(entry)

    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            if line and not line.startswith("Starting Nmap"):
                results["warnings"].append(line)

    return json.dumps(results, indent=2)


def analyze_log_entries(log_text: str) -> str:
    """Analyze log entries for security-relevant patterns such as failed logins, suspicious IPs, SQL injection attempts, and path traversal.

    :param log_text: Raw log text (one entry per line) to analyze.
    :return: JSON string with analysis results including detected threats and severity.
    """
    patterns = {
        "failed_login": {
            "regex": r"(?i)(failed\s+(password|login|auth)|authentication\s+fail|invalid\s+(user|password)|unauthorized|401)",
            "severity": "MEDIUM",
            "description": "Failed authentication attempt",
        },
        "sql_injection": {
            "regex": r"(?i)(union\s+select|or\s+1\s*=\s*1|drop\s+table|;\s*delete|'\s*or\s*'|--\s*$|/\*.*\*/)",
            "severity": "CRITICAL",
            "description": "Possible SQL injection attempt",
        },
        "path_traversal": {
            "regex": r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.%2e/|%252e%252e)",
            "severity": "HIGH",
            "description": "Path traversal attempt",
        },
        "xss_attempt": {
            "regex": r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|eval\s*\(|document\.cookie)",
            "severity": "HIGH",
            "description": "Possible cross-site scripting (XSS) attempt",
        },
        "command_injection": {
            "regex": r"(;\s*(ls|cat|rm|wget|curl|bash|sh|nc|netcat)\b|\|\s*(ls|cat|rm|wget|curl)|`[^`]+`)",
            "severity": "CRITICAL",
            "description": "Possible command injection attempt",
        },
        "brute_force": {
            "regex": r"(?i)(repeated\s+login|too\s+many\s+(attempts|failures)|rate\s+limit|blocked|banned)",
            "severity": "HIGH",
            "description": "Possible brute force attack indicator",
        },
        "suspicious_user_agent": {
            "regex": r"(?i)(nikto|sqlmap|nmap|dirbuster|gobuster|hydra|metasploit|burpsuite|masscan)",
            "severity": "HIGH",
            "description": "Known attack tool user agent detected",
        },
    }

    lines = log_text.strip().split("\n")
    findings = []
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    ip_counts: dict[str, int] = {}

    for i, line in enumerate(lines, 1):
        ips = ip_pattern.findall(line)
        for ip in ips:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

        for name, info in patterns.items():
            if re.search(info["regex"], line):
                findings.append({
                    "line_number": i,
                    "threat_type": name,
                    "severity": info["severity"],
                    "description": info["description"],
                    "log_excerpt": line[:200],
                })

    suspicious_ips = [
        {"ip": ip, "occurrences": count, "note": "High frequency - possible automated attack"}
        for ip, count in ip_counts.items()
        if count >= 5
    ]

    result = {
        "total_lines_analyzed": len(lines),
        "total_findings": len(findings),
        "findings": findings,
        "suspicious_ips": suspicious_ips,
        "severity_summary": {
            "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        },
    }
    return json.dumps(result, indent=2)


def check_ssl_certificate(hostname: str, port: int = 443) -> str:
    """Check the SSL/TLS certificate of a host for validity, expiration, and common issues.

    :param hostname: The hostname to check the SSL certificate for.
    :param port: The port number to connect to. Defaults to 443.
    :return: JSON string with certificate details and security assessment.
    """
    import ssl

    result: dict = {"hostname": hostname, "port": port, "check_time": datetime.now(timezone.utc).isoformat()}

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_until_expiry = (not_after - now).days

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                san = [entry[1] for entry in cert.get("subjectAltName", ())]

                warnings = []
                if days_until_expiry < 0:
                    warnings.append("CRITICAL: Certificate has EXPIRED")
                elif days_until_expiry < 30:
                    warnings.append(f"WARNING: Certificate expires in {days_until_expiry} days")

                if version and "TLSv1.0" in version:
                    warnings.append("CRITICAL: Using deprecated TLS 1.0")
                elif version and "TLSv1.1" in version:
                    warnings.append("WARNING: Using deprecated TLS 1.1")

                result.update({
                    "valid": True,
                    "subject": subject,
                    "issuer": issuer,
                    "subject_alt_names": san,
                    "not_before": not_before.isoformat(),
                    "not_after": not_after.isoformat(),
                    "days_until_expiry": days_until_expiry,
                    "tls_version": version,
                    "cipher_suite": cipher[0] if cipher else "Unknown",
                    "warnings": warnings,
                })
    except ssl.SSLCertVerificationError as e:
        result.update({"valid": False, "error": f"Certificate verification failed: {str(e)}", "severity": "CRITICAL"})
    except ssl.SSLError as e:
        result.update({"valid": False, "error": f"SSL error: {str(e)}", "severity": "HIGH"})
    except socket.timeout:
        result.update({"valid": False, "error": "Connection timed out", "severity": "MEDIUM"})
    except Exception as e:
        result.update({"valid": False, "error": str(e)})

    return json.dumps(result, indent=2)


def lookup_cve(software: str, version: str = "") -> str:
    """Look up known CVE vulnerabilities for a given software and optional version using the NIST NVD API.

    :param software: The name of the software to look up (e.g., 'apache', 'nginx', 'openssl').
    :param version: Optional version string to narrow results (e.g., '2.4.49').
    :return: JSON string with matching CVEs, severity scores, and descriptions.
    """
    import urllib.request
    import urllib.parse

    keyword = f"{software} {version}".strip()
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 10})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecurityAgent/1.0"})
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())

        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "Unknown")
            descriptions = cve.get("descriptions", [])
            desc = next((d["value"] for d in descriptions if d["lang"] == "en"), "No description")

            metrics = cve.get("metrics", {})
            cvss_score = None
            severity = "UNKNOWN"

            for version_key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if version_key in metrics and metrics[version_key]:
                    cvss_data = metrics[version_key][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    severity = cvss_data.get("baseSeverity", "UNKNOWN")
                    break

            cves.append({
                "cve_id": cve_id,
                "description": desc[:300],
                "cvss_score": cvss_score,
                "severity": severity,
                "published": cve.get("published", ""),
            })

        cves.sort(key=lambda x: x.get("cvss_score") or 0, reverse=True)

        return json.dumps({
            "query": keyword,
            "total_results": data.get("totalResults", 0),
            "showing": len(cves),
            "vulnerabilities": cves,
        }, indent=2)
    except Exception as e:
        return json.dumps({"query": keyword, "error": str(e)})


def check_password_strength(password: str) -> str:
    """Evaluate the strength of a password against common security criteria.

    :param password: The password string to evaluate.
    :return: JSON string with strength assessment, score, and recommendations.
    """
    checks = {
        "length_8_plus": len(password) >= 8,
        "length_12_plus": len(password) >= 12,
        "length_16_plus": len(password) >= 16,
        "has_uppercase": bool(re.search(r"[A-Z]", password)),
        "has_lowercase": bool(re.search(r"[a-z]", password)),
        "has_digit": bool(re.search(r"\d", password)),
        "has_special": bool(re.search(r"[!@#$%^&*(),.?\":{}|<>\[\]\\;'`~_+\-=/]", password)),
        "no_common_patterns": not bool(re.search(r"(?i)(password|123456|qwerty|abc123|letmein|admin|welcome|monkey|dragon)", password)),
        "no_repeated_chars": not bool(re.search(r"(.)\1{2,}", password)),
        "no_sequential": not bool(re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde|def)", password.lower())),
    }

    score = sum([
        checks["length_8_plus"] * 1,
        checks["length_12_plus"] * 1,
        checks["length_16_plus"] * 1,
        checks["has_uppercase"] * 1,
        checks["has_lowercase"] * 1,
        checks["has_digit"] * 1,
        checks["has_special"] * 1,
        checks["no_common_patterns"] * 2,
        checks["no_repeated_chars"] * 1,
        checks["no_sequential"] * 1,
    ])

    if score >= 9:
        rating = "STRONG"
    elif score >= 6:
        rating = "MODERATE"
    elif score >= 4:
        rating = "WEAK"
    else:
        rating = "VERY WEAK"

    recommendations = []
    if not checks["length_12_plus"]:
        recommendations.append("Use at least 12 characters")
    if not checks["has_uppercase"]:
        recommendations.append("Add uppercase letters")
    if not checks["has_lowercase"]:
        recommendations.append("Add lowercase letters")
    if not checks["has_digit"]:
        recommendations.append("Add numbers")
    if not checks["has_special"]:
        recommendations.append("Add special characters (!@#$%^&*)")
    if not checks["no_common_patterns"]:
        recommendations.append("Avoid common words and patterns")
    if not checks["no_repeated_chars"]:
        recommendations.append("Avoid repeating characters (e.g., 'aaa')")
    if not checks["no_sequential"]:
        recommendations.append("Avoid sequential characters (e.g., '123', 'abc')")

    return json.dumps({
        "score": score,
        "max_score": 11,
        "rating": rating,
        "length": len(password),
        "checks": checks,
        "recommendations": recommendations,
    }, indent=2)


def get_system_security_info() -> str:
    """Gather basic security-relevant information about the current system (OS, hostname, open sessions, etc.).

    :return: JSON string with system security information.
    """
    info: dict = {
        "check_time": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
    }

    try:
        if platform.system() == "Darwin" or platform.system() == "Linux":
            result = subprocess.run(["whoami"], capture_output=True, text=True, timeout=5)
            info["current_user"] = result.stdout.strip()

            result = subprocess.run(["uptime"], capture_output=True, text=True, timeout=5)
            info["uptime"] = result.stdout.strip()
    except Exception:
        pass

    try:
        if platform.system() in ("Darwin", "Linux"):
            result = subprocess.run(["id"], capture_output=True, text=True, timeout=5)
            info["user_info"] = result.stdout.strip()
    except Exception:
        pass

    return json.dumps(info, indent=2)


DEFAULT_WORDLIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists", "common.txt")


def run_ffuf(url: str, wordlist: str = "", extensions: str = "", method: str = "GET", filter_codes: str = "404", threads: int = 40) -> str:
    """Run ffuf (Fuzz Faster U Fool) for web content discovery such as directories, files, and virtual hosts.

    :param url: Target URL with the FUZZ keyword marking the injection point (e.g., https://example.com/FUZZ).
    :param wordlist: Path to the wordlist file to use for fuzzing. Defaults to the bundled SecLists common.txt.
    :param extensions: Comma-separated file extensions to append (e.g., php,html,txt). Leave empty for none.
    :param method: HTTP method to use. Defaults to GET.
    :param filter_codes: Comma-separated HTTP status codes to filter out. Defaults to 404.
    :param threads: Number of concurrent threads. Defaults to 40.
    :return: JSON string with ffuf discovery results.
    """
    if not wordlist:
        wordlist = DEFAULT_WORDLIST

    results: dict = {
        "url": url,
        "wordlist": wordlist,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "findings": [],
        "warnings": [],
    }

    if "FUZZ" not in url:
        results["warnings"].append("URL must contain the FUZZ keyword to mark the injection point (e.g., https://example.com/FUZZ)")
        return json.dumps(results, indent=2)

    cmd = [
        "ffuf",
        "-u", url,
        "-w", wordlist,
        "-X", method,
        "-t", str(threads),
        "-fc", filter_codes.replace(" ", ""),
        "-o", "-",
        "-of", "json",
        "-s",
    ]

    if extensions:
        cmd.extend(["-e", extensions.replace(" ", "")])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        results["warnings"].append("ffuf is not installed. Install it with: brew install ffuf (macOS) or go install github.com/ffuf/ffuf/v2@latest")
        return json.dumps(results, indent=2)
    except subprocess.TimeoutExpired:
        results["warnings"].append("ffuf scan timed out after 300 seconds")
        return json.dumps(results, indent=2)

    if proc.returncode != 0 and not proc.stdout:
        results["warnings"].append(f"ffuf exited with code {proc.returncode}: {proc.stderr.strip()}")
        return json.dumps(results, indent=2)

    try:
        ffuf_output = json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        results["warnings"].append("Failed to parse ffuf JSON output")
        if proc.stderr.strip():
            results["warnings"].append(proc.stderr.strip())
        return json.dumps(results, indent=2)

    for entry in ffuf_output.get("results", []):
        finding = {
            "input": entry.get("input", {}).get("FUZZ", ""),
            "url": entry.get("url", ""),
            "status": entry.get("status", 0),
            "length": entry.get("length", 0),
            "words": entry.get("words", 0),
            "lines": entry.get("lines", 0),
            "redirectlocation": entry.get("redirectlocation", ""),
        }
        results["findings"].append(finding)

    results["total_findings"] = len(results["findings"])

    command_info = ffuf_output.get("commandline", "")
    if command_info:
        results["command"] = command_info

    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            if line.strip():
                results["warnings"].append(line.strip())

    return json.dumps(results, indent=2)


def run_arjun(url: str, method: str = "GET", headers: str = "", threads: int = 20) -> str:
    """Run Arjun to discover hidden HTTP parameters on a URL endpoint.

    :param url: Target URL to scan for hidden parameters (e.g., https://example.com/api/endpoint).
    :param method: HTTP method to use: GET, POST, JSON, XML. Defaults to GET.
    :param headers: Custom headers as comma-separated key:value pairs (e.g., Authorization:Bearer token,X-Custom:value). Leave empty for none.
    :param threads: Number of concurrent threads. Defaults to 20.
    :return: JSON string with discovered parameters.
    """
    results: dict = {
        "url": url,
        "method": method,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "parameters": [],
        "warnings": [],
    }

    cmd = [
        "arjun",
        "-u", url,
        "-m", method.upper(),
        "-t", str(threads),
        "-oJ", "/dev/stdout",
    ]

    if headers:
        for header in headers.split(","):
            header = header.strip()
            if ":" in header:
                cmd.extend(["-H", header])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        results["warnings"].append("arjun is not installed. Install it with: pip install arjun")
        return json.dumps(results, indent=2)
    except subprocess.TimeoutExpired:
        results["warnings"].append("arjun scan timed out after 120 seconds")
        return json.dumps(results, indent=2)

    if proc.returncode != 0 and not proc.stdout:
        results["warnings"].append(f"arjun exited with code {proc.returncode}: {proc.stderr.strip()}")
        return json.dumps(results, indent=2)

    try:
        arjun_output = json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        results["warnings"].append("Failed to parse arjun JSON output")
        if proc.stderr.strip():
            results["warnings"].append(proc.stderr.strip())
        return json.dumps(results, indent=2)

    for target_url, params in arjun_output.items():
        for param in params:
            results["parameters"].append({"url": target_url, "parameter": param})

    results["total_parameters"] = len(results["parameters"])

    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            if line.strip() and not line.startswith("["):
                results["warnings"].append(line.strip())

    return json.dumps(results, indent=2)


def run_httpx(targets: str, follow_redirects: bool = True, status_code: bool = True, title: bool = True, tech_detect: bool = True, threads: int = 50) -> str:
    """Run httpx to probe URLs/hosts for live HTTP services and extract metadata like status codes, titles, and technologies.

    :param targets: Comma-separated list of URLs or hosts to probe (e.g., example.com,https://test.com).
    :param follow_redirects: Follow HTTP redirects. Defaults to True.
    :param status_code: Extract HTTP status codes. Defaults to True.
    :param title: Extract page titles. Defaults to True.
    :param tech_detect: Detect technologies using Wappalyzer. Defaults to True.
    :param threads: Number of concurrent threads. Defaults to 50.
    :return: JSON string with live hosts and their metadata.
    """
    results: dict = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "hosts": [],
        "warnings": [],
    }

    cmd = [
        "httpx",
        "-silent",
        "-j",
        "-t", str(threads),
    ]

    if follow_redirects:
        cmd.append("-follow-redirects")
    if status_code:
        cmd.append("-status-code")
    if title:
        cmd.append("-title")
    if tech_detect:
        cmd.append("-tech-detect")

    target_list = [t.strip() for t in targets.split(",") if t.strip()]
    stdin_input = "\n".join(target_list)

    try:
        proc = subprocess.run(cmd, input=stdin_input, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        results["warnings"].append("httpx is not installed. Install it with: go install github.com/projectdiscovery/httpx/cmd/httpx@latest")
        return json.dumps(results, indent=2)
    except subprocess.TimeoutExpired:
        results["warnings"].append("httpx scan timed out after 120 seconds")
        return json.dumps(results, indent=2)

    if proc.returncode != 0 and not proc.stdout:
        results["warnings"].append(f"httpx exited with code {proc.returncode}: {proc.stderr.strip()}")
        return json.dumps(results, indent=2)

    for line in proc.stdout.strip().splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            host_info: dict = {
                "url": entry.get("url", ""),
                "input": entry.get("input", ""),
                "status_code": entry.get("status_code", 0),
                "title": entry.get("title", ""),
                "content_length": entry.get("content_length", 0),
                "content_type": entry.get("content_type", ""),
                "method": entry.get("method", ""),
                "host": entry.get("host", ""),
                "scheme": entry.get("scheme", ""),
                "webserver": entry.get("webserver", ""),
            }
            if entry.get("tech"):
                host_info["technologies"] = entry["tech"]
            if entry.get("final_url"):
                host_info["final_url"] = entry["final_url"]
            results["hosts"].append(host_info)
        except (json.JSONDecodeError, ValueError):
            results["warnings"].append(f"Failed to parse httpx output line: {line[:200]}")

    results["total_hosts"] = len(results["hosts"])

    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            if line.strip():
                results["warnings"].append(line.strip())

    return json.dumps(results, indent=2)


def run_dnsx(domains: str, record_types: str = "A,AAAA,CNAME,MX,NS,TXT", resp: bool = True, threads: int = 100) -> str:
    """Run dnsx for fast bulk DNS resolution and record enumeration across multiple domains.

    :param domains: Comma-separated list of domains to resolve (e.g., example.com,test.com).
    :param record_types: Comma-separated DNS record types to query: A, AAAA, CNAME, MX, NS, TXT, SOA, PTR. Defaults to A,AAAA,CNAME,MX,NS,TXT.
    :param resp: Include DNS response values in output. Defaults to True.
    :param threads: Number of concurrent threads. Defaults to 100.
    :return: JSON string with DNS resolution results.
    """
    results: dict = {
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "records": [],
        "warnings": [],
    }

    cmd = [
        "dnsx",
        "-silent",
        "-j",
        "-t", str(threads),
    ]

    if resp:
        cmd.append("-resp")

    for rt in record_types.upper().replace(" ", "").split(","):
        flag_map = {
            "A": "-a", "AAAA": "-aaaa", "CNAME": "-cname",
            "MX": "-mx", "NS": "-ns", "TXT": "-txt",
            "SOA": "-soa", "PTR": "-ptr",
        }
        if rt in flag_map:
            cmd.append(flag_map[rt])

    domain_list = [d.strip() for d in domains.split(",") if d.strip()]
    stdin_input = "\n".join(domain_list)

    try:
        proc = subprocess.run(cmd, input=stdin_input, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        results["warnings"].append("dnsx is not installed. Install it with: go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest")
        return json.dumps(results, indent=2)
    except subprocess.TimeoutExpired:
        results["warnings"].append("dnsx scan timed out after 60 seconds")
        return json.dumps(results, indent=2)

    if proc.returncode != 0 and not proc.stdout:
        results["warnings"].append(f"dnsx exited with code {proc.returncode}: {proc.stderr.strip()}")
        return json.dumps(results, indent=2)

    for line in proc.stdout.strip().splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            record: dict = {
                "host": entry.get("host", ""),
                "resolver": entry.get("resolver", []),
                "status_code": entry.get("status_code", ""),
            }
            for key in ("a", "aaaa", "cname", "mx", "ns", "txt", "soa", "ptr"):
                if entry.get(key):
                    record[key] = entry[key]
            results["records"].append(record)
        except (json.JSONDecodeError, ValueError):
            results["warnings"].append(f"Failed to parse dnsx output line: {line[:200]}")

    results["total_records"] = len(results["records"])

    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines():
            if line.strip():
                results["warnings"].append(line.strip())

    return json.dumps(results, indent=2)


def fetch_site_source(url: str, max_length: int = 50000) -> str:
    """Fetch the HTML source code of a URL for analysis of frameworks, scripts, meta tags, comments, and technology stack.

    :param url: The full URL to fetch (e.g., https://example.com).
    :param max_length: Maximum number of characters to return from the response body. Defaults to 50000.
    :return: JSON string with the page source, detected technologies, and metadata.
    """
    import urllib.request
    import urllib.error

    results: dict = {
        "url": url,
        "fetch_time": datetime.now(timezone.utc).isoformat(),
        "warnings": [],
    }

    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        with urllib.request.urlopen(req, timeout=15) as response:
            body = response.read().decode("utf-8", errors="replace")
            headers = dict(response.headers)

            results["status_code"] = response.status
            results["content_type"] = headers.get("Content-Type", "")
            results["server"] = headers.get("Server", "")
            results["headers"] = headers

            truncated = len(body) > max_length
            source = body[:max_length]
            results["source"] = source
            results["source_length"] = len(body)
            if truncated:
                results["warnings"].append(f"Source truncated from {len(body)} to {max_length} characters")

            # Extract technology hints from the source
            hints = []

            # Script sources
            script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', source, re.IGNORECASE)
            if script_srcs:
                hints.append({"type": "scripts", "values": script_srcs[:30]})

            # Stylesheet links
            css_hrefs = re.findall(r'<link[^>]+href=["\']([^"\']+\.css[^"\']*)["\']', source, re.IGNORECASE)
            if css_hrefs:
                hints.append({"type": "stylesheets", "values": css_hrefs[:20]})

            # Meta generator tag
            generators = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', source, re.IGNORECASE)
            if generators:
                hints.append({"type": "generator", "values": generators})

            # HTML comments (may leak version info, TODOs, debug info)
            comments = re.findall(r'<!--(.*?)-->', source, re.DOTALL)
            interesting_comments = [c.strip()[:200] for c in comments if len(c.strip()) > 5 and not c.strip().startswith("[if ")]
            if interesting_comments:
                hints.append({"type": "comments", "values": interesting_comments[:20]})

            # Framework indicators
            framework_patterns = {
                "React": r'(?:react(?:\.min)?\.js|__NEXT_DATA__|_next/static|reactroot)',
                "Angular": r'(?:angular(?:\.min)?\.js|ng-app|ng-controller|\[\(ngModel\)\])',
                "Vue.js": r'(?:vue(?:\.min)?\.js|v-bind|v-model|v-if|__vue__)',
                "jQuery": r'(?:jquery(?:\.min)?\.js)',
                "WordPress": r'(?:wp-content|wp-includes|wp-json)',
                "Drupal": r'(?:drupal\.js|Drupal\.settings|sites/default)',
                "Laravel": r'(?:laravel|csrf-token)',
                "Django": r'(?:csrfmiddlewaretoken|__admin_media_prefix__)',
                "ASP.NET": r'(?:__VIEWSTATE|__EVENTVALIDATION|aspnet)',
                "Next.js": r'(?:_next/static|__NEXT_DATA__)',
                "Nuxt.js": r'(?:_nuxt/|__NUXT__)',
                "Tailwind CSS": r'(?:tailwindcss|class="[^"]*(?:flex|grid|bg-|text-|p-|m-)[^"]*")',
                "Bootstrap": r'(?:bootstrap(?:\.min)?\.(?:js|css))',
            }
            detected_frameworks = []
            for name, pattern in framework_patterns.items():
                if re.search(pattern, source, re.IGNORECASE):
                    detected_frameworks.append(name)
            if detected_frameworks:
                hints.append({"type": "frameworks", "values": detected_frameworks})

            # Inline data / API endpoints
            api_endpoints = re.findall(r'["\'](/api/[^"\'?\s]+)["\']', source)
            if api_endpoints:
                hints.append({"type": "api_endpoints", "values": list(set(api_endpoints))[:20]})

            results["tech_hints"] = hints

    except urllib.error.HTTPError as e:
        results["error"] = f"HTTP {e.code}: {e.reason}"
        results["status_code"] = e.code
    except urllib.error.URLError as e:
        results["error"] = f"URL error: {str(e.reason)}"
    except Exception as e:
        results["error"] = str(e)

    return json.dumps(results, indent=2)


# Collect all tool functions for easy import
ALL_TOOLS = {
    check_open_ports,
    analyze_log_entries,
    check_ssl_certificate,
    lookup_cve,
    check_password_strength,
    get_system_security_info,
    run_ffuf,
    run_arjun,
    run_httpx,
    run_dnsx,
    fetch_site_source,
}
