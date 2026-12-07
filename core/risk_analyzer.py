"""Rule-based security risk analyzer.
Uses observed scan data (open ports/services/versions) to flag POTENTIAL risks.
An open port is not a confirmed vulnerability.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict, Any


RISK_LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass
class RiskFinding:
    host_ip: str
    port: int
    protocol: str
    service: str
    version: str
    risk_level: str
    reason: str
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


# Rule table: (service_name_or_port) -> (level, reason, recommendation)
# Matched by service name first, then port. Reasons say "potential" / "observed".
_SERVICE_RULES: Dict[str, tuple] = {
    "telnet": ("CRITICAL",
               "Telnet transmits credentials and data in cleartext; observed service indicates potential exposure.",
               "Disable Telnet. Use SSH with key-based auth and strong ciphers."),
    "ftp": ("HIGH",
            "FTP may allow cleartext credentials or anonymous access; observed service indicates potential exposure.",
            "Disable FTP if unused. Prefer SFTP/FTPS, enforce strong auth, disable anonymous login."),
    "vsftpd": ("HIGH",
               "FTP service observed; may allow cleartext credentials or misconfiguration.",
               "Harden configuration, use FTPS/SFTP, disable anonymous access, patch regularly."),
    "smtp": ("MEDIUM",
             "Mail service observed; misconfiguration can allow open relay or information leakage.",
             "Require authentication/TLS, disable open relay, restrict to needed hosts."),
    "dns": ("MEDIUM",
            "DNS service observed; may be exposed to amplification or zone transfer if misconfigured.",
            "Restrict recursion, limit zone transfers, patch DNS software, expose only if needed."),
    "tftp": ("HIGH",
             "TFTP has no authentication and uses cleartext; observed service indicates potential exposure.",
             "Disable TFTP if not required. Restrict to isolated management networks."),
    "http": ("MEDIUM",
            "Unencrypted HTTP observed; traffic may be intercepted or modified (potential risk).",
            "Use HTTPS/TLS, redirect HTTP to HTTPS, add security headers."),
    "pop3": ("HIGH",
             "POP3 may transmit credentials in cleartext if not using TLS.",
             "Use POP3S (TLS), disable plaintext auth, enforce strong passwords."),
    "imap": ("HIGH",
             "IMAP may transmit credentials in cleartext if not using TLS.",
             "Use IMAPS (TLS), disable plaintext auth, enforce strong passwords."),
    "rpcbind": ("MEDIUM",
                "RPC service observed; can reveal services and be abused if exposed.",
                "Restrict to trusted networks, firewall it, disable if unused."),
    "netbios-ssn": ("HIGH",
                    "SMB/NetBIOS observed; historically targeted for lateral movement and info leaks.",
                    "Restrict SMB to trusted networks, disable SMBv1, enforce patching and strong auth."),
    "microsoft-ds": ("HIGH",
                     "SMB service observed; exposure can allow unauthorized access if misconfigured or unpatched.",
                     "Restrict access by firewall, require authentication, disable SMBv1, patch promptly."),
    "snmp": ("HIGH",
             "SNMP observed; default/community strings can leak sensitive configuration (potential risk).",
             "Use SNMPv3, remove default community strings, restrict to management hosts."),
    "ldap": ("MEDIUM",
             "LDAP observed; cleartext LDAP can expose directory queries/credentials.",
             "Use LDAPS/StartTLS, restrict bind access, limit network exposure."),
    "https": ("LOW",
              "Encrypted web service observed; risk depends on configuration and patch level.",
              "Keep TLS/certificates current, disable weak ciphers, patch the web server."),
    "ssl/http": ("LOW",
                 "Encrypted web service observed; risk depends on configuration and patch level.",
                 "Keep TLS/certificates current, disable weak ciphers, patch the web server."),
    "ssh": ("LOW",
            "SSH observed; generally secure but a common target for brute force if exposed.",
            "Use key-based auth, disable password/root login where possible, rate-limit attempts."),
    "ms-wbt-server": ("HIGH",
                      "RDP observed; remote desktop exposure is a common attack surface.",
                      "Restrict RDP to VPN/trusted IPs, enable NLA/MFA, patch and monitor logins."),
    "rdp": ("HIGH",
            "RDP observed; remote desktop exposure is a common attack surface.",
            "Restrict RDP to VPN/trusted IPs, enable NLA/MFA, patch and monitor logins."),
    "vnc": ("HIGH",
            "VNC observed; may lack strong encryption/auth depending on configuration.",
            "Tunnel over SSH/VPN, enforce strong passwords, restrict network access."),
    "redis": ("CRITICAL",
              "Redis observed; often deployed without auth and can lead to data exposure or RCE if exposed.",
              "Bind to localhost, require authentication/ACLs, firewall, disable dangerous commands."),
    "mongodb": ("CRITICAL",
                "MongoDB observed; unauthenticated exposure can leak data (potential high impact).",
                "Enable authentication, bind to trusted interfaces, firewall, patch."),
    "mysql": ("HIGH",
              "Database service observed; direct exposure increases risk of unauthorized access.",
              "Do not expose to untrusted networks, enforce strong auth/TLS, least-privilege users."),
    "ms-sql-s": ("HIGH",
                 "Database service observed; direct exposure increases risk of unauthorized access.",
                 "Do not expose to untrusted networks, enforce strong auth/TLS, least-privilege users."),
    "postgresql": ("HIGH",
                   "Database service observed; direct exposure increases risk of unauthorized access.",
                   "Do not expose to untrusted networks, enforce strong auth/TLS, least-privilege users."),
    "docker": ("CRITICAL",
               "Docker API observed; unauthenticated exposure can allow host compromise.",
               "Never expose Docker API publicly, require TLS auth, restrict to management network."),
    "sip": ("MEDIUM",
            "SIP/VoIP service observed; can be abused for toll fraud or enumeration if exposed.",
            "Restrict to trusted networks, enforce strong auth, monitor for abuse."),
}

_PORT_RULES: Dict[int, tuple] = {
    21: _SERVICE_RULES["ftp"],
    22: _SERVICE_RULES["ssh"],
    23: _SERVICE_RULES["telnet"],
    25: _SERVICE_RULES["smtp"],
    53: _SERVICE_RULES["dns"],
    69: _SERVICE_RULES["tftp"],
    80: _SERVICE_RULES["http"],
    110: _SERVICE_RULES["pop3"],
    123: ("LOW",
          "NTP observed; generally low risk but can be abused in amplification if misconfigured.",
          "Disable monlist, restrict access, patch NTP server."),
    135: ("HIGH",
          "MS RPC endpoint mapper observed; exposure can aid enumeration/attacks on Windows hosts.",
          "Firewall from untrusted networks, expose only where required."),
    139: _SERVICE_RULES["netbios-ssn"],
    143: _SERVICE_RULES["imap"],
    161: _SERVICE_RULES["snmp"],
    389: _SERVICE_RULES["ldap"],
    443: _SERVICE_RULES["https"],
    445: _SERVICE_RULES["microsoft-ds"],
    3306: _SERVICE_RULES["mysql"],
    3389: _SERVICE_RULES["rdp"],
    5432: _SERVICE_RULES["postgresql"],
    5900: _SERVICE_RULES["vnc"],
    6379: _SERVICE_RULES["redis"],
    27017: _SERVICE_RULES["mongodb"],
}


def _rule_for(service: str, port: int) -> tuple:
    s = (service or "").lower().strip()
    if s in _SERVICE_RULES:
        return _SERVICE_RULES[s]
    # partial matches (e.g., 'ssl/http', 'ms-wbt-server')
    for key, rule in _SERVICE_RULES.items():
        if key in s and s:
            return rule
    if port in _PORT_RULES:
        return _PORT_RULES[port]
    # default for unknown open port
    return ("LOW",
            "Open port observed. No specific rule matched; risk depends on the actual service and configuration.",
            "Confirm the service is required, restrict access by firewall, and keep it patched.")


def analyze_scan(scan_result: Dict[str, Any]) -> List[RiskFinding]:
    """Return risk findings for each observed open port in scan results."""
    findings: List[RiskFinding] = []
    for host in scan_result.get("hosts", []):
        ip = host.get("ip", "")
        for p in host.get("ports", []):
            service = p.get("service", "") or "unknown"
            version = p.get("version_display") or p.get("version") or ""
            level, reason, rec = _rule_for(service, int(p.get("port", 0)))
            # Bump note when version is missing (less visibility) - keep same level but clarify
            if not version:
                reason = reason + " Version not observed; confirm exact software/version."
            findings.append(RiskFinding(
                host_ip=ip,
                port=int(p.get("port", 0)),
                protocol=p.get("protocol", ""),
                service=service,
                version=version or "unknown",
                risk_level=level,
                reason=reason,
                recommendation=rec,
            ))
    # Sort by severity then port
    order = {name: i for i, name in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW"])}
    findings.sort(key=lambda f: (order.get(f.risk_level, 9), f.port))
    return findings


def summarize(findings: List[RiskFinding]) -> Dict[str, int]:
    counts = {k: 0 for k in RISK_LEVELS}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1
    counts["TOTAL"] = len(findings)
    return counts
