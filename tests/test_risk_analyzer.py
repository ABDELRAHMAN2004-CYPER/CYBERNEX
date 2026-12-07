from core.risk_analyzer import analyze_scan, summarize


def test_analyze_scan_flags_telnet_and_ssh():
    scan = {
        "hosts": [{
            "ip": "127.0.0.1",
            "ports": [
                {"port": 23, "protocol": "tcp", "service": "telnet", "version_display": ""},
                {"port": 22, "protocol": "tcp", "service": "ssh", "version_display": "OpenSSH 8.9"},
            ]
        }]
    }
    findings = analyze_scan(scan)
    assert len(findings) == 2
    levels = {f.port: f.risk_level for f in findings}
    assert levels[23] == "CRITICAL"
    assert levels[22] == "LOW"
    # version missing note
    telnet = [f for f in findings if f.port == 23][0]
    assert "Version not observed" in telnet.reason


def test_summarize_counts():
    scan = {"hosts": [{"ip": "10.0.0.1", "ports": [
        {"port": 21, "protocol": "tcp", "service": "ftp", "version_display": "vsftpd"},
        {"port": 80, "protocol": "tcp", "service": "http", "version_display": ""},
    ]}]}
    findings = analyze_scan(scan)
    s = summarize(findings)
    assert s["TOTAL"] == 2
    assert s["HIGH"] >= 1
    assert s["MEDIUM"] >= 1
