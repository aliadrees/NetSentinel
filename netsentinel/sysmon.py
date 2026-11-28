
"""Read-only Windows Sysmon telemetry and local security posture checks.

Requires Sysmon installed and its Operational event channel enabled.
This module does not change Sysmon configuration or modify collected files.
"""
from __future__ import annotations

import ipaddress
import json
import platform
import subprocess

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
EVENT_IDS = "1,3,7,11,22"


def _ps(script: str, timeout: int = 20):
    if platform.system() != "Windows":
        return None, "Sysmon collection is available on Windows only."

    try:
        p = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "RemoteSigned",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        if p.returncode:
            return None, (
                p.stderr or p.stdout or "PowerShell command failed"
            ).strip()[:1000]

        return p.stdout, None

    except Exception as ex:
        return None, f"{type(ex).__name__}: {ex}"


def _event_data(event: dict) -> dict:
    """Normalize Sysmon event fields without discarding original data."""
    return event.get("Data") or {}



def collect_sysmon(limit: int = 200):
    limit = max(1, min(int(limit), 1000))

    script = (
        "$ErrorActionPreference='Stop'; "
        f"$e=@(Get-WinEvent -FilterHashtable @{{LogName='{CHANNEL}'; Id=@({EVENT_IDS})}} "
        f"-MaxEvents {limit} -ErrorAction SilentlyContinue); "
        "if ($null -eq $e -or $e.Count -eq 0) { "
        "'[]' "
        "} else { "
        "$rows = @($e | ForEach-Object { "
        "$x=[xml]$_.ToXml(); $d=@{}; "
        "foreach($v in $x.Event.EventData.Data) { "
        "$d[$v.Name]=[string]$v.'#text' "
        "}; "
        "[pscustomobject]@{ "
        "EventId=$_.Id; "
        "Time=$_.TimeCreated.ToUniversalTime().ToString('o'); "
        "RecordId=$_.RecordId; "
        "Data=$d "
        "} "
        "}); "
        "ConvertTo-Json -InputObject $rows -Depth 6 -Compress "
        "}"
    )

    raw, err = _ps(script, 30)
    print("SYSMON RAW OUTPUT:", repr(raw))
    print("SYSMON POWERSHELL ERROR:", repr(err))

    if err:
        return {"available": False, "error": err, "events": []}

    try:
        data = json.loads(raw) if raw.strip() else []

        if isinstance(data, dict):
            data = [data]

        out = []

        for item in data:
            d = _event_data(item)
            eid = int(item.get("EventId", 0))

            out.append({
                "event_id": eid,
                "timestamp": item.get("Time"),
                "record_id": item.get("RecordId"),
                "process": d.get("Image", ""),
                "pid": d.get("ProcessId", ""),
                "process_guid": d.get("ProcessGuid", ""),
                "command_line": d.get("CommandLine", ""),
                "user": d.get("User", ""),
                "parent_process": d.get("ParentImage", ""),
                "parent_pid": d.get("ParentProcessId", ""),
                "parent_process_guid": d.get("ParentProcessGuid", ""),
                "source_ip": d.get("SourceIp", ""),
                "source_port": d.get("SourcePort", ""),
                "destination_ip": d.get("DestinationIp", ""),
                "destination_port": d.get("DestinationPort", ""),
                "protocol": d.get("Protocol", ""),
                "initiated": d.get("Initiated", ""),
                "image_loaded": d.get("ImageLoaded", ""),
                "signed": d.get("Signed", ""),
                "signature": d.get("Signature", ""),
                "signature_status": d.get("SignatureStatus", ""),
                "target_filename": d.get("TargetFilename", ""),
                "query_name": d.get("QueryName", ""),
                "query_status": d.get("QueryStatus", ""),
                "query_results": d.get("QueryResults", ""),
                "raw_data": d,
            })

        return {"available": True, "error": None, "events": out}

    except Exception as ex:
        return {
            "available": False,
            "error": f"Could not parse Sysmon output: {ex}",
            "events": [],
        }



def classify_ip(value: str) -> str:
    """Classify an IP address without assuming private means safe."""
    if not value:
        return "Unknown"

    try:
        ip = ipaddress.ip_address(value.strip())

        if ip.is_loopback:
            return "Loopback"

        if ip.is_private:
            return "Private"

        if ip.is_global:
            return "Public"

        return "Special"

    except ValueError:
        return "Invalid"


def explain_event(event: dict):
    """Apply rule-based triage to a normalized Sysmon event."""
    eid = int(event.get("event_id", 0))
    cmd = (event.get("command_line") or "").lower()

    process = event.get("process") or ""
    filepath = event.get("target_filename") or ""
    image_loaded = event.get("image_loaded") or ""

    findings = []
    severity = "Low"

    if eid == 1:
        findings.append((
            "Process creation telemetry",
            "Sysmon recorded a new process. Review its parent process, command line and executable location.",
            "Low",
        ))

        suspicious_patterns = (
            "-enc",
            "-encodedcommand",
            "frombase64string",
            "downloadstring",
            "invoke-expression",
            " iwr ",
            " iex ",
        )

        if any(pattern in cmd for pattern in suspicious_patterns):
            findings.append((
                "Potentially suspicious process command",
                "Encoding, downloading or dynamic execution patterns were detected. Investigate the complete command line.",
                "High",
            ))
            severity = "High"

    elif eid == 3:
        destination = event.get("destination_ip", "")
        classification = classify_ip(destination)

        findings.append((
            "Network connection telemetry",
            f"Destination classification: {classification}. Review the destination IP, port, protocol and process.",
            "Medium",
        ))

        if classification == "Loopback":
            findings.append((
                "Localhost connection",
                "The connection is directed to the same computer. This is common for local applications and APIs.",
                "Low",
            ))
            severity = "Low"

        elif classification == "Private":
            findings.append((
                "Private network connection",
                "The destination belongs to a private IP range. Verify that it is an expected LAN service.",
                "Low",
            ))
            severity = "Low"

    elif eid == 7:
        findings.append((
            "Image/module load telemetry",
            "A process loaded an image or module. Review its path and signature information.",
            "Low",
        ))

        path = image_loaded.lower()

        if any(x in path for x in (
            "\\appdata\\local\\temp\\",
            "\\downloads\\",
            "\\users\\public\\",
        )):
            findings.append((
                "Module loaded from an unusual location",
                "A module was loaded from a temporary, downloads or public directory. Verify its origin and signature.",
                "Medium",
            ))
            severity = "Medium"

        if str(event.get("signed", "")).lower() == "false":
            findings.append((
                "Unsigned module",
                "Sysmon reports that the loaded image is unsigned. Verify its publisher and legitimacy.",
                "Medium",
            ))
            severity = "Medium"

    elif eid == 11:
        findings.append((
            "File creation telemetry",
            "A process created a file. Review the target path and originating process.",
            "Low",
        ))

        path = filepath.lower().replace("/", "\\")
        process_name = process.lower().replace("/", "\\").rsplit("\\", 1)[-1]
        filename = path.rsplit("\\", 1)[-1]

        # Recognize the known PowerShell policy-test temporary file.
        powershell_policy_test = (
            process_name in ("powershell.exe", "pwsh.exe")
            and filename.startswith("__psscriptpolicytest_")
            and filename.endswith(".psm1")
        )

        if powershell_policy_test:
            findings.append((
                "PowerShell execution-policy test file",
                "A known PowerShell policy-test temporary file was created. "
                "This is commonly associated with normal PowerShell startup "
                "and is not suspicious by itself.",
                "Low",
            ))

        else:
            suspicious_locations = (
                "\\appdata\\local\\temp\\",
                "\\windows\\temp\\",
                "\\users\\public\\",
            )

            if any(location in path for location in suspicious_locations):
                findings.append((
                    "File created in a temporary or public location",
                    "Review the file creator, file type and surrounding process activity. "
                    "This location alone does not prove malicious activity.",
                    "Medium",
                ))
                severity = "Medium"

    elif eid == 22:
        domain = (event.get("query_name") or "").lower().rstrip(".")

        findings.append((
            "DNS query telemetry",
            "A process performed a DNS query. Review the queried domain and the initiating process.",
            "Low",
        ))

        if domain and (
            len(domain) > 100
            or domain.count(".") >= 7
        ):
            findings.append((
                "Unusual DNS query format",
                "The domain has an unusually long name or many subdomains. Review it manually.",
                "Medium",
            ))
            severity = "Medium"

    return {
        "severity": severity,
        "assessment": findings,
        "note": (
            "Rule-based triage, not a confirmed malware verdict. "
            "Verify findings with additional evidence."
        ),
    }


def security_posture():
    checks = [
        {
            "name": "Windows Defender",
            "expression": "(Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled",
            "risk": "High",
            "impact": "Real-time malware protection may be disabled.",
            "recommendation": "Enable Microsoft Defender real-time protection.",
            "how_to_fix": [
                "Open Windows Security.",
                "Select Virus & threat protection.",
                "Open Manage settings.",
                "Turn Real-time protection ON."
            ],
        },
        {
            "name": "Windows Firewall",
            "expression": "(Get-NetFirewallProfile -Profile Domain,Public,Private | Where-Object {$_.Enabled -eq $false}).Count -eq 0",
            "risk": "High",
            "impact": "One or more Windows Firewall profiles are disabled.",
            "recommendation": "Enable Firewall for Domain, Private and Public networks.",
            "how_to_fix": [
                "Open Windows Security.",
                "Select Firewall & network protection.",
                "Open each network profile.",
                "Turn Microsoft Defender Firewall ON."
            ],
        },
        {
            "name": "BitLocker",
            "expression": "((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -eq 'On')",
            "risk": "Medium",
            "impact": "Your system drive may not have active BitLocker protection.",
            "recommendation": "Enable BitLocker or Device Encryption if supported.",
            "how_to_fix": [
                "Back up important files.",
                "Open Control Panel → System and Security → BitLocker Drive Encryption.",
                "Check whether BitLocker is available for your system drive.",
                "Before enabling it, securely save your recovery key.",
                "Enable BitLocker and allow encryption to complete."
            ],
        },
        {
            "name": "RDP disabled",
            "expression": "((Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections -eq 1)",
            "risk": "Medium",
            "impact": "Remote Desktop connections are enabled.",
            "recommendation": "Disable Remote Desktop if you do not need remote access.",
            "how_to_fix": [
                "Open Windows Settings.",
                "Go to System → Remote Desktop.",
                "Turn Remote Desktop OFF if it is not required."
            ],
        },
        {
            "name": "Windows Update",
            "expression": "((Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\" -ErrorAction Stop).StartMode -ne 'Disabled')",
            "risk": "Medium",
            "impact": "Windows Update service is disabled.",
            "recommendation": "Make sure Windows Update is not disabled and install available updates.",
            "how_to_fix": [
                "Open Settings.",
                "Go to Windows Update.",
                "Select Check for updates.",
                "Install available security updates and restart if required."
            ],
        },
    ]

    results = []

    for check in checks:
        script = (
            "$ErrorActionPreference='Stop'; "
            f"try {{ $v=({check['expression']}); "
            "if($v){'true'}else{'false'} "
            "} catch { 'unknown' }"
        )

        raw, err = _ps(script, 12)
        val = (raw or "").strip().lower() if not err else "unknown"

        passed = val == "true"
        unknown = val == "unknown"

        results.append({
            "name": check["name"],
            "status": (
                "Pass" if passed
                else "Unknown" if unknown
                else "Review"
            ),
            "risk": "None" if passed else check["risk"],
            "detail": (
                "Security check passed."
                if passed else
                "Could not verify this setting."
                if unknown else
                check["impact"]
            ),
            "impact": check["impact"] if not passed else "No issue detected by this check.",
            "recommendation": (
                "No action required."
                if passed else check["recommendation"]
            ),
            "how_to_fix": (
                [] if passed else check["how_to_fix"]
            ),
        })

    known = [x for x in results if x["status"] != "Unknown"]
    passed_count = sum(x["status"] == "Pass" for x in known)

    score = (
        round(100 * passed_count / len(known))
        if known else 0
    )

    return {
        "available": platform.system() == "Windows",
        "score": score,
        "passed": passed_count,
        "total": len(known),
        "checks": results,
        "note": (
            "Heuristic security posture score. "
            "Unknown checks are excluded. This is not a compliance certification."
        ),
    }
