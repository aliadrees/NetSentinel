# NetSentinel - Agentic AI Network Intrusion Detection & Controlled Response

Six cooperating agents (incl. File Integrity Monitoring) watch real network traffic, detect suspicious activity, investigate it,
e-mail the administrator and *propose* (never silently perform) a response, all shown live in a SOC dashboard.

```
Scapy/Npcap -> Monitoring Agent -> SQLite (network_events)
                    |
        Threat Detection Agent (rules + Isolation Forest) -> threat_scores
                    |
        AI Investigation Agent (correlation, severity, confirmed vs suspected) -> incidents
              |                                   |
     Email Alert Agent (Gmail SMTP)     Response Agent (approval-gated block/unblock, audit log)
              \_____________________  ____________________/
                                    FastAPI -> Streamlit dashboard (10 pages)
```

The "AI" is a deterministic, explainable correlation engine plus an Isolation Forest. No LLM, so it runs
comfortably on an i7-7th-gen / 16 GB laptop and every conclusion can be traced to stored packets.

## Quick start (Windows 11)
1. Install **Python 3.10+** and **Npcap** (https://npcap.com, tick *WinPcap API-compatible mode*).
2. In the project folder:
   ```
   python -m venv venv && venv\Scripts\activate
   pip install -r requirements.txt
   copy .env.example .env      # then edit .env
   ```
3. **Gmail alerts:** enable 2-Step Verification, create an *App Password*, and put it in `.env`:
   `NS_SMTP_USER`, `NS_SMTP_PASSWORD`, `NS_ADMIN_EMAIL`. Never commit `.env`.
4. Find your interface: `python -m netsentinel.tools.list_interfaces` (set `NS_CAPTURE_IFACE` or use `--iface`).
5. Open a terminal **as Administrator** and run:
   ```
   python run.py
   ```
   Dashboard: http://localhost:8501  API docs: http://127.0.0.1:8000/docs

Other modes: `python run.py --replay capture.pcap` (analyse a recording), `python run.py --no-capture` (browse history).

Smoke-test capture first: `python -m netsentinel.tools.capture_demo --seconds 15`.

## Login (dashboard + API)
The dashboard now opens on a **login page**; every API route (except `/api/health`) also needs a logged-in session.
- First start creates the admin from `NS_ADMIN_USER` / `NS_ADMIN_PASSWORD` (.env). If no strong password is set, a random one is
  printed **once** in the console and you must change it at first login.
- Passwords are stored as salted scrypt hashes; 5 failed logins lock the account for 5 min and e-mail the administrator;
  idle sessions end after 30 min; every login/logout/failure/lock is in the audit log (`Reports and Logs`).
- Roles: `admin` (can approve/reject blocks, change settings, scan now) and `analyst` (read-only + incident status).
- Manage users: `python -m netsentinel.tools.users list | add <name> --role analyst | passwd <name> | unlock <name> | disable <name>`.
- `run.py` generates a random `NS_API_TOKEN` per run, so only the dashboard process can call the API. A browser refresh logs you out.

## File Integrity Monitoring (e-mail when files change)
Set the folders to watch in `.env` (`NS_FIM_PATHS=C:\\data\\docs;D:\\site`, `;`-separated) or on the dashboard page **File Integrity**.
Sub-folders are included. You get an e-mail when a file is **created, modified (SHA-256 changed), deleted, renamed/moved** or its
permissions change. One digest e-mail per scan (max one per `NS_FIM_EMAIL_MIN_GAP` s) so a busy folder cannot flood your inbox;
25+ changes in one scan (ransomware-like) are all marked Critical. The first scan of a new path only records a baseline.
Limits: polling (default every 10 s) can miss a file created and removed between two scans; it cannot say *which user/program*
made the change; `*.log`, `*.db`, `*.pyc`, `.git`, temp files are excluded by default (`NS_FIM_EXCLUDE`).

## Demonstration in an isolated lab (authorised use only)
Use two machines on a private network you own. NetSentinel must see the traffic (run it on the target).
```
# target (runs NetSentinel):   python run.py
#                              python -m netsentinel.tools.lab serve
# other PC, normal traffic:    python -m netsentinel.tools.lab normal --target <target-ip> --seconds 30
# other PC, controlled scan:   python -m netsentinel.tools.lab scan   --target <target-ip> --ports 1-1024
```
`lab` refuses any non-private address. Scan *from the other PC*: NetSentinel never offers to block the machine it runs on.
Expected flow: Monitoring -> Detection (port scan) -> Investigation (High/Critical incident, open ports found via SYN-ACK)
-> instant e-mail -> pending "Block IP" in *Response Management* -> your approval.

## Safety design
- Nothing is blocked automatically; every block needs explicit approval and is re-validated at execution time.
- Never blockable: `NS_PROTECTED_IPS` (put your gateway/DNS/admin PC there), this machine's addresses, loopback, multicast, link-local.
- `NS_BLOCKING_ENABLED=false` by default: approving is then a recorded dry-run that changes no firewall rule.
- Firewall commands are argument lists (no shell) built from a validated IP; rules are named `NetSentinel-Block-<ip>`.
- All decisions are in the audit log. Secrets only come from environment variables.
- Only packet headers are stored. Payloads are never stored; encrypted content cannot be inspected.

## Detection
| Detector | Fires when (defaults) |
|---|---|
| port_scan | >=15 distinct ports on one host in 10 s (SYN/FIN/NULL/XMAS/UDP probes), or >=40 in 120 s (slow scan) |
| host_sweep | one port, ICMP echo or ARP on >=20 hosts in 10 s |
| conn_rate | >=30 SYNs to one host:port in 10 s |
| volume | >=500 non-established packets/s (established TCP is ignored, so downloads don't trigger it) |
| isolation_forest | window profile is an outlier vs. this network's learned baseline (learns from rule-free windows) |

Severity: Low <0.40, Medium <0.65, High <0.85, Critical >=0.85. Multi-detector correlation and discovered open
services raise the score. ML alone is capped at Medium. Thresholds are editable live in *System Settings*.

## Measured results (read the caveats)
`python -m netsentinel.tools.evaluate synthetic` (seed 1) on **simulated** labelled traffic
(`netsentinel/simulate.py`; 669 source units, 40 attacks). This validates logic and thresholds; it is **not** a claim about real networks.

| Detector | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Rules only | 1.000 | 0.900 | 0.947 | 0.000 |
| Isolation Forest only | 0.143 | 0.025 | 0.043 | 0.009 |
| Rules + ML | 0.857 | 0.900 | 0.878 | 0.009 |

Median detection delay 0.5 s (event time). Missed: very slow scans (1 port / 6 s) and one 10-port scan (below threshold).
In this simulation the Isolation Forest did not beat the rules; its false positives were LAN-discovery traffic that was
absent from its training data. ML margin was tuned on this same simulation (-0.03 gave 4% FPR, -0.06 gives 0.9%), so
treat it as optimistic. **For real numbers**, capture your lab, then
`python -m netsentinel.tools.evaluate db --attackers <attacker-ip> --save` (you supply the ground truth).
E-mail latency (alert triggered -> SMTP server accepted) is recorded per mail and shown in *Email Notifications*;
no figure is quoted here because it depends on your connection.

## Tests
`pytest -q` (Scapy-dependent tests need Scapy; the Isolation Forest/evaluation tests take ~1 minute).
Dashboard tests mock Streamlit and check logic only, not visuals.

## Known limitations
- Slow scans below the long-window threshold, and distributed scans from many IPs, are not detected.
- Thresholds suit small networks; busy networks need tuning (a legitimate scanner looks identical to an attack).
- Volume detection can false-positive on heavy UDP streaming (QUIC) above the limit.
- IP blocking is inbound-only, Windows Firewall (netsh) / Linux iptables; needs Administrator/root.
- Capturing another machine's traffic requires a mirror port, hub or running NetSentinel on the target itself.
- Windows loopback traffic needs the Npcap Loopback Adapter to be captured.

## Administrator-controlled biometric MFA (optional)

MFA is off by default. An administrator can enable a policy under **Security Settings** and select USB plus one or more
additional factors: USB PIN, Windows Hello fingerprint, and face recognition. USB remains mandatory and at least one
additional factor must be selected. Supported examples include USB+PIN, USB+Fingerprint, USB+Face, and combinations
of these. Recovery codes remain a separate one-time recovery route.

- **USB:** Ed25519 challenge-response with a fresh per-login server challenge. New keys contain both PIN-protected
  and host-protected private-key wraps. If the policy does not require a PIN, the host-protected wrap is used; this
  binds the key to the NetSentinel host secret. Existing USB keys created before this update must be re-registered
  before using a policy without a PIN.
- **Fingerprint:** Windows-only Windows Biometric Framework (`WinBioIdentify`), fingerprint factor only. Windows
  retains biometric samples/templates; NetSentinel stores only the bound Windows account SID. Bind the account in
  **Security Settings → Fingerprint** by completing a live scan. Windows biometric service, enrolled fingerprint,
  active console session, and a compatible sensor are required. RDP/remote sessions may not work.
- **Face:** OpenCV Zoo YuNet detector + SFace recognizer (MIT / Apache-2.0 model licences), with conservative
  low-light luminance enhancement and a more practical detector confidence floor. Embeddings remain encrypted;
  raw face images are not stored. The recognition threshold is configurable, but must be calibrated on the target
  webcam and real users. InsightFace buffalo packs are not bundled because their pretrained weights are restricted
  to non-commercial research use and can be heavier on a CPU-only laptop.
- **Liveness:** Randomized head-turn and image/landmark heuristics remain best-effort anti-spoof checks, not certified
  presentation-attack detection. A replay or sophisticated mask/deepfake is not guaranteed to be detected.

The policy is enforced by the login state machine, not only by the dashboard. Missing required factors fail closed.
The Windows fingerprint path cannot be hardware-tested on non-Windows hosts; run the included tests and then verify
the real sensor on the target Windows PC. See `docs/USB_FACE_AUTH.md` for the original USB/face setup and limitations.


## Sysmon & Endpoint Security (additive upgrade)

The **Sysmon & Endpoint** dashboard adds read-only Windows telemetry and a basic
endpoint security posture check:
- Reads Sysmon Operational events 1, 3, 7, 11 and 22 (process creation,
  network connection, image load, file creation and DNS query).
- Shows process/PID, command line, user, remote IP/port, file and DNS fields.
- Provides transparent rule-based triage hints; these are not malware verdicts.
- Checks Windows Defender real-time protection, Windows Firewall profiles,
  system-drive BitLocker, RDP configuration and Windows Update service state.
- Calculates a heuristic posture score. It is not a compliance certification.

Requirements: Windows PowerShell and Sysmon installed/configured with the
relevant event IDs enabled. The module only reads the event log; it does not
install or configure Sysmon. Run with appropriate permissions. On non-Windows
systems, the dashboard reports that collection is unavailable.

The existing Response Management module continues to support its configured,
administrator-approved IP blocking workflow. This upgrade does not automatically
terminate processes, quarantine files, or block destinations based on Sysmon
events. Review telemetry before taking response actions.
