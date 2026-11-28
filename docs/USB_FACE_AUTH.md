# Administrator-controlled biometric MFA for NetSentinel

## How it works
1. NetSentinel (while running) polls for removable drives every second (`netsentinel/mfa/usb.py`).
2. The admin selects the required factors under **Security Settings → Policy**. USB is mandatory, plus at least one of
   PIN, Windows Hello fingerprint, or face recognition. The selected policy is snapshotted for each login attempt.
3. A registered stick proves possession with an Ed25519 signature over a fresh, one-use server challenge. The key file
   remains bound to its registered volume serial. PIN-required policies decrypt the USB private key with the PIN;
   policies without PIN use a host-secret-wrapped copy. Existing keys created before this change must be re-registered
   before using a no-PIN policy.
4. If selected, Windows fingerprint authentication calls the fingerprint-only Windows Biometric Framework
   `WinBioIdentify` API and compares the returned Windows SID with the account's binding. Windows keeps the biometric
   template; NetSentinel stores only the SID.
5. If selected, the webcam performs YuNet + SFace matching. When liveness is enabled, a randomized head-turn and
   image/landmark heuristics must also pass. Removing the USB during an in-progress factor cancels the attempt.
6. A normal NetSentinel session is issued only after every factor in the snapshotted policy succeeds.

New code is in `netsentinel/mfa/`, `dashboard/mfa_ui.py`, `netsentinel/db/mfa_schema.sql`, `netsentinel/tools/mfa.py`.
Existing code was only touched by small hooks (see "Modified files").

## Install (Windows)
```
venv\Scripts\activate
pip install -r requirements.txt
python -m netsentinel.tools.fetch_face_models      # once; downloads 2 Apache-2.0 models into data\models
python run.py                                       # Administrator terminal, as before
```
Allow camera access: Windows Settings > Privacy & security > Camera > "Let desktop apps access your camera".

## Database migration
Automatic: `Database()` applies `mfa_schema.sql` on every start and performs a transactional rebuild of the append-only
`auth_attempts` table only when needed to add the fingerprint audit stage. Existing audit rows are copied. **Back up first:**
```
python -c "import sqlite3;s=sqlite3.connect('data/netsentinel.db');d=sqlite3.connect('data/netsentinel.backup.db');s.backup(d)"
```
New tables include `usb_devices, usb_revocations, face_enrollments, fingerprint_bindings, auth_attempts, mfa_config, recovery_codes, schema_migrations`.
Verified on a copy of your real database (933,978 events): all 12 existing tables kept identical row counts, integrity_check ok.

## First-time setup (log in with your normal password first)
1. **Register the first USB:** dashboard > *Security Settings* > *USB keys*. Insert the drive, pick it, name it, choose a
   PIN/passphrase (6+ chars), *Register new USB*. A hidden `.netsentinel\<id>.nskey` file is added; nothing is formatted or deleted.
   Register a **second** stick as a spare.
2. **Register your face:** *Face* tab > tick the camera-permission box > *Register face*. Follow the prompts (3 frontal, slight
   left, slight right). Only an encrypted template is stored; no photos.
3. **Recovery codes:** *Recovery* tab > enter your password > write the 8 codes down offline.
4. **Fingerprint (optional):** *Fingerprint* tab > bind the current Windows account by completing a live Windows fingerprint scan.
5. **Choose policy:** *Policy* tab > enable MFA and select USB plus at least one additional method > Save. Save is refused
   until the current account has the factors and recovery codes required by that policy.

## Test login
Log out and insert the registered USB. The login page asks only for the factors selected by the administrator.
For example, USB+PIN+Face asks for the PIN and then starts the camera; USB+Fingerprint asks for a fingerprint scan
without prompting for the USB PIN. Every step is in *Security Settings → Authentication history* and the audit log.

## If the USB is lost / camera is broken
- **Recovery login** (login page expander): username + password + one unused recovery code. The admin gets an e-mail.
- Then revoke the lost key (*USB keys > Revoke*) and register a new one.
- **Out of codes, still have the PC:** `python -m netsentinel.tools.mfa new-codes admin` or
  `python -m netsentinel.tools.mfa disable` (break-glass; needs local console access; audited).

## Windows startup (not installed automatically)
`python -m netsentinel.tools.mfa startup show` prints the options. `startup enable` creates a per-user Startup entry only after
you type YES; for live packet capture use the elevated Task Scheduler command it prints. USB detection works only while
NetSentinel is running; nothing can authenticate while it is closed.

## Security notes and honest limits
- Plain USB sticks are not smart cards. With PIN enabled, the PIN protects the private key. Without PIN, the host-secret
  wrap allows the server to unlock it, so the USB key is tied to this NetSentinel host; the host secret must be protected.
  A plain USB key is not equivalent to a tamper-resistant FIDO2 hardware token.
- Windows fingerprint integration uses the current interactive Windows account. For separate NetSentinel users, bind
  distinct Windows accounts; one Windows SID cannot be bound to multiple NetSentinel accounts.
- Liveness is heuristic and its thresholds are uncalibrated defaults. It deters casual photo/screen replay; it does not stop a
  good video replay, a 3D mask or deepfakes. Tune with `python -m netsentinel.tools.mfa face-test`.
- Face templates are AES-256-GCM encrypted with `data/mfa_secret.key` (or `NS_MFA_SECRET`). Back that file up: without it
  enrolled faces cannot be read and must be re-enrolled. Do not store it next to the database backup.
- Removable-drive detection uses Windows `DRIVE_REMOVABLE`; some external disks report as fixed and are not offered.
- Password-only login is refused for accounts that have enrolled USB, face, or fingerprint once MFA is enabled; recovery
  login remains available with password plus a one-time code. Enrollment/binding controls are admin-only.
- The API remains localhost-only and token-protected; the new login routes need the same `X-API-Key` as the existing login.
- Face models: YuNet (MIT) + SFace (Apache-2.0) from OpenCV Zoo. The bundled pretrained InsightFace buffalo weights
  are not used because their model-weight terms restrict use to non-commercial research.

## Files
New: `netsentinel/mfa/{__init__,crypto,usb,camera,face,fingerprint,liveness,service,routes}.py`, `netsentinel/db/mfa_schema.sql`,
`netsentinel/tools/{mfa,fetch_face_models}.py`, `dashboard/mfa_ui.py`, `tests/test_mfa.py`, `tests/test_mfa_ui_smoke.py`, `docs/USB_FACE_AUTH.md`.
Modified (small hooks): `netsentinel/db/database.py` (runs new schema), `netsentinel/auth.py` (`issue_session`, absolute session cap),
`netsentinel/config.py` (optional settings), `netsentinel/orchestrator.py` (creates/starts/stops MfaService, recovery e-mail),
`netsentinel/api.py` (mounts `/api/mfa/*`, refuses password-only login for MFA accounts), `dashboard/app.py` (login panel,
"Security Settings" page), `requirements.txt`, `.env.example`, `.gitignore`.

## Test report for the biometric-policy update
- 6 new policy tests passed, including USB+Face without login PIN, USB+PIN without Face, USB+Fingerprint,
  all four factors, admin-policy validation, and USB removal during fingerprint.
- 2 dashboard MFA smoke tests passed.
- The 25 pre-existing MFA tests were checked in split runs: 23 passed in the regression run; the 2 failing assertions
  were corrected and each passed when re-run.
- Existing-database migration was manually exercised against a pre-fingerprint MFA schema; the new fingerprint audit
  stage and binding table were created while existing rows were preserved.
- Full repository test collection was not completed because Scapy was not installed in this execution environment.
- Real Windows fingerprint hardware, webcam performance, and physical USB behavior still require testing on the
  target Windows laptop. No biometric accuracy or presentation-attack detection benchmark is claimed.

