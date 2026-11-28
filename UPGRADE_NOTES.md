# NetSentinel targeted biometric MFA upgrade

This update is limited to the requested three areas: face scan reliability, fingerprint authentication, and admin-selected login factors.

## What changed

- Added admin-selectable policies using USB plus at least one additional factor: PIN, Windows Hello fingerprint, and/or face recognition.
- The selected factor list is snapshotted into each login ticket. Login cannot claim a session until every selected factor passes.
- Added a Windows Biometric Framework adapter using fingerprint-only `WinBioIdentify`. NetSentinel stores only the Windows account SID binding; Windows retains biometric templates.
- Added a Fingerprint tab under Security Settings for an administrator to bind the current Windows account by performing a real scan.
- Added host-secret-wrapped USB private-key material so USB+Face and USB+Fingerprint policies can omit the login PIN. PIN-required policies continue to use the PIN-wrapped key.
- Improved the current CPU-friendly YuNet + SFace pipeline with adaptive low-light luminance enhancement and a less restrictive detector-confidence floor (0.75 instead of the old hard-coded 0.90).
- Added a transactional SQLite migration for the fingerprint audit stage and the fingerprint binding table.
- Added policy and USB-removal-during-fingerprint tests.

## Face model choice

The project already contained YuNet + SFace ONNX weights. This update keeps those weights and fixes the overly strict detection gate / low-light preprocessing instead of blindly replacing them. YuNet is MIT-licensed and SFace is Apache-2.0. InsightFace buffalo pretrained weights were not bundled: their pretrained weights have non-commercial research restrictions, and the buffalo_l pack is a heavier choice for a CPU-only 2-core laptop. This package does not claim a new face model weight or a measured accuracy increase.

Liveness remains heuristic, not certified presentation-attack detection. It cannot guarantee detection of a sophisticated video replay, 3D mask, or deepfake.

## Setup on Windows

1. Back up your current NetSentinel folder, especially `.env`, `data/netsentinel.db`, and `data/mfa_secret.key`.
2. Extract this upgrade ZIP over a COPY of your existing project folder. The archive intentionally excludes `.env`, the database, the MFA secret key, recovery-code files, logs, and local Claude settings. Extracting over your copy leaves those local files untouched.
3. Open PowerShell in the project folder and activate your virtual environment.
4. Install/update dependencies:
   `pip install -r requirements.txt`
5. If the face model files are missing:
   `python -m netsentinel.tools.fetch_face_models`
6. Start NetSentinel:
   `python run.py`
7. Sign in as an administrator and open **Security Settings**.
8. Ensure an active USB key and recovery codes exist. Enroll a face if using Face recognition.
9. Open **Fingerprint**, bind the current Windows account by completing a real fingerprint scan, if using Fingerprint.
10. Open **Policy**, enable MFA, select USB plus at least one additional factor, and save.

## Important USB migration note

USB keys created by the old version do not contain the new host-secret-wrapped key copy. They continue to work with policies that require PIN. If you want a policy without PIN (for example USB+Face or USB+Fingerprint), re-register the USB key from the updated Security Settings page. The new registration writes both protected key wraps.

The host secret (`data/mfa_secret.key` or `NS_MFA_SECRET`) must remain private and backed up. The host-wrapped key cannot be unlocked on a different NetSentinel host without that secret.

## Verification performed in this environment

- 6 new policy tests passed, including USB+Face without login PIN, USB+PIN without Face, USB+Fingerprint, all four factors, admin-policy validation, and USB removal during fingerprint.
- 2 dashboard MFA smoke tests passed.
- 25 pre-existing MFA tests passed across split runs (23 passed in a regression run; 2 assertions that initially failed were corrected and re-run successfully).
- Existing-database migration was manually exercised against a pre-fingerprint MFA schema; existing audit rows are preserved by the migration logic.
- Full repository test collection is not claimed: Scapy was not installed in this execution environment, so the full suite could not be collected.
- Real Windows fingerprint hardware, webcam performance, and physical USB behavior must still be verified on the target Windows laptop.

## Commands

Run focused tests:
`pytest -q tests/test_mfa.py tests/test_mfa_ui_smoke.py`

Run the full suite after installing all requirements:
`pytest -q`
