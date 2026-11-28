# NetSentinel Biometric Authentication Window

The dashboard now presents authentication steps in a dedicated Streamlit modal when the installed Streamlit version supports dialogs (Streamlit 1.35+). Older versions fall back to the same status panel inline.

## Fingerprint

- The bind action opens a fingerprint enrollment dialog and invokes the existing Windows Biometric Framework (WBF) flow.
- During login, the dialog tells the user when Windows is waiting for the enrolled fingerprint.
- The existing backend verifies the Windows SID returned by WBF against the SID bound to the NetSentinel account.
- NetSentinel does not access or store fingerprint images or templates.

## Face

- The login dialog shows the existing NetSentinel camera-based face matching and liveness challenge, including the live camera frame and match progress.
- This is NetSentinel's own webcam face + liveness factor. It is **not** Windows Hello Face, and the UI deliberately does not claim that it is.

## Scope and limitations

- The dialog is a dashboard modal, not a native Windows credential-provider popup.
- WBF's synchronous `WinBioIdentify` call does not expose granular scan percentages/events to this application. The UI can truthfully show that it is waiting for Windows and then display the verified/failure result; it does not fabricate scan progress.
- The fingerprint integration is Windows-only. Face matching uses the project's existing webcam/model pipeline.
