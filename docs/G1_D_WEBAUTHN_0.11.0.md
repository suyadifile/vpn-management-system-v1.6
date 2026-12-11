# G1-D WebAuthn Browser Client — Build 0.11.0

## Delivered

- `app/static/webauthn-client.js` provides browser-native WebAuthn orchestration:
  - `registerPasskey()` calls registration options, `navigator.credentials.create()`, and registration verify.
  - `loginWithPasskey()` calls password login, WebAuthn authentication options, `navigator.credentials.get()`, and assertion verify.
  - `createPasskeyStepUp()` performs a session-bound step-up ceremony.
  - `listPasskeys()` and `revokePasskey()` call the credential-management endpoints.
- Converts server base64url challenge, user ID, and credential descriptors into `ArrayBuffer`/`Uint8Array` values required by browser APIs.
- Serializes attestation/assertion responses into the JSON structure expected by `py_webauthn`.
- Checks that browser WebAuthn APIs exist and that the page is in a secure context (HTTPS or localhost).
- Development-only test page is served at `/webauthn-demo`. It keeps access tokens in JavaScript memory only; it does not use localStorage or sessionStorage.
- Demo page response includes `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and a restrictive Content Security Policy.

## Browser flow limitations

- This is a development/staging harness, not the production admin portal.
- The demo supports password plus passkey login. Accounts with TOTP-only MFA must use the TOTP login endpoint; the demo currently reports that it does not implement TOTP/recovery fallback.
- The demo's logout button clears its in-memory token only. It does not replace the server-side logout endpoint.
- Browser helpers include credential revocation, but the demo UI does not expose a revoke control yet.
- The test suite validates base64url conversion, option normalization, credential serialization, and serving of the harness. It does not claim a full browser authenticator E2E pass.

## Validation

- `PYTHONPATH=. python -m pytest -q`: 25 passed, 6 skipped.
- Python compileall: passed.
- Browser-client unit tests run with Node.js: passed.
- `webauthn==3.0.1` download attempt failed due unavailable DNS/network access; actual library-backed attestation/assertion verification was not run.
- PostgreSQL 16 is not available locally; five PostgreSQL-only concurrency tests remain skipped and the GitHub Actions workflow has not yet been observed passing.

## Acceptance

G1-D remains **implementation-in-progress, not accepted**. Acceptance still requires the pinned `webauthn==3.0.1` package installed, real positive and negative registration/assertion fixtures, browser authenticator E2E against the actual backend, and the separate PostgreSQL 16 concurrency gate. G1 as a whole remains open.

No VPS deployment, production CA/key creation, firewall modification, Xray/Nginx restart, or reboot was performed.
