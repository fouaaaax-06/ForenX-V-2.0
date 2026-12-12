# Security posture

ForenX is an academic laboratory platform. This document states what it does
and, importantly, what it does **not** guarantee.

## Hard guarantees

- **Uploaded files are never executed as programs.** During an explicit
  pipeline run, ForenX may read a Windows memory image with the fixed
  Volatility 3 `windows.pslist` and `windows.netscan` plugins in offline mode.
  Other external tools are not launched by the app. No connections are made
  to evidence-derived endpoints.
- **No artifact endpoint connections.** URLs, IPs, domains, UNC paths and email
  addresses found in evidence are recorded for analysis only; ForenX never
  contacts them.
- **No real credential/key recovery.** Passwords/keys/secrets in evidence are
  masked (`mask_secret`) or keyed-hidden; `mask_mapping` redacts sensitive
  keys; logs never contain secrets; plaintext passwords are never stored.
- **AES validation is controlled.** Only against investigator-supplied
  *artificial laboratory* plaintext/ciphertext. **Keys are never stored**;
  only masked value + SHA-256 fingerprint. Not key recovery; no system search.
- **No fabricated findings or stats.** Every number traces to a stored row;
  every finding cites rule + evidence + explanation + confidence; malformed
  timestamps are nulled (not invented); external-tool status is honest.
- **No false claims of external tools.** `GET /api/adapters` reports tool
  availability; explicit Windows memory analysis runs are recorded in pipeline
  results. Disk images still require imported prepared output.
- **Findings are investigative aids, not proof.** Always
  `is_proof_of_compromise: false`; limitations listed; human review required.

## Authentication & session security

- bcrypt **rounds=12** + SHA-256 pre-hash; strength validation; no plaintext.
- Opaque random session token; **only SHA-256 stored**; HttpOnly;
  `SameSite=Lax`; optional `Secure`; server-side expiry & revocation; logout;
  password change revokes other sessions; admin reset revokes all.
- **CSRF double-submit** on every mutating `/api` request; constant-time.
- Login **rate limiting**; uniform `401`; `WWW-Authenticate`.
- No self-registration; admin-only user management; self-protection guards
  (cannot deactivate self / remove own admin).
- Account `is_active` enforced; deactivation revokes sessions.

## Authorization

- All authenticated users read all cases; modify only **owner/admin**;
  **reviewer read-only**; **closed** immutable; admin-only admin endpoints;
  **case isolation**; cross-case evidence rejected.

## Integrity & custody

- SHA-256 on import; **re-verify** re-reads + recomputes; **mismatch blocks**
  analysis until **acknowledged** with justification; tampering recorded.
- **Hash-chained custody**; `verify_chain` recomputes; tampering invalidates;
  seq + prev_hash + payload; CSV/JSON export; nothing in custody is silently
  rewritten; derived data replacement never touches originals.
- Originals stored read-only; no in-place edit.

## Upload safety

- Extension **allowlist**; size limits (`FORENX_MAX_UPLOAD_BYTES`,
  `FORENX_MAX_ARCHIVE_BYTES`); safe original-name capture; **path-traversal
  rejection**; generated storage names; confinement (`ensure_within`);
  **ZIP slip** + entry count + total size + no symlinks + safe extract;
  no execution; `nosniff`.
- Read-only safe preview with **secret masking**; capped length; binary safe.

## Web security

- **CSP** `default-src 'self'`; no inline script; vendored libs; no CDN.
- `X-Frame-Options: DENY`; `X-Content-Type-Options: nosniff`;
  `Referrer-Policy: no-referrer`; `Permissions-Policy`; `COOP`; `no-store`.
- Structured errors; no stack traces to clients; `500` generic message;
  `nosniff`. Secrets never in responses.

## Audit

Every authentication, case, evidence, custody, finding, timeline, rule, report,
AES and admin action logged with actor/target/time/source; admin view;
password-free.

## Limitations (not claimed)

- Not a validated forensic product; not for sole legal/compliance basis.
- No raw disk image parsing; no in-memory credential scraping; no live
  acquisition; no artifact-derived network retrieval. Windows memory
  processing is limited to the fixed offline Volatility plugins above.
- Threat score is a heuristic prioritisation, not probability of compromise.
- SQLite WAL single-writer; use PostgreSQL at scale. Rate limiting is
  in-process. Sessions are server-side but not clustered. CSP allows
  `'unsafe-inline'` for **styles** only.
- AES validation requires known reference pair; a valid key proves only it
  reproduces the supplied reference.
- Synthetic demo data is artificial; production seeds no demo accounts.

## Responsible use

Use only on data you are authorised to examine. Do not examine real credentials
or secrets unnecessarily. Preserve originals; maintain custody; document scope,
limitations and reviewer decisions.
