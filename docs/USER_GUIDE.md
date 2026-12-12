# User guide

A complete investigation, end to end. Everything runs against the documented
REST API; the UI is a thin shell. Findings are investigative aids, not verdicts.

## 1. Sign in

Roles:

- **admin** — read all cases, modify any case, manage users, edit detection
  rules, view audit, tune scoring.
- **investigator** — read all cases; create cases; modify only cases you own.
- **reviewer** — read-only; cannot modify evidence, run analysis, or generate
  reports.

Change the seeded laboratory passwords immediately (Profile → Change password).

## 2. Create an investigation

Investigations → **New investigation**. Provide a name, description, incident
type, initial severity and optional incident date. ForenX assigns a `CASE-…`
id. You become the owner.

## 3. Import evidence

Evidence tab. Provide a file, **source category**, optional evidence owner,
acquisition timestamp, optional reference SHA-256, description, and a
**synthetic** flag. Accepted inputs include JSON, CSV, TXT/LOG, ZIP, XML,
INI/CFG/CONF, and MD. Windows memory images (`.raw/.mem/.vmem/.dmp`) can be
analyzed in an explicit pipeline run if Volatility 3 is installed. ForenX
invokes only offline `windows.pslist` and `windows.netscan`; it does not dump
process memory or fetch symbols from the network. Required symbol files must
already be cached. The default upload limit is 50 MB per file.

Raw disk images (`.img/.dd/.e01/.001`) are stored for custody but are not
parsed by ForenX. Analyze them in Autopsy/The Sleuth Kit, export a CSV/JSON
file list, then import that prepared output as disk evidence. See
`GET /api/adapters` for tool availability.

For each supported schema, see `docs/ARCHITECTURE.md`. The canonical schema is
`"schema": "forenx.v1"`. Synthetic examples are in `evidence/synthetic/`.

### Evidence integrity

- SHA-256 is computed on import; originals are stored read-only.
- **Verify** re-reads the stored file, recomputes SHA-256, and compares against
  the recorded hash and any reference hash.
- On **mismatch**, hash status becomes `mismatch`, analysis is **blocked**, and
  a `hash_mismatch` custody event is recorded. An owner/admin can
  **acknowledge** with a written justification; analysis then proceeds with an
  explicit untrusted-evidence warning. The mismatch stays in custody.
- **Path traversal** in filenames is rejected; files are stored under generated
  names; downloads are confined to the evidence vault. **Uploaded files are
  never executed.**

## 4. Run the pipeline

Pipeline tab (or **Run analysis**). Choose evidence (default: all non-archived),
a correlation window (seconds), and minimum relationship confidence. On rerun,
**derived** artifacts/relationships/findings/timeline/threat are **replaced**;
**AES validations are deduplicated and retained**; originals are untouched.
Integrity-mismatched evidence is excluded unless acknowledged. See the seven
stages and per-stage timing in the panel.

## 5. Review output

- **Artifacts** — searchable/filterable; **Inspect** shows full provenance +
  raw fields + relationships + findings. CSV export.
- **Timeline** — chronological UTC; filter by source/type/severity/date/search;
  mark events for the report; add notes; CSV export.
- **Relationships** — interactive Cytoscape graph; click nodes/edges.
- **Correlation matrix** — time-ordered events × process × detection.
- **Findings** — rule, severity, confidence, explanation, recommendation,
  contributing artifacts; set status (open / confirmed / false_positive /
  needs_review) + note; CSV export.
- **Threat score** — 0–100 with per-factor contributions, positive/negative
  evidence, weights, confidence, limitations; **not proof**. Admins tune weights
  in **Admin → Detection rules**.
- **Hypotheses** — record ≥2 competing explanations; link
  supporting/contradicting artifacts & findings; track confidence & status.
- **Custody** — verify the hash chain; export CSV/JSON.

## 6. AES laboratory validation

AES tab. **Artificial laboratory data only.** Provide a candidate key
(hex/base64/utf8), mode (ECB/CBC/CFB/OFB/GCM), IV/nonce, **known plaintext AND
known ciphertext**, padding. A key is valid only if the operation reproduces
the reference exactly; correct length alone is insufficient. **Keys are never
stored**; only a masked value + SHA-256 fingerprint is shown. Valid keys are
recorded as a low-severity finding noting the masked value/fingerprint. This is
not key recovery.

## 7. Case notes & conclusion

Record working notes and a conclusion that states what the evidence supports
and what remains uncertain. Severity and incident type can be adjusted.

## 8. Reports

Reports tab. Format **PDF / HTML / JSON / CSV**. PDF includes cover + sections
1–19 (see `docs/ARCHITECTURE.md`). Optionally include the full timeline or only
events selected for report; add conclusion/recommendations/limitations text.
Every report is hashed (SHA-256), recorded, added to custody, and downloadable;
provenance, original timestamps and integrity metadata are preserved; **no
secret key material is ever included**. Closed cases block generation.

## 9. Close / reopen

Close case blocks modification until reopened; closure is recorded in custody.
Archived cases are retained (not deleted); evidence is always retained.

## 10. Export

Full documented result JSON (`schema_version forenx.result.v1`), artifacts
CSV, timeline CSV, findings CSV, custody JSON. See `docs/API.md`.

## Administration

- **Users & roles** — create/update users, reset password (revokes sessions),
  deactivate (revokes sessions).
- **Audit trail** — paginated, filterable record of every action.
- **Detection rules** — enable/disable, set severity/confidence/conditions;
  tune threat-scoring weights (0–1); reset to defaults. Rules apply to the next
  run.
