---
name: security-audit-protocol
description: Two-tier audit workflow (Helium fast check + Neon deep security audit) for every project phase.
---

# Skill: Two-Tier Security & Quality Audit

## Tier 1: Fast Check (`auditor-low` — Gemini Helium)
1. Validate all JSON files in `app/src/main/assets/catalog/` against `schemas/module.schema.json`.
2. Confirm every `guide_path` exists and all text is in English.
3. Confirm no banned UI effects (blur, neon, heavy animations) exist in `app/src/main/java/com/aucorp/pocketsec/ui/`.
4. Verify Gradle config (`minSdk = 26`, `targetSdk = 35`, `useLegacyPackaging = true`).

## Tier 2: Deep Security Audit (`auditor-high` — Gemini Neon)
1. **Injection:** Zero `sh -c` with user input; all execution uses `List<String>`.
2. **Path Traversal:** Validate all filenames, wordlist paths, and log export paths stay within allowed app directories.
3. **Integrity:** Verify SHA-256 checks on rootfs and binary downloads.
4. **Secrets:** Ensure no API keys, keystores, or tokens are committed.
5. **Resource Safety:** Confirm bounded terminal buffers and proper process cancellation (`Process.destroyForcibly()`).

## Report Format
```text
[SEVERITY] File:Line — Issue Summary
Impact: ...
Fix: ...
```
