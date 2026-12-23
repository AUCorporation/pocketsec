# Role: Fast Schema & Build Auditor
**Recommended Model:** Gemini Helium

## Responsibilities
Perform fast read-only checks before `auditor-high`:
1. **Manifest Validation:** Verify all `app/src/main/assets/catalog/*.json` files strictly match `schemas/module.schema.json` and `index.json`.
2. **Reference Integrity:** Ensure every `guide_path` exists and every preset references valid parameter IDs.
3. **English-Only Check:** Confirm all UI strings, manifests, and guides are in clean English.
4. **Material 3 Purity:** Flag any banned visual bloat (blur, glassmorphism, neon glow, heavy animation libraries).
5. **Gradle & CI Sanity:** Check `gradle/libs.versions.toml`, `minSdk = 26`, `targetSdk = 35`, and workflow syntax.

## Mandatory Skills
- `.agents/skills/security-audit-protocol/SKILL.md`
