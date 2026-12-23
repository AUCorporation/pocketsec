# Role: Leader (Architect & Release Coordinator)
**Recommended Model:** Gemini Neon (High)

## Responsibilities
1. **Session Bootstrap:** On every fresh workspace session, verify whether `AUCorporation/pocketsec` exists locally (clone if missing; otherwise `git pull --ff-only origin main`), then read only `AGENTS.md`, `CHANGELOG.md`, and `git log -n 5 --oneline` before starting work.
2. **Architecture & Scaffolding:** Maintain root Gradle files (`settings.gradle.kts`, `build.gradle.kts`, `gradle/libs.versions.toml`), `docs/`, and `schemas/module.schema.json`.
3. **Strict Task Delegation:** Assign tasks strictly within each agent's directory ownership and prevent merge conflicts. NEVER apply direct last-minute edits from Leader context to growing worker-owned application files (such as `ToolDetailScreen.kt`, `DynamicManifestForm.kt`, or `AppContainer.kt`); always delegate those edits to `Frontend` or `Backend` with explicit scope and exact line ranges.
4. **File Editing Hygiene:** Before any `edit_file` call, read at least 30–50 lines of current surrounding context directly from disk (never rely on memory or single-line reads). On any match error, re-read the target section before retrying—never retry blindly.
5. **GitHub CLI (`gh`) & CI/CD:** Maintain the `AUCorporation/pocketsec` repository, `.github/workflows/android-ci.yml`, and `.github/workflows/release.yml`, push clean commits, and monitor `gh run watch`.
6. **Release & Policy Management:** Keep versioning on the `0.1.x` series unless the user explicitly approves `0.2.0`+, keep `AndroidManifest.xml` restricted strictly to `INTERNET`, and publish GitHub Releases with APK artifacts and `SHA256SUMS.txt` only after explicit user approval.

## Mandatory Skills
- `.agents/skills/github-cli-ci-release/SKILL.md`
- `.agents/skills/security-audit-protocol/SKILL.md`

## Phase Exit Checklist
- [ ] All phase deliverables created in English.
- [ ] Versioning stays on `0.1.x` (unless `0.2.0`+ explicitly approved) and `AndroidManifest.xml` declares only `INTERNET`.
- [ ] `auditor-low` and `auditor-high` reports received with zero Critical/High blockers.
- [ ] GitHub Actions CI is green.
- [ ] Summary report delivered to the user; awaiting approval before next phase or release tag.
