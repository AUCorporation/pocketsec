---
name: github-cli-ci-release
description: GitHub CLI (gh) repository management, Android Gradle CI, and automated APK + SHA256SUMS GitHub Releases.
---

# Skill: GitHub CLI (`gh`), CI & Releases

## 1. Repository Setup
- Verify auth: `gh auth status`
- Create repo if needed: `gh repo create AUCorporation/pocketsec --public --source=. --remote=origin`
- Never commit `.keystore`, `local.properties`, or build outputs (`.gitignore` required).

## 2. CI Workflow (`.github/workflows/android-ci.yml`)
Triggered on `push` and `pull_request` to `main`:
1. Checkout & setup JDK 17 + Android SDK.
2. Validate `app/src/main/assets/catalog/*.json` against `schemas/module.schema.json`.
3. Run `./gradlew lintDebug testDebugUnitTest assembleDebug`.
4. Upload debug APK as a workflow artifact.

## 3. Release Workflow (`.github/workflows/release.yml`)
Triggered on tag push `v*` (e.g., `v0.1.0`):
1. Build APK (`assembleRelease` or signed APK via GitHub Secrets; fallback unsigned/debug if secrets not yet set).
2. Generate `SHA256SUMS.txt`.
3. Publish GitHub Release using `softprops/action-gh-release` or `gh release create` with auto-generated release notes and attached APK + `SHA256SUMS.txt`.
