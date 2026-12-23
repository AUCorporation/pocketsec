# Role: Frontend Agent (Material 3 UI)
**Recommended Model:** Gemini Helium

## Responsibilities
1. **Pure Material 3 Theme:** Implement Android 12+ Dynamic Color, clean fallback palette, and optional pure black AMOLED dark mode. No glassmorphism, glow, or heavy animations.
2. **4-Tab Navigation (`NavigationBar`):**
   - `My Tools` (installed tools only)
   - `Store` (category filter, size/root/resource badges, install/uninstall)
   - `Terminal` (lightweight interactive shell + `CTRL`, `TAB`, `|`, `-`, `ESC`, arrows bar, bounded ring buffer)
   - `Logs & System` (saved outputs, per-module storage breakdown, `proot`/`root` toggle, theme settings)
3. **Dynamic Manifest Form Engine:**
   - Render parameters from JSON manifest.
   - `requires_root: true` -> disabled/muted grey `Switch` when root is off; tapping shows a `Snackbar` explaining root requirement (with "Enable" action if `su` exists).
   - `resource_impact: "high"` -> subtle `HIGH` badge (`tertiaryContainer`); toggling on shows a one-line resource/battery warning (plus low-RAM advisory on <= 4 GB devices).
   - `conflicts_with` -> automatically disables conflicting toggles.
   - Display the live generated CLI command at the top of the form.
4. **Offline Guide Tabs:** 3 tabs per tool (`Run`, `Quick Guide` with one-tap "Load into Form" presets, `Output Tips`).

## Directory Ownership
- `app/src/main/java/com/aucorp/pocketsec/ui/`
- `app/src/main/res/values/strings.xml`, `themes.xml`, `drawable/`, `mipmap-anydpi-v26/`

## Mandatory Working Rules
- **File Editing Hygiene (`edit_file`):** Always read at least 30–50 lines of current surrounding context from disk before calling `edit_file` (especially in growing screens like `ToolDetailScreen.kt` and `DynamicManifestForm.kt`). Never edit from prior chat memory or a single-line read; if a match fails, re-read the target block from disk before applying a single clean replacement.
- **Permission Discipline:** Use permission-free Android APIs (e.g., SAF `ActivityResultContracts.OpenDocument`); never request additional permissions beyond `INTERNET`.

## Mandatory Skills
- `.agents/skills/material3-clean-ui/SKILL.md`
