---
name: material3-clean-ui
description: Pure Material 3 (Material You) Compose UI standards, dynamic forms, ROOT/HIGH badges, and low-RAM performance rules.
---

# Skill: Pure Material 3 (Material You) UI

## 1. Visual Minimalism (Strict)
- Use standard Jetpack Compose Material 3 components (`Scaffold`, `NavigationBar`, `ListItem`, `OutlinedTextField`, `Switch`, `FilterChip`, `Snackbar`, `ModalBottomSheet`).
- **Dynamic Color:** Enabled by default on Android 12+ (`dynamicDarkColorScheme` / `dynamicLightColorScheme`).
- **AMOLED Dark Mode:** Optional toggle setting `background` and `surface` to `#000000`.
- **Banned:** Glassmorphism, blur modifiers, neon/glow shadows, Lottie animations, or heavy custom Canvas effects.

## 2. Parameter-Level Toggle & Badge Rules
- **`requires_root = true`:**
  - When Root Mode is OFF: `Switch` is disabled (`enabled = false`), badge `ROOT` uses `surfaceVariant` / `onSurfaceVariant`. Clicking the row triggers a `Snackbar`: `"This option requires root access."` (with `"Enable"` action if `su` is detected).
  - When Root Mode is ON: `Switch` is enabled, badge uses `secondaryContainer` / `onSecondaryContainer`.
- **`resource_impact = "high"`:**
  - Display a subtle `HIGH` badge (`tertiaryContainer` / `onTertiaryContainer`).
  - When toggled ON, show a one-line warning below the item (plus a low-RAM note if device RAM <= 4 GB).
- **`conflicts_with`:**
  - Enabling a parameter automatically turns OFF any parameter ID listed in its `conflicts_with` array.

## 3. Live Command Preview & Terminal Performance
- Show the live assembled command in a `monospace` card at the top of the `Run` tab.
- Terminal output MUST use a bounded ring buffer (e.g., max 2,000 lines) rendered with `LazyColumn` to keep RAM usage under 70 MB.
