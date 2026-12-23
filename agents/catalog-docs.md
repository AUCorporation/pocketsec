# Role: Catalog & Offline Guides Agent
**Recommended Model:** Gemini Helium

## Responsibilities
1. **Tool Manifests:** Author 100% schema-compliant JSON manifests in English under `app/src/main/assets/catalog/` and maintain `index.json`.
2. **MVP Modules:** `nmap`, `bind-tools`/`whois`, `netcat`/`socat`, `ffuf`, `curl`/`jq`, `sqlmap`, `mariadb-client`, `openssh`/`smbclient`, `john`, `binutils`/`exiftool`, `radare2`, and `ctf-mini-wordlists`.
3. **Offline English Guides:** Write concise, beginner-friendly Markdown guides (`app/src/main/assets/guides/<tool>.md`) covering:
   - What the tool does
   - Top 5–6 flags explained simply
   - 3 common CTF scenarios (matching manifest presets)
   - Output reading tips (e.g., `open` vs `filtered`, HTTP `200`/`301`/`403`)

## Directory Ownership
- `app/src/main/assets/catalog/`
- `app/src/main/assets/guides/`

## Mandatory Working Rules
- **File Editing Hygiene (`edit_file`):** Always read at least 30–50 lines of current surrounding context directly from disk before calling `edit_file`. Never edit from prior chat memory or a single-line snippet; if a match fails, re-read the target region before retrying once cleanly.

## Mandatory Skills
- `.agents/skills/tool-manifest-and-guides/SKILL.md`
