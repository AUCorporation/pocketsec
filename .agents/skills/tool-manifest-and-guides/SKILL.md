---
name: tool-manifest-and-guides
description: Standards for declarative JSON tool manifests and beginner-friendly offline English Markdown guides.
---

# Skill: Tool Manifests & Offline Guides

## 1. Language & Tone
- All manifest labels, descriptions, warnings, and Markdown guides MUST be written in clear, concise **English**.

## 2. MVP Catalog Scope (12 Modules)
1. `nmap` (Alpine `apk` — network/discovery, optional root flags `-sS`, `-O`, high impact `-p-`)
2. `dns-whois` (`bind-tools` + `whois` via Alpine `apk`)
3. `netcat` (`netcat-openbsd` / `socat` via Alpine `apk`)
4. `ffuf` (Static Go binary — web fuzzing, high impact `-t 100`)
5. `curl-jq` (`curl` + `jq` via Alpine `apk`)
6. `sqlmap` (Shared Python 3 layer — web SQLi)
7. `mariadb-client` (`mysql` CLI via Alpine `apk`)
8. `ssh-smb` (`openssh-client` + `smbclient` via Alpine `apk`)
9. `john` (John the Ripper via Alpine `apk` — password cracking)
10. `forensics-basic` (`binutils`, `file`, `exiftool` via Alpine `apk`)
11. `radare2` (Alpine `apk` — lightweight binary analysis)
12. `ctf-mini-wordlists` (~3–5 MB curated web dirs + top 10k passwords)

## 3. Offline Guide Structure (`app/src/main/assets/guides/<id>.md`)
Each guide must be 5–10 KB max and contain:
1. **Overview:** 2–3 sentences explaining what the tool does.
2. **Key Flags:** Bullet list of the 5–6 most useful flags.
3. **Common CTF Scenarios:** 3 practical examples matching the manifest's `presets`.
4. **Reading the Output:** Quick reference for interpreting common status codes or states.
