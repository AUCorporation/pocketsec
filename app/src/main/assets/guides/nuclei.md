# Nuclei

## Overview
Nuclei (`nuclei`) is a fast, template-based vulnerability scanner for authorized web, API, TLS, and network assessments. It executes YAML templates against a single target URL or a target list and outputs structured findings (`-jsonl`) that PocketSec parses into severity cards.

## Key Flags
- **`-u <url>` (Target URL):** Single HTTP/HTTPS target URL (conflicts with `-l`).
- **`-l <file>` (Target List):** File with one target URL per line, importable via **Pick File** (conflicts with `-u`).
- **`-t <path>` (Template Path):** Subfolder inside `/usr/share/nuclei-templates` or a single custom `.yaml` template picked via Android SAF. When **Nuclei Templates** is installed, category chips (`Technologies`, `Misconfig`, `Exposures`, `CVEs`, `SSL`, `DNS`, `Network`) appear directly below **Template Path or File (-t)** for one-tap selection, and an **Install Templates** Store shortcut appears when it is not installed.
- **`-severity <list>` (Severity):** Comma-separated filter such as `medium,high,critical`.
- **`-tags <list>` (Tags):** Comma-separated template tags such as `cve,misconfig,exposure`.
- **`-c` / `-bs` / `-rl` (Mobile Limits):** Concurrency (`10`), bulk host size (`10`), and rate limit (`30` req/s) keep memory and battery usage safe on 3–4 GB RAM phones.
- **`-timeout` / `-retries`:** Per-request timeout (`5s`) and retry count (`1`).

## CTF Scenarios

### 1. Light Exposures & Misconfig
Matches preset: **Light Exposures & Misconfig** (`-t /usr/share/nuclei-templates/http/exposures -severity medium,high,critical -c 10 -bs 10 -rl 30`)

Quick scan for exposed files, panels, and credentials using mobile-safe concurrency.

```sh
nuclei -u https://target.lab -t /usr/share/nuclei-templates/http/exposures -severity medium,high,critical -c 10 -bs 10 -rl 30 -timeout 5 -retries 1
```

### 2. Targeted CVEs (High/Critical)
Matches preset: **Targeted CVEs (High/Critical)** (`-t /usr/share/nuclei-templates/http/cves -severity high,critical -tags cve`)

Checks known high and critical CVE templates against an authorized lab target.

```sh
nuclei -u https://target.lab -t /usr/share/nuclei-templates/http/cves -severity high,critical -tags cve -c 10 -bs 10 -rl 30 -timeout 5 -retries 1
```

### 3. Custom Single Template
Matches preset: **Custom Single Template** (`-t /work/custom-check.yaml -c 5 -bs 5 -rl 20`)

Runs a single custom `.yaml` template imported via **Pick File** without installing the full template pack.

```sh
nuclei -u https://target.lab -t /work/custom-check.yaml -c 5 -bs 5 -rl 20 -timeout 5 -retries 1
```

## Explorer Mode & Safety Policy

- **`Explorer` ↔ `Raw Output` (`-jsonl`):** PocketSec runs Nuclei with JSONL output so the **Explorer** view displays clean severity cards (`critical`, `high`, `medium`, `low`, `info`), template IDs, and matched URLs. Switch to **Raw Output** or tap **Save Log** anytime for the full output.
- **Templates Option:** Install the optional **Nuclei Templates** resource pack (~46.6 MiB unpacked), or skip it and pick a single custom `.yaml` template via Android SAF.
- **Blocked Unsafe Flags:** For mobile security and stability, `-code`, `-headless`, `-update`, and `-config` are blocked. Always target specific subfolders rather than loading all ~15,000 templates at once.

## Reading Output
- **`critical` / `high`:** High-priority template matches; verify manually before reporting.
- **`matched-at`:** Exact URL or endpoint where the template condition triggered.
- **`No results found`:** No selected templates matched; widen `template_path` or `severity`.
