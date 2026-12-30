# Nuclei Templates

## Overview
**Nuclei Templates** is the official community YAML template pack (`v10.5.5`) maintained by ProjectDiscovery for use with **Nuclei**. It unpacks to **`/usr/share/nuclei-templates`** with roughly **46.6 MiB** of disk usage and **~15,000 YAML files**.

This resource pack is optional: if storage is tight, you can skip installing it and pass a single custom `.yaml` template to Nuclei via **Pick File**.

## Included Templates
The archive installs organized subfolders under `/usr/share/nuclei-templates`:
- **`http/exposures/`:** Exposed config files, panels, backups, and secret leaks.
- **`http/cves/`:** Targeted CVE detection templates for web services.
- **`http/misconfiguration/`:** Common server, framework, and header misconfigurations.
- **`ssl/`:** TLS/SSL certificate and protocol checks.
- **`network/`:** Non-HTTP TCP/UDP service exposure templates.

## Usage Examples

On low-to-mid-range Android devices (3–4 GB RAM), always point Nuclei's `-t` flag at a **specific subfolder** instead of scanning the entire `/usr/share/nuclei-templates` tree at once:

```sh
# Exposed files and admin panels
nuclei -u https://target.lab -t /usr/share/nuclei-templates/http/exposures -severity medium,high,critical -c 10 -bs 10 -rl 30

# High and critical CVEs only
nuclei -u https://target.lab -t /usr/share/nuclei-templates/http/cves -severity high,critical -tags cve -c 10 -bs 10 -rl 30

# TLS/SSL checks
nuclei -u https://target.lab -t /usr/share/nuclei-templates/ssl -c 10 -bs 10 -rl 30
```
