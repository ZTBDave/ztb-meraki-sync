# ZTB Cisco Meraki Endpoint & Port Sync Automation

Automated Python 3 utility (`ztb_meraki_sync.py`) that queries the **Cisco Meraki Dashboard API v1** across all accessible Meraki Organizations to dynamically harvest required cloud management endpoints (IPv4 CIDRs, FQDNs, and TCP/UDP ports) and synchronize them idempotently into **Zscaler Zero Trust Branch (ZTB)** and/or a **`ztb-objects-bulk` pipe-delimited CSV**.

---

## Key Features

* **Dynamic Multi-Organization Discovery:** Automatically enumerates every Meraki Organization accessible to `MERAKI_API_KEY` (`GET /api/v1/organizations`)—no hardcoded organization IDs required.
* **Service-Area Categorization:** Maps Meraki cloud connectivity rules into deterministic functional categories (`Dashboard-Mgmt`, `Firmware-Upgrades`, `Backup-Connectivity`, `NTP-DNS-Services`, `Systems-Manager`, `Camera-MV`, `Voice-Wireless-Security`, `Support-Tools`, and `General-Services`).
* **2-Tier ZTB Network Group Architecture:**
  * **Tier 1 (Leaf Groups):** Category-specific `-FQDN` and `-IP` network objects holding sanitized leaf values (`Meraki-<Category>-FQDN`, `Meraki-<Category>-IP`).
  * **Tier 2 (Master Umbrella Groups):** `Meraki-Master-FQDN-Group`, `Meraki-Master-IP-Group`, and `Meraki-Master-Group` populated exclusively via ZTB's top-level `member_groups` attribute (zero duplicate leaf entries).
* **Single Consolidated L4 Port Object:** Aggregates all required TCP and UDP destination ports/ranges into `Meraki-Required-Ports` (`l4port`).
* **Full Idempotent State Reconciliation:** Pre-caches existing user-owned ZTB groups (`GET /api/v2/groups`) and updates them in place via `PUT /api/v2/groups/{group_id}?refresh_token=enabled`, handling both **additions** and **removals** cleanly (including automatic HTTP `409 Conflict` cache-refresh fallback and emptying deprecated category groups).
* **Authentication Smoke Test (`--smoke-test`):** Verifies API credentials, TLS/DNS reachability, and read permissions against both Meraki Dashboard API and ZTB Management API without making changes.
* **Non-Destructive Diff Preview (`--dry-run`):** Computes and prints exact `+` additions and `-` removals per ZTB object and previews CSV row counts without writing to disk or sending `POST`/`PUT` requests.
* **`ztb-objects-bulk` CSV Compatibility:** Exports pipe-delimited (`name|type|values`) bulk ingestion files (`ztb_meraki_network_objects.csv`).

---

## ZTB Object Hierarchy

```text
Meraki-Master-Group (network - member_groups only)
├── [FQDN Leaf Subgroups]  (also grouped under Meraki-Master-FQDN-Group)
│   ├── Meraki-Dashboard-Mgmt-FQDN
│   ├── Meraki-Firmware-Upgrades-FQDN
│   ├── Meraki-Backup-Connectivity-FQDN
│   ├── Meraki-NTP-DNS-Services-FQDN
│   └── Meraki-<Category>-FQDN ...
│
└── [IPv4 Leaf Subgroups]  (also grouped under Meraki-Master-IP-Group)
    ├── Meraki-Dashboard-Mgmt-IP
    ├── Meraki-Firmware-Upgrades-IP
    ├── Meraki-Backup-Connectivity-IP
    └── Meraki-<Category>-IP ...

Meraki-Required-Ports (l4port)
├── tcp:80,443,993,7734,7752,...
└── udp:123,7351,...
```

---

## Prerequisites & Installation

* **Python:** Python 3.10+
* **Packages:** `requests` (required), `python-dotenv` (optional, for local `.env` loading)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install requests python-dotenv
```

---

## Environment Variables

All credentials and tenant endpoints are loaded strictly via `os.environ` (or a local `.env` file when `python-dotenv` is installed). No secrets are hardcoded.

| Variable | Required | Default | Description |
|:---|:---|:---|:---|
| `MERAKI_API_KEY` | Yes (All modes) | *None* | Cisco Meraki Dashboard API key (`X-Cisco-Meraki-API-Key`). |
| `ZTB_BASE_URL` | Yes (API & Smoke Test) | *None* | ZTB Management API URL (e.g., `https://<tenant>-api.goairgap.com`). |
| `ZTB_API_KEY` | Yes (API & Smoke Test) | *None* | ZTB REST API key exchanged for a `delegate_token`. |
| `ZTB_UI_ORIGIN` | Optional | Derived from `ZTB_BASE_URL` | Origin/Referer header value (replaces `-api.` with `.`). |
| `MERAKI_BASE_URL` | Optional | `https://api.meraki.com/api/v1` | Override for regional Meraki API base URLs (e.g., Canada/China/Gov). |
| `MERAKI_CSV_FILE` | Optional | `ztb_meraki_network_objects.csv` | Default output path for the pipe-delimited CSV file. |

Example shell configuration:

```bash
export MERAKI_API_KEY="your_meraki_dashboard_api_key"
export ZTB_BASE_URL="https://acme-api.goairgap.com"
export ZTB_API_KEY="your_ztb_api_key"
```

---

## Usage & CLI Options

```bash
usage: ztb_meraki_sync.py [-h] [--csv-only | --api-only] [--dry-run] [--smoke-test] [--csv-file CSV_FILE]
```

### 1. Run Authentication & Connectivity Smoke Test
Confirms both `MERAKI_API_KEY` and `ZTB_API_KEY` authenticate cleanly and have read permissions, then exits with code `0` (or `1` on failure):
```bash
python3 ztb_meraki_sync.py --smoke-test
```

### 2. Run a Dry-Run Diff Preview (Recommended First Run)
Fetches live Meraki endpoints across all accessible organizations, compares them against existing ZTB groups, and prints exact `+` additions and `-` removals without writing files or modifying ZTB:
```bash
python3 ztb_meraki_sync.py --dry-run
```

### 3. Default Execution (Both Pipe-Delimited CSV + ZTB REST API Sync)
```bash
python3 ztb_meraki_sync.py
```

### 4. Generate Pipe-Delimited CSV Only (`ztb-objects-bulk` Mode)
Does not require `ZTB_BASE_URL` or `ZTB_API_KEY`:
```bash
python3 ztb_meraki_sync.py --csv-only --csv-file ztb_meraki_network_objects.csv
```

### 5. Run ZTB REST API Provisioning Only (Skip CSV File)
```bash
python3 ztb_meraki_sync.py --api-only
```

---

## API Endpoints Invoked

| Platform | HTTP Method | Endpoint | Purpose |
|:---|:---|:---|:---|
| Meraki Dashboard API v1 | `GET` | `/api/v1/organizations` | Lists all organizations accessible to `MERAKI_API_KEY`. |
| Meraki Dashboard API v1 | `GET` | `/api/v1/organizations/{organizationId}/cloudConnectivity` *(and `/appliance/firewall/cloudConnectivity`, `/firewall/cloudConnectivity`)* | Retrieves required Meraki cloud connectivity CIDRs, FQDNs, and ports per org (with `Link` pagination). |
| Meraki Dashboard API v1 | `GET` | `/api/v1/organizations/{organizationId}` | Retrieves org-specific regional cloud host metadata (`url` / `cloud.region.host.name`) when granular connectivity rules are unavailable. |
| Zscaler ZTB API | `POST` | `/api/v3/api-key-auth/login` | Exchanges `ZTB_API_KEY` for a Bearer `delegate_token`. |
| Zscaler ZTB API | `GET` | `/api/v2/groups` | Paginates through existing user-owned ZTB `network` and `l4port` objects (`group_owner=user`). |
| Zscaler ZTB API | `POST` | `/api/v2/groups?refresh_token=enabled` | Creates new leaf network groups, master umbrella groups, and the consolidated `l4port` group. |
| Zscaler ZTB API | `PUT` | `/api/v2/groups/{group_id}?refresh_token=enabled` | Updates existing ZTB groups in place to reconcile additions and removals. |

---

## Data Sanitization & Exclusion Rules

To protect ZTB policy integrity and avoid silent match failures, the script enforces strict normalization:
* **Strict IPv4 CIDR Masks:** Bare IPv4 host addresses (e.g., `64.62.142.12`) are normalized to `/32` (`64.62.142.12/32`) because ZTB requires explicit prefix lengths.
* **Excluded Catch-All & Local Ranges:** `"any"`, `0.0.0.0/0` (`prefixlen == 0`), loopback (`127.0.0.0/8`), unspecified (`0.0.0.0`), and IPv6 prefixes are excluded so Meraki informational wildcard entries never create overly permissive `0.0.0.0/0` ZTB firewall objects.
* **ZTB-Compliant Wildcard FQDNs:** Strips URL schemes (`http://`, `https://`), paths, and port suffixes; converts partial leading label wildcards (`*s3.amazonaws.com` -> `*.amazonaws.com`); and discards malformed internal wildcards (`foo.*.meraki.com`).

---

## Troubleshooting

* **`[!] ERROR: Missing required environment variable(s)`:** Ensure `MERAKI_API_KEY`, `ZTB_BASE_URL`, and `ZTB_API_KEY` are exported in your shell or present in `.env`.
* **`[SMOKE TEST FAILED]` on ZTB API:** Verify `ZTB_BASE_URL` uses the `-api` management hostname (e.g., `https://<tenant>-api.goairgap.com`) and that your API key is active.
* **HTTP `429 Too Many Requests` / `403 Forbidden` on Meraki API:** Confirm API access is enabled in **Meraki Dashboard > Organization > Settings > Dashboard API access** for each target organization.
