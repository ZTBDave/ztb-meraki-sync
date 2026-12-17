#!/usr/bin/env python3
"""
Zscaler Zero Trust Branch (ZTB) - Cisco Meraki Endpoint & Port Sync Automation
==============================================================================
Queries the Cisco Meraki Dashboard API v1 across all accessible organizations to
retrieve required outbound firewall endpoints (IPv4 CIDRs, FQDNs, and L4 Ports)
for Meraki cloud management and device services.

Key Capabilities:
1. Dynamic Multi-Org Discovery: Iterates across all Meraki Organizations accessible
   to MERAKI_API_KEY and categorizes endpoints into deterministic service areas.
2. Authentication Smoke Test (`--smoke-test`): Verifies Meraki Dashboard API key
   access and ZTB API authentication + `/api/v2/groups` read permissions without
   modifying any files or ZTB configuration.
3. Dry-Run Diff Preview (`--dry-run`): Computes and prints exact additions (+) and
   removals (-) for every ZTB leaf group, master umbrella group, and L4 port object,
   plus previews CSV row counts without writing to disk or invoking POST/PUT calls.
4. Pipe-Delimited CSV Export (`--csv-only` or default): Generates `ztb-objects-bulk`
   compatible pipe-delimited CSV (`ztb_meraki_network_objects.csv`).
5. Idempotent 2-Tier ZTB REST API Sync (`--api-only` or default):
   - Tier 1 (Leaf Groups): Category `-FQDN` and `-IP` network objects updated in place.
   - Tier 2 (Master Umbrella Groups): `Meraki-Master-FQDN-Group`, `Meraki-Master-IP-Group`,
     and `Meraki-Master-Group` referencing ONLY child `member_groups`.
   - Consolidated L4 Port Object: `Meraki-Required-Ports` (`l4port`).
"""

import os
import re
import sys
import csv
import argparse
import ipaddress
import requests

# Optional .env support if python-dotenv is installed
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# ==============================================================================
# CONFIGURATION & CONSTANTS
# ==============================================================================
MERAKI_BASE_URL = os.environ.get("MERAKI_BASE_URL", "https://api.meraki.com/api/v1").rstrip("/")
CSV_FILENAME = os.environ.get("MERAKI_CSV_FILE", "ztb_meraki_network_objects.csv")

MASTER_FQDN_GROUP_NAME = "Meraki-Master-FQDN-Group"
MASTER_IP_GROUP_NAME = "Meraki-Master-IP-Group"
MASTER_UMBRELLA_GROUP_NAME = "Meraki-Master-Group"
MASTER_PORT_GROUP_NAME = "Meraki-Required-Ports"

# Deterministic mapping of Meraki firewall rule descriptions to clean ZTB group categories
CATEGORY_DEFINITIONS = {
    "Dashboard-Mgmt": [
        "dashboard", "cloud", "config", "check-in", "checkin", "management",
        "tunnel", "registry", "telemetry", "analytics", "licensing",
    ],
    "Firmware-Upgrades": [
        "firmware", "upgrade", "update", "image", "download",
    ],
    "Backup-Connectivity": [
        "backup",
    ],
    "NTP-DNS-Services": [
        "ntp", "time", "dns",
    ],
    "Systems-Manager": [
        "systems manager", "sm ", "mdm", "enroll", "apple", "apns", "google",
    ],
    "Camera-MV": [
        "camera", "mv ", "video", "stream", "webrtc", "mqtt",
    ],
    "Voice-Wireless-Security": [
        "splash", "captive", "radius", "umbrella", "amp", "threat", "talos", "sip", "voice",
    ],
    "Support-Tools": [
        "support", "diagnostic", "syslog", "snmp", "ping", "throughput", "speedtest",
    ],
}

# Authoritative baseline fallback rules per Cisco Meraki "Upstream Firewall Rules for Cloud Connectivity"
# Used ONLY if an organization's API endpoint does not return granular rules.
DEFAULT_MERAKI_BASELINE_RULES = [
    {
        "category": "Dashboard-Mgmt",
        "ips": ["209.206.48.0/20", "216.157.128.0/20", "158.115.128.0/19"],
        "fqdns": ["*.meraki.com", "*.meraki.net", "*.meraki.ca", "*.meraki.cn"],
        "protocol": "udp",
        "ports": ["7351"],
    },
    {
        "category": "Dashboard-Mgmt",
        "ips": ["209.206.48.0/20", "216.157.128.0/20", "158.115.128.0/19"],
        "fqdns": ["*.meraki.com"],
        "protocol": "tcp",
        "ports": ["443"],
    },
    {
        "category": "Backup-Connectivity",
        "ips": ["209.206.48.0/20", "216.157.128.0/20", "158.115.128.0/19"],
        "fqdns": ["*.meraki.com"],
        "protocol": "tcp",
        "ports": ["7734", "7752"],
    },
    {
        "category": "Firmware-Upgrades",
        "ips": ["209.206.48.0/20", "216.157.128.0/20", "158.115.128.0/19"],
        "fqdns": ["*.meraki.com"],
        "protocol": "tcp",
        "ports": ["80", "443", "993"],
    },
    {
        "category": "NTP-DNS-Services",
        "ips": [],
        "fqdns": ["*.pool.ntp.org"],
        "protocol": "udp",
        "ports": ["123"],
    },
]


# ==============================================================================
# 1. CLI & ENVIRONMENT VALIDATION
# ==============================================================================
def parse_cli_args() -> argparse.Namespace:
    """Parses command-line execution flags (--csv-only, --api-only, --dry-run, --smoke-test)."""
    parser = argparse.ArgumentParser(
        description=(
            "Query Cisco Meraki Dashboard API across all accessible organizations "
            "and synchronize required network (FQDN/IPv4) and L4 port objects to "
            "Zscaler Zero Trust Branch (ZTB) and/or pipe-delimited CSV."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--csv-only",
        action="store_true",
        help="Generate ONLY the pipe-delimited CSV file (skip ZTB REST API provisioning).",
    )
    mode_group.add_argument(
        "--api-only",
        action="store_true",
        help="Run ONLY ZTB REST API provisioning (skip CSV file generation).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Preview all CSV exports and ZTB group additions/removals without writing "
            "files or executing POST/PUT mutations against ZTB."
        ),
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help=(
            "Verify authentication and read connectivity to both the Meraki Dashboard API "
            "and the ZTB Management API, then exit cleanly."
        ),
    )
    parser.add_argument(
        "--csv-file",
        default=CSV_FILENAME,
        help=f"Output filename for pipe-delimited CSV export (default: {CSV_FILENAME}).",
    )
    return parser.parse_args()


def load_and_validate_env(require_ztb: bool) -> dict:
    """Loads required credentials from os.environ and fails gracefully if missing."""
    missing = []

    meraki_api_key = os.environ.get("MERAKI_API_KEY")
    if not meraki_api_key:
        missing.append(
            "MERAKI_API_KEY (e.g., export MERAKI_API_KEY='<your_meraki_dashboard_api_key>')"
        )

    ztb_base_url = os.environ.get("ZTB_BASE_URL", "").rstrip("/")
    ztb_api_key = os.environ.get("ZTB_API_KEY", "")
    ztb_ui_origin = os.environ.get(
        "ZTB_UI_ORIGIN", ztb_base_url.replace("-api.", ".") if ztb_base_url else ""
    )

    if require_ztb:
        if not ztb_base_url:
            missing.append(
                "ZTB_BASE_URL   (e.g., export ZTB_BASE_URL='https://<tenant>-api.goairgap.com')"
            )
        if not ztb_api_key:
            missing.append(
                "ZTB_API_KEY    (e.g., export ZTB_API_KEY='<your_ztb_api_key>')"
            )

    if missing:
        sys.stderr.write("\n[!] ERROR: Missing required environment variable(s):\n")
        for item in missing:
            sys.stderr.write(f"    - {item}\n")
        sys.stderr.write("\n")
        sys.exit(1)

    return {
        "meraki_api_key": meraki_api_key,
        "meraki_base_url": MERAKI_BASE_URL,
        "ztb_base_url": ztb_base_url,
        "ztb_api_key": ztb_api_key,
        "ztb_ui_origin": ztb_ui_origin,
    }


# ==============================================================================
# 2. PARSING, SANITIZATION & CATEGORIZATION HELPERS
# ==============================================================================
def normalize_ipv4_cidr(ip_str: str) -> str | None:
    """
    Validates IPv4 network or host string and enforces CIDR notation (/32 for hosts).
    Crucial for ZTB: API stores raw strings; missing prefix length causes match failure.
    """
    cleaned = ip_str.strip()
    if not cleaned or cleaned.lower() == "any":
        return None
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            if net.prefixlen == 0 or net.is_loopback or net.is_unspecified:
                return None
            return f"{net.network_address}/{net.prefixlen}"
    except ValueError:
        pass
    return None


def normalize_fqdn(raw: str) -> str | None:
    """
    Normalizes URLs/FQDNs to comply with ZTB FQDN validation rules:
    - Strips schemes (http/https), paths, and port suffixes.
    - Replaces patterns like '*xxx.yyy.zzz' with '*.yyy.zzz'.
    - Discards IP literals, internal wildcards, or malformed strings.
    """
    cleaned = raw.strip().lower()
    if not cleaned or cleaned == "any":
        return None

    if cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("https://"):
        cleaned = cleaned[8:]
    cleaned = cleaned.split("/")[0].split(":")[0].strip()

    if not cleaned or "." not in cleaned:
        return None

    # Ensure it is not an IPv4/IPv6 literal
    if normalize_ipv4_cidr(cleaned) is not None:
        return None
    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass

    # Replace *xxx.yyy.zzz with *.yyy.zzz
    if cleaned.startswith("*") and not cleaned.startswith("*."):
        cleaned = re.sub(r"^\*[^.]+\.", "*.", cleaned)

    # Discard internal wildcards or multiple wildcards
    if cleaned.count("*") > 1 or ("*" in cleaned and not cleaned.startswith("*.")):
        return None

    # Validate standard domain label characters
    check_domain = cleaned[2:] if cleaned.startswith("*.") else cleaned
    if not re.match(r"^[a-z0-9.-]+$", check_domain):
        return None

    return cleaned


def normalize_ports(raw_port) -> list[str]:
    """
    Normalizes Meraki destination port expressions (e.g., '80, 443', '7351', '8000-8010')
    into clean individual port/range tokens suitable for ZTB l4port objects.
    """
    if raw_port is None:
        return []
    text = str(raw_port).strip().lower()
    if not text or text == "any":
        return []

    valid_ports = []
    for token in re.split(r"[,;\s]+", text):
        token = token.strip()
        if not token or token == "any":
            continue
        if re.match(r"^\d{1,5}(-\d{1,5})?$", token):
            valid_ports.append(token)
    return valid_ports


def map_description_to_category(text: str) -> str:
    """Maps a Meraki cloud connectivity rule comment/service description to a ZTB category."""
    lowered = (text or "").lower()
    for category, keywords in CATEGORY_DEFINITIONS.items():
        if any(kw in lowered for kw in keywords):
            return category
    return "General-Services"


def port_sort_key(port_token: str) -> tuple[int, int]:
    """Numeric sort helper for port numbers and ranges."""
    parts = port_token.split("-")
    start = int(parts[0])
    end = int(parts[1]) if len(parts) > 1 else start
    return (start, end)


# ==============================================================================
# 3. MERAKI DASHBOARD API v1 CLIENT
# ==============================================================================
class MerakiClient:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({
            "X-Cisco-Meraki-API-Key": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

    def get_organizations(self) -> list[dict]:
        """Retrieves all Meraki organizations accessible to MERAKI_API_KEY."""
        url = f"{self.base_url}/organizations"
        print(f"[*] Discovering accessible Meraki Organizations via {url}...")
        try:
            resp = self.session.get(url, timeout=25)
            if resp.status_code >= 400:
                print(f"[!] Meraki API Error ({resp.status_code}): {resp.text}")
            resp.raise_for_status()
            orgs = resp.json()
            if not isinstance(orgs, list):
                raise ValueError(f"Unexpected organizations response format: {orgs}")
            print(f"[+] Found {len(orgs)} accessible Meraki Organization(s).")
            return orgs
        except requests.exceptions.RequestException as exc:
            sys.exit(f"[!] Failed to query Meraki Organizations: {exc}")

    def fetch_org_cloud_connectivity_rules(self, org_id: str, org_name: str) -> list[dict]:
        """
        Queries Meraki Organization required cloud connectivity / outbound firewall endpoints.
        Supports pagination (`Link` header) if returned by Meraki Dashboard API v1.
        """
        candidate_paths = [
            f"/organizations/{org_id}/cloudConnectivity",
            f"/organizations/{org_id}/appliance/firewall/cloudConnectivity",
            f"/organizations/{org_id}/firewall/cloudConnectivity",
        ]

        for rel_path in candidate_paths:
            url = f"{self.base_url}{rel_path}"
            collected_rules = []
            try:
                next_url = url
                while next_url:
                    resp = self.session.get(next_url, timeout=25)
                    if resp.status_code == 200:
                        payload = resp.json()
                        batch = (
                            payload
                            if isinstance(payload, list)
                            else payload.get("rules")
                            or payload.get("endpoints")
                            or payload.get("items")
                            or []
                        )
                        collected_rules.extend(batch)
                        next_link = resp.links.get("next", {}).get("url")
                        next_url = next_link if next_link and next_link != next_url else None
                    elif resp.status_code in (401, 403):
                        print(
                            f"    [!] Org '{org_name}' ({org_id}): Access denied ({resp.status_code}) on {rel_path}."
                        )
                        next_url = None
                        break
                    else:
                        next_url = None

                if collected_rules:
                    print(
                        f"    [+] Org '{org_name}' ({org_id}): Retrieved {len(collected_rules)} "
                        f"endpoint rule(s) from {rel_path}."
                    )
                    return collected_rules
            except requests.exceptions.RequestException as exc:
                print(f"    [!] Warning querying {url} for '{org_name}': {exc}")

        # Secondary check: Organization regional / cloud host URL metadata + authoritative baseline
        org_detail_rules = []
        try:
            org_resp = self.session.get(f"{self.base_url}/organizations/{org_id}", timeout=20)
            if org_resp.status_code == 200:
                org_data = org_resp.json()
                org_url = org_data.get("url", "")
                host_fqdn = normalize_fqdn(org_url)
                if host_fqdn:
                    org_detail_rules.append({
                        "category": "Dashboard-Mgmt",
                        "fqdns": [host_fqdn],
                        "protocol": "tcp",
                        "ports": ["443"],
                    })
                cloud_region = org_data.get("cloud", {}).get("region", {}).get("host", {}).get("name", "")
                region_fqdn = normalize_fqdn(cloud_region)
                if region_fqdn:
                    org_detail_rules.append({
                        "category": "Dashboard-Mgmt",
                        "fqdns": [region_fqdn],
                        "protocol": "tcp",
                        "ports": ["443"],
                    })
        except requests.exceptions.RequestException:
            pass

        print(
            f"    [*] Org '{org_name}' ({org_id}): Combining organization regional host metadata "
            "with Meraki authoritative cloud connectivity baseline."
        )
        return org_detail_rules + DEFAULT_MERAKI_BASELINE_RULES


def collect_and_categorize_meraki_endpoints(meraki: MerakiClient) -> dict:
    """
    Iterates across all accessible Meraki organizations, extracts all IPv4 CIDRs,
    FQDNs, and TCP/UDP ports, and organizes them into functional categories.
    """
    all_categories = list(CATEGORY_DEFINITIONS.keys()) + ["General-Services"]
    categorized = {cat: {"ips": set(), "fqdns": set()} for cat in all_categories}
    tcp_ports = set()
    udp_ports = set()

    orgs = meraki.get_organizations()
    if not orgs:
        sys.exit("[!] No Meraki organizations accessible with the provided MERAKI_API_KEY.")

    for org in orgs:
        org_id = str(org.get("id", "")).strip()
        org_name = org.get("name", "Unknown-Org")
        if not org_id:
            continue

        rules = meraki.fetch_org_cloud_connectivity_rules(org_id, org_name)
        for rule in rules:
            if "category" in rule and rule["category"] in categorized:
                category = rule["category"]
            else:
                desc = (
                    rule.get("description")
                    or rule.get("comment")
                    or rule.get("service")
                    or rule.get("application")
                    or rule.get("usage")
                    or ""
                )
                category = map_description_to_category(desc)

            # Extract destination tokens from Meraki rule fields
            raw_targets = []
            for key in (
                "destCidr", "cidr", "ip", "ips", "ipv4",
                "fqdn", "fqdns", "domain", "domains", "url", "urls", "destination",
            ):
                val = rule.get(key)
                if isinstance(val, list):
                    for item in val:
                        raw_targets.extend(re.split(r"[,;\s]+", str(item)))
                elif isinstance(val, str):
                    raw_targets.extend(re.split(r"[,;\s]+", val))

            for target in raw_targets:
                target = target.strip()
                if not target:
                    continue
                cidr = normalize_ipv4_cidr(target)
                if cidr:
                    categorized[category]["ips"].add(cidr)
                    continue
                fqdn = normalize_fqdn(target)
                if fqdn:
                    categorized[category]["fqdns"].add(fqdn)

            # Extract protocol and destination ports
            proto_raw = str(rule.get("protocol") or rule.get("ipProtocol") or "").strip().lower()
            ports_raw = rule.get("destPort") or rule.get("port") or rule.get("ports")

            extracted_ports = []
            if isinstance(ports_raw, list):
                for p in ports_raw:
                    if isinstance(p, dict):
                        sub_proto = str(p.get("protocol", proto_raw)).lower()
                        sub_ports = normalize_ports(p.get("port") or p.get("range"))
                        if "tcp" in sub_proto:
                            tcp_ports.update(sub_ports)
                        if "udp" in sub_proto:
                            udp_ports.update(sub_ports)
                    else:
                        extracted_ports.extend(normalize_ports(p))
            else:
                extracted_ports.extend(normalize_ports(ports_raw))

            if extracted_ports:
                if proto_raw in ("tcp", "6"):
                    tcp_ports.update(extracted_ports)
                elif proto_raw in ("udp", "17"):
                    udp_ports.update(extracted_ports)
                elif proto_raw in ("any", "tcp/udp", "both", ""):
                    tcp_ports.update(extracted_ports)
                    udp_ports.update(extracted_ports)

    summary_categories = {}
    print("\n[*] Consolidated Meraki Endpoint Summary Across All Organizations:")
    for cat in all_categories:
        sorted_ips = sorted(categorized[cat]["ips"], key=lambda c: ipaddress.IPv4Network(c))
        sorted_fqdns = sorted(categorized[cat]["fqdns"])
        summary_categories[cat] = {
            "ips": sorted_ips,
            "fqdns": sorted_fqdns,
        }
        if sorted_ips or sorted_fqdns:
            print(f"    - Meraki-{cat}: {len(sorted_fqdns)} FQDNs, {len(sorted_ips)} IPv4 CIDRs")

    sorted_tcp = sorted(tcp_ports, key=port_sort_key)
    sorted_udp = sorted(udp_ports, key=port_sort_key)
    print(f"    - Consolidated L4 Ports: TCP [{', '.join(sorted_tcp)}] | UDP [{', '.join(sorted_udp)}]")

    return {
        "categories": summary_categories,
        "tcp_ports": sorted_tcp,
        "udp_ports": sorted_udp,
    }


# ==============================================================================
# 4. PIPE-DELIMITED CSV EXPORT (ztb-objects-bulk COMPATIBLE)
# ==============================================================================
def export_pipe_delimited_csv(filename: str, meraki_data: dict, dry_run: bool = False):
    """
    Exports Meraki category network objects and consolidated port object using the
    pipe (|) delimiter required by ZTB CSV ingestion / ztb-objects-bulk.
    Format: name|type|values
    """
    rows_to_write = []

    for cat, entries in meraki_data["categories"].items():
        if entries["fqdns"]:
            rows_to_write.append({
                "name": f"Meraki-{cat}-FQDN",
                "type": "network",
                "values": entries["fqdns"],
            })
        if entries["ips"]:
            rows_to_write.append({
                "name": f"Meraki-{cat}-IP",
                "type": "network",
                "values": entries["ips"],
            })

    port_entries = []
    if meraki_data["tcp_ports"]:
        port_entries.append(f"tcp:{','.join(meraki_data['tcp_ports'])}")
    if meraki_data["udp_ports"]:
        port_entries.append(f"udp:{','.join(meraki_data['udp_ports'])}")
    if port_entries:
        rows_to_write.append({
            "name": MASTER_PORT_GROUP_NAME,
            "type": "l4port",
            "values": port_entries,
        })

    if dry_run:
        print(f"\n[DRY-RUN] Would write {len(rows_to_write)} pipe-delimited row(s) to '{filename}':")
        for obj in rows_to_write:
            print(f"    - {obj['name']} ({obj['type']}): {len(obj['values'])} value(s)")
        return

    print(f"\n[*] Exporting pipe-delimited bulk object CSV to '{filename}'...")
    try:
        with open(filename, mode="w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file, delimiter="|")
            writer.writerow(["name", "type", "values"])
            for obj in rows_to_write:
                writer.writerow([obj["name"], obj["type"], ",".join(obj["values"])])
        print(f"[+] Successfully wrote {len(rows_to_write)} object row(s) to '{filename}'.")
    except OSError as exc:
        sys.exit(f"[!] Failed to write CSV file '{filename}': {exc}")


# ==============================================================================
# 5. ZTB REST API CLIENT (IDEMPOTENT STATE RECONCILIATION & DRY-RUN DIFFS)
# ==============================================================================
class ZTBClient:
    def __init__(self, api_base: str, api_key: str, ui_origin: str):
        self.api_base = api_base
        self.api_key = api_key
        self.ui_origin = ui_origin
        self.session = requests.Session()
        self.group_cache = {}  # {(group_type, name): group_dict}

    def authenticate(self):
        """Exchanges ZTB_API_KEY for a Bearer delegate_token and configures session headers."""
        auth_url = f"{self.api_base}/api/v3/api-key-auth/login"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Origin": self.ui_origin,
            "Referer": f"{self.ui_origin}/",
            "X-Requested-With": "XMLHttpRequest",
        }
        try:
            resp = self.session.post(auth_url, json={"api_key": self.api_key}, headers=headers, timeout=15)
            if resp.status_code >= 400:
                print(f"[!] ZTB Auth Failed ({resp.status_code}): {resp.text}")
            resp.raise_for_status()
        except requests.exceptions.RequestException as exc:
            sys.exit(f"\n[!] ZTB Authentication Error connecting to '{self.api_base}': {exc}\n")

        data = resp.json()
        token = data.get("result", {}).get("delegate_token") or data.get("delegate_token")
        if not token:
            sys.exit(f"[!] Missing delegate_token in ZTB authentication response: {data}")

        self.session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "Origin": self.ui_origin,
            "Referer": f"{self.ui_origin}/",
            "X-Requested-With": "XMLHttpRequest",
        })
        print("\n[+] Authenticated to ZTB Management API.")

    def load_all_existing_groups(self) -> int:
        """
        Preloads all user-owned groups across pages into memory cache so updates
        overwrite existing group_ids (reconciling both additions and removals cleanly).
        Returns the number of unique group_ids discovered.
        """
        self.group_cache.clear()
        get_url = f"{self.api_base}/api/v2/groups"
        page = 0
        size = 500
        unique_ids = set()

        try:
            while True:
                params = {"group_owner": "user", "size": size, "page": page}
                resp = self.session.get(get_url, params=params, timeout=25)
                resp.raise_for_status()
                body = resp.json()
                groups_list = body.get("result", body if isinstance(body, list) else [])
                if not groups_list:
                    break

                for g in groups_list:
                    g_type = g.get("type", "network")
                    gid = g.get("group_id")
                    if gid is not None:
                        unique_ids.add(gid)
                    for key_name in (g.get("name"), g.get("display_name")):
                        if key_name and gid is not None:
                            self.group_cache[(g_type, key_name)] = g

                if len(groups_list) < size:
                    break
                page += 1

            print(f"[*] Pre-loaded {len(unique_ids)} existing user group(s) from ZTB.")
            return len(unique_ids)
        except requests.exceptions.RequestException as exc:
            print(f"[!] Warning: Could not pre-cache existing ZTB groups ({exc}).")
            return 0

    def get_cached_group(self, name: str, group_type: str) -> dict | None:
        return self.group_cache.get((group_type, name))

    @staticmethod
    def _extract_comparable_state(
        group_dict: dict | None,
        group_type: str,
        is_umbrella: bool,
    ) -> set[str]:
        """Extracts current entries from an existing ZTB group object for dry-run diffing."""
        if not group_dict:
            return set()

        if is_umbrella:
            raw_mg = group_dict.get("member_groups") or ""
            if isinstance(raw_mg, list):
                return {str(x).strip() for x in raw_mg if str(x).strip()}
            return {x.strip() for x in str(raw_mg).split(",") if x.strip()}

        attrs = group_dict.get("member_attributes") or {}
        if group_type == "l4port":
            return set(attrs.get("port_group") or [])

        items = set()
        for key in ("ip_prefix", "fqdn"):
            for val in attrs.get(key) or []:
                items.add(str(val).strip())
        return items

    def _print_dry_run_diff(
        self,
        name: str,
        group_type: str,
        existing: dict | None,
        member_attributes: dict,
        member_groups: str | None,
    ):
        """Computes and prints exact additions and removals for --dry-run mode."""
        is_umbrella = member_groups is not None
        desired_state = self._extract_comparable_state(
            {"member_attributes": member_attributes, "member_groups": member_groups},
            group_type=group_type,
            is_umbrella=is_umbrella,
        )

        if not existing:
            print(f"[DRY-RUN] WOULD CREATE {group_type} '{name}' with {len(desired_state)} member(s):")
            for item in sorted(desired_state):
                print(f"    + {item}")
            return

        existing_id = existing.get("group_id")
        current_state = self._extract_comparable_state(
            existing, group_type=group_type, is_umbrella=is_umbrella
        )
        added = sorted(desired_state - current_state)
        removed = sorted(current_state - desired_state)

        if not added and not removed:
            print(
                f"[DRY-RUN] NO CHANGE for {group_type} '{name}' (ID: {existing_id}) "
                f"[{len(current_state)} member(s) in sync]."
            )
        else:
            print(
                f"[DRY-RUN] WOULD UPDATE {group_type} '{name}' (ID: {existing_id}) "
                f"[+{len(added)} added, -{len(removed)} removed]:"
            )
            for item in added:
                print(f"    + {item}")
            for item in removed:
                print(f"    - {item}")

    def upsert_group(
        self,
        name: str,
        group_type: str,
        member_attributes: dict,
        member_groups: str | None = None,
        dry_run: bool = False,
    ) -> int | str:
        """
        Idempotently creates or updates a ZTB group ('network' or 'l4port').
        - In dry_run mode, prints exact state diffs (+ additions / - removals) without mutating ZTB.
        - In live mode, replaces member_attributes and member_groups via PUT /api/v2/groups/{group_id}
          or creates via POST with 409 Conflict cache-refresh recovery.
        """
        existing = self.get_cached_group(name, group_type)
        existing_id = existing.get("group_id") if existing else None

        if dry_run:
            self._print_dry_run_diff(name, group_type, existing, member_attributes, member_groups)
            return existing_id if existing_id is not None else "DRY-RUN-NEW"

        payload = {
            "name": name,
            "display_name": name,
            "type": group_type,
            "autonomous": False,
            "hidden": False,
            "owner": "user",
            "member_attributes": member_attributes,
        }
        if member_groups is not None:
            payload["member_groups"] = member_groups

        # 1. Update existing group in place (reconciles additions & removals)
        if existing_id is not None:
            print(f"[*] Updating existing {group_type} group '{name}' (ID: {existing_id})...")
            put_url = f"{self.api_base}/api/v2/groups/{existing_id}?refresh_token=enabled"
            try:
                r = self.session.put(put_url, json=payload, timeout=30)
                if r.status_code >= 400:
                    print(f"[!] PUT error ({r.status_code}) for '{name}': {r.text}")
                r.raise_for_status()
                self.group_cache[(group_type, name)] = {**payload, "group_id": existing_id}
                print(f"[+] Reconciled '{name}' (ID: {existing_id}).")
                return existing_id
            except requests.exceptions.RequestException as exc:
                sys.exit(f"[!] Failed updating existing group '{name}' (ID: {existing_id}): {exc}")

        # 2. Create new group if not found in cache
        print(f"[*] Creating new {group_type} group '{name}'...")
        post_url = f"{self.api_base}/api/v2/groups?refresh_token=enabled"
        try:
            r = self.session.post(post_url, json=payload, timeout=30)

            # 3. 409 Conflict fallback: refresh group cache and execute PUT
            if r.status_code == 409:
                print(f"[*] 409 Conflict on '{name}'; refreshing ZTB group cache and updating...")
                self.load_all_existing_groups()
                refreshed = self.get_cached_group(name, group_type)
                if refreshed and refreshed.get("group_id") is not None:
                    rid = refreshed["group_id"]
                    put_url = f"{self.api_base}/api/v2/groups/{rid}?refresh_token=enabled"
                    put_resp = self.session.put(put_url, json=payload, timeout=30)
                    put_resp.raise_for_status()
                    print(f"[+] Reconciled '{name}' (ID: {rid}).")
                    return rid
                sys.exit(f"[!] 409 Conflict received for '{name}', but group could not be resolved.")

            if r.status_code >= 400:
                print(f"[!] POST error ({r.status_code}) for '{name}': {r.text}")
            r.raise_for_status()

            res_data = r.json().get("result", r.json())
            new_id = res_data.get("group_id")
            self.group_cache[(group_type, name)] = {**payload, "group_id": new_id}
            print(f"[+] Created '{name}' (ID: {new_id}).")
            return new_id
        except requests.exceptions.RequestException as exc:
            sys.exit(f"[!] Failed provisioning group '{name}': {exc}")


# ==============================================================================
# 6. SMOKE TEST & ZTB SYNCHRONIZATION WORKFLOWS
# ==============================================================================
def run_smoke_test(env: dict, test_ztb: bool = True):
    """
    Validates authentication and read access against both the Meraki Dashboard API
    and the ZTB Management API (unless --csv-only is combined with --smoke-test).
    Exits with status code 0 if all checks pass, or non-zero on failure.
    """
    print("\n[*] Running Connectivity & Authentication Smoke Tests...")
    failures = []

    # 1. Meraki Dashboard API Smoke Test
    print(f"  [1/2] Testing Cisco Meraki Dashboard API ({env['meraki_base_url']}/organizations)...")
    try:
        meraki_session = requests.Session()
        meraki_session.headers.update({
            "X-Cisco-Meraki-API-Key": env["meraki_api_key"],
            "Accept": "application/json",
        })
        m_resp = meraki_session.get(f"{env['meraki_base_url']}/organizations", timeout=20)
        m_resp.raise_for_status()
        orgs = m_resp.json()
        if not isinstance(orgs, list):
            raise ValueError(f"Unexpected JSON payload: {orgs}")
        org_preview = ", ".join(f"{o.get('name')} ({o.get('id')})" for o in orgs[:5])
        if len(orgs) > 5:
            org_preview += f", ... (+{len(orgs) - 5} more)"
        print(f"        [PASS] Meraki Auth OK - {len(orgs)} organization(s) accessible: {org_preview or 'None'}")
    except Exception as exc:
        print(f"        [FAIL] Meraki Dashboard API authentication/connectivity failed: {exc}")
        failures.append("Meraki Dashboard API")

    # 2. ZTB Management API Smoke Test
    if test_ztb:
        print(f"  [2/2] Testing Zscaler Zero Trust Branch API ({env['ztb_base_url']})...")
        try:
            auth_url = f"{env['ztb_base_url']}/api/v3/api-key-auth/login"
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/plain, */*",
                "Origin": env["ztb_ui_origin"],
                "Referer": f"{env['ztb_ui_origin']}/",
                "X-Requested-With": "XMLHttpRequest",
            }
            ztb_session = requests.Session()
            z_resp = ztb_session.post(auth_url, json={"api_key": env["ztb_api_key"]}, headers=headers, timeout=15)
            z_resp.raise_for_status()
            token = (
                z_resp.json().get("result", {}).get("delegate_token")
                or z_resp.json().get("delegate_token")
            )
            if not token:
                raise RuntimeError("Login succeeded (HTTP 200), but no delegate_token was returned.")

            # Verify Bearer token read access against /api/v2/groups
            ztb_session.headers.update({**headers, "Authorization": f"Bearer {token}"})
            g_resp = ztb_session.get(
                f"{env['ztb_base_url']}/api/v2/groups",
                params={"group_owner": "user", "size": 1, "page": 0},
                timeout=15,
            )
            g_resp.raise_for_status()
            print("        [PASS] ZTB Auth OK - delegate_token issued and /api/v2/groups read verified.")
        except Exception as exc:
            print(f"        [FAIL] ZTB Management API authentication/connectivity failed: {exc}")
            failures.append("Zscaler Zero Trust Branch API")
    else:
        print("  [2/2] Skipping ZTB API check (--csv-only specified).")

    if failures:
        sys.stderr.write(f"\n[SMOKE TEST FAILED] Check credentials/network for: {', '.join(failures)}\n")
        sys.exit(1)

    print("\n[SMOKE TEST PASSED] All required API authentications and permissions verified.")


def sync_to_ztb(env: dict, meraki_data: dict, dry_run: bool = False):
    """
    Executes 2-tier ZTB network group synchronization + single consolidated L4 port object.
    Also clears out previously created Meraki category groups whose entries became empty,
    ensuring stale FQDNs/IPv4s are completely removed across runs.
    """
    ztb = ZTBClient(env["ztb_base_url"], env["ztb_api_key"], env["ztb_ui_origin"])
    ztb.authenticate()
    ztb.load_all_existing_groups()

    active_fqdn_children = []
    active_ip_children = []

    mode_banner = "[DRY-RUN] Previewing" if dry_run else "[*] Provisioning"
    print(f"\n{mode_banner} Tier-1 Meraki Category Leaf Groups...")
    for cat, entries in meraki_data["categories"].items():
        fqdns = entries["fqdns"]
        ips = entries["ips"]

        fqdn_group_name = f"Meraki-{cat}-FQDN"
        if fqdns:
            ztb.upsert_group(
                name=fqdn_group_name,
                group_type="network",
                member_attributes={
                    "ip_prefix": [],
                    "ip_prefix_local": [],
                    "fqdn": fqdns,
                    "fqdn_local": fqdns,
                },
                dry_run=dry_run,
            )
            active_fqdn_children.append(fqdn_group_name)
        elif ztb.get_cached_group(fqdn_group_name, "network"):
            # Category previously existed in ZTB but now has 0 FQDNs -> clear stale entries
            ztb.upsert_group(
                name=fqdn_group_name,
                group_type="network",
                member_attributes={
                    "ip_prefix": [],
                    "ip_prefix_local": [],
                    "fqdn": [],
                    "fqdn_local": [],
                },
                dry_run=dry_run,
            )

        ip_group_name = f"Meraki-{cat}-IP"
        if ips:
            ztb.upsert_group(
                name=ip_group_name,
                group_type="network",
                member_attributes={
                    "ip_prefix": ips,
                    "ip_prefix_local": ips,
                    "fqdn": [],
                    "fqdn_local": [],
                },
                dry_run=dry_run,
            )
            active_ip_children.append(ip_group_name)
        elif ztb.get_cached_group(ip_group_name, "network"):
            # Category previously existed in ZTB but now has 0 IPs -> clear stale entries
            ztb.upsert_group(
                name=ip_group_name,
                group_type="network",
                member_attributes={
                    "ip_prefix": [],
                    "ip_prefix_local": [],
                    "fqdn": [],
                    "fqdn_local": [],
                },
                dry_run=dry_run,
            )

    # Tier 2: Master Umbrella Groups (referencing ONLY Tier-1 child leaf groups)
    print(f"\n{mode_banner} Tier-2 Meraki Master Umbrella Groups (Subgroups Only)...")
    fqdn_members_csv = ",".join(active_fqdn_children)
    master_fqdn_id = ztb.upsert_group(
        name=MASTER_FQDN_GROUP_NAME,
        group_type="network",
        member_groups=fqdn_members_csv,
        member_attributes={
            "ip_prefix": [],
            "ip_prefix_local": [],
            "fqdn": [],
            "fqdn_local": [],
        },
        dry_run=dry_run,
    )

    ip_members_csv = ",".join(active_ip_children)
    master_ip_id = ztb.upsert_group(
        name=MASTER_IP_GROUP_NAME,
        group_type="network",
        member_groups=ip_members_csv,
        member_attributes={
            "ip_prefix": [],
            "ip_prefix_local": [],
            "fqdn": [],
            "fqdn_local": [],
        },
        dry_run=dry_run,
    )

    # Combined 2-Tier Master Umbrella Group containing all active FQDN and IP leaf groups
    all_leaf_members_csv = ",".join(active_fqdn_children + active_ip_children)
    master_all_id = ztb.upsert_group(
        name=MASTER_UMBRELLA_GROUP_NAME,
        group_type="network",
        member_groups=all_leaf_members_csv,
        member_attributes={
            "ip_prefix": [],
            "ip_prefix_local": [],
            "fqdn": [],
            "fqdn_local": [],
        },
        dry_run=dry_run,
    )

    # Single Consolidated L4 Port Object
    print(f"\n{mode_banner} Consolidated Meraki L4 Port Object...")
    port_entries = []
    if meraki_data["tcp_ports"]:
        port_entries.append(f"tcp:{','.join(meraki_data['tcp_ports'])}")
    if meraki_data["udp_ports"]:
        port_entries.append(f"udp:{','.join(meraki_data['udp_ports'])}")

    port_group_id = ztb.upsert_group(
        name=MASTER_PORT_GROUP_NAME,
        group_type="l4port",
        member_attributes={"port_group": port_entries},
        dry_run=dry_run,
    )

    summary_label = "[DRY-RUN SUMMARY]" if dry_run else "[+] ZTB Meraki Synchronization Summary:"
    print(f"\n{summary_label}")
    print(f"    - FQDN Leaf Groups ({len(active_fqdn_children)}): {', '.join(active_fqdn_children) or 'None'}")
    print(f"    - IPv4 Leaf Groups ({len(active_ip_children)}): {', '.join(active_ip_children) or 'None'}")
    print(f"    - Master FQDN Group: {MASTER_FQDN_GROUP_NAME} (ID: {master_fqdn_id})")
    print(f"    - Master IPv4 Group: {MASTER_IP_GROUP_NAME} (ID: {master_ip_id})")
    print(f"    - Master All Group:  {MASTER_UMBRELLA_GROUP_NAME} (ID: {master_all_id})")
    print(f"    - L4 Port Object:    {MASTER_PORT_GROUP_NAME} (ID: {port_group_id})")


# ==============================================================================
# 7. MAIN EXECUTION ROUTINE
# ==============================================================================
def main():
    args = parse_cli_args()
    run_csv = not args.api_only
    run_api = not args.csv_only

    print("====================================================================")
    print(" ZTB Cisco Meraki Endpoint, Umbrella Group & Port Sync Automation")
    if args.dry_run:
        print(" [MODE: DRY-RUN PREVIEW - NO FILES OR ZTB OBJECTS WILL BE MODIFIED]")
    print("====================================================================")

    # 1. Validate required environment variables for chosen execution mode
    #    Smoke test validates both APIs by default unless --csv-only is explicitly passed.
    require_ztb_env = (not args.csv_only)
    env = load_and_validate_env(require_ztb=require_ztb_env)

    # 2. Optional Authentication & Connectivity Smoke Test
    if args.smoke_test:
        run_smoke_test(env, test_ztb=require_ztb_env)
        return

    # 3. Query Meraki Dashboard API across all accessible organizations
    meraki = MerakiClient(env["meraki_base_url"], env["meraki_api_key"])
    meraki_data = collect_and_categorize_meraki_endpoints(meraki)

    # 4. Export pipe-delimited CSV (default or --csv-only)
    if run_csv:
        export_pipe_delimited_csv(args.csv_file, meraki_data, dry_run=args.dry_run)

    # 5. Provision / Update ZTB Objects via REST API (default or --api-only)
    if run_api:
        sync_to_ztb(env, meraki_data, dry_run=args.dry_run)

    done_msg = (
        "\n[DRY-RUN COMPLETE] No changes were written to disk or pushed to ZTB."
        if args.dry_run
        else "\n[SUCCESS] Meraki endpoint workflow completed."
    )
    print(done_msg)


if __name__ == "__main__":
    main()
