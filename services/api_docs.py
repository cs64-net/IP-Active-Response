"""The external API, as the documentation page describes it (Requirement 10).

``ENDPOINTS`` is the one list of external endpoints. The permission of each comes
from ``access_policy``, and a test fails when the two disagree about which
endpoints exist. All example values are placeholders.
"""
import json
from typing import NamedTuple

from services import access_policy

KEY_PLACEHOLDER = "YOUR_API_KEY"
TOKEN_PLACEHOLDER = "YOUR_HONEYPOT_TOKEN"


class Field(NamedTuple):
    name: str
    where: str  # "JSON body", "query" or "path"
    type: str
    required: bool
    text: str


class Endpoint(NamedTuple):
    endpoint: str  # Flask endpoint name
    method: str
    path: str  # the URL rule
    summary: str
    response: object  # example JSON (dict), or a sentence for a file
    errors: tuple = ()  # (status, meaning), besides the common ones
    fields: tuple = ()
    body: object = None  # example JSON body
    example_path: str = ""  # ``path`` with values filled in, if it differs
    download: str = ""  # file name, for an endpoint that returns a file

    @property
    def uses_token(self) -> bool:
        return self.endpoint in access_policy.TOKEN

    @property
    def permission(self) -> str | None:
        """The name of the API_Permission, or None for a honeypot token endpoint."""
        value = access_policy.API_PERMISSION.get(self.endpoint)
        return access_policy.PERMISSIONS[value] if value else None

    @property
    def all_errors(self) -> tuple:
        common = TOKEN_ERRORS if self.uses_token else KEY_ERRORS
        return tuple(sorted(self.errors + common))


KEY_ERRORS = (
    (401, "The X-API-Key header is missing, or the key is invalid, revoked or expired."),
    (403, "The key does not hold the required permission. The response names it in"
          " required_permission."),
    (429, "Too many invalid keys or tokens from this address. Wait for the number of"
          " seconds in Retry-After."),
    (500, "Internal error."),
)
TOKEN_ERRORS = (
    (401, "The X-Honeypot-Token header is missing, or the token is invalid, revoked or"
          " expired (\"Honeypot token expired\")."),
    (429, "Too many invalid keys or tokens from this address. Wait for the number of"
          " seconds in Retry-After."),
    (500, "Internal error."),
)
_NOT_JSON = (415, "The Content-Type is not application/json.")
_BAD_PAGING = (400, "A paging, sort or filter argument is invalid.")
_NOTE = Field("note", "JSON body", "string", False, "Reason, stored with the blocklist entry.")


def _paging(sorts: str) -> tuple:
    return (
        Field("page", "query", "integer", False, "Page number, from 1."),
        Field("page_size", "query", "integer", False, "Items per page, 1 to 500. Default 50."),
        Field("search", "query", "string", False, "Text to look for."),
        Field("sort", "query", "string", False,
              f"One of {sorts}. A leading - sorts descending."),
    )


def _page_of(item: dict) -> dict:
    return {"success": True, "items": [item], "total": 1, "page": 1, "page_size": 50, "pages": 1}


_OPERATION = "0b8f7c1e-5a2d-4c39-9f60-2d1e8a7b4c55"
_TIME = "2027-01-15 09:30:00"
_FEED_ITEM = {"type": "feed", "id": 1, "name": "Threat intel", "refresh_interval": 3600,
              "enabled": True, "status": "success", "last_refresh": _TIME, "ip_count": 120,
              "created_at": _TIME, "source": "https://feeds.example.com"}
_DNS_ITEM = {"type": "dns_block", "id": 1, "name": "bad.example.com", "refresh_interval": 300,
             "enabled": True, "status": "success", "last_refresh": _TIME, "ip_count": 2,
             "created_at": _TIME, "dns_server": "192.0.2.53"}

ENDPOINTS = (
    Endpoint(
        "external_api.block_ip", "POST", "/api/v1/block",
        "Block one IP address or network on every device.",
        fields=(Field("ip", "JSON body", "string", True,
                      "IPv4 or IPv6 address, or CIDR network."), _NOTE),
        body={"ip": "198.51.100.10", "note": "Malicious activity"},
        response={"success": True, "message": "IP 198.51.100.10 blocked.",
                  "operation_id": _OPERATION},
        errors=((400, "ip is missing or invalid, already blocked, or in a protected range."),
                _NOT_JSON),
    ),
    Endpoint(
        "external_api.block_bulk", "POST", "/api/v1/block/bulk",
        "Block several addresses at once. Nothing is blocked if any of them is refused.",
        fields=(Field("ips", "JSON body", "list of strings", True,
                      "Addresses or CIDR networks."), _NOTE),
        body={"ips": ["198.51.100.11", "198.51.100.12"], "note": "Bulk block"},
        response={"success": True, "message": "2 IP(s) blocked.",
                  "ips_added": ["198.51.100.11/32", "198.51.100.12/32"],
                  "operation_id": _OPERATION},
        errors=((400, "ips is not a non-empty list, or an address is invalid, repeated,"
                      " already blocked or protected."), _NOT_JSON),
    ),
    Endpoint(
        "external_api.unblock_ip", "POST", "/api/v1/unblock",
        "Remove an address from the blocklist. An address that is not listed is not an error.",
        fields=(Field("ip", "JSON body", "string", True, "Address or CIDR network."),),
        body={"ip": "198.51.100.10"},
        response={"success": True, "message": "IP 198.51.100.10 removed from blocklist.",
                  "operation_id": _OPERATION},
        errors=((400, "ip is missing or invalid."), _NOT_JSON),
    ),
    Endpoint(
        "external_api.get_blocklist", "GET", "/api/v1/blocklist",
        "Read the blocked addresses, one page at a time.",
        fields=_paging("ip, added_by, added_at (default, descending), note"),
        example_path="/api/v1/blocklist?page=1&page_size=50",
        response=_page_of({"ip_address": "198.51.100.10/32", "added_by": "api:admin:siem",
                           "added_at": _TIME, "note": "Malicious activity"}),
        errors=(_BAD_PAGING,),
    ),
    Endpoint(
        "external_api.get_lists", "GET", "/api/v1/lists",
        "Read the blocklist feeds and DNS block entries. Only the scheme, host and port of a"
        " feed URL are returned.",
        fields=_paging("name, created (default, descending)")
        + (Field("type", "query", "string", False, "feed or dns_block."),),
        example_path="/api/v1/lists?sort=name",
        response={**_page_of(_DNS_ITEM), "items": [_DNS_ITEM, _FEED_ITEM], "total": 2},
        errors=(_BAD_PAGING,),
    ),
    Endpoint(
        "external_api.get_operation", "GET", "/api/v1/operations/<operation_id>",
        "Read the status of a block or unblock operation on each device.",
        fields=(Field("operation_id", "path", "string", True,
                      "The operation_id returned by a block or unblock request."),),
        example_path=f"/api/v1/operations/{_OPERATION}",
        response={"success": True, "operation_id": _OPERATION, "status": "completed",
                  "devices": [{"device_id": 1, "action": "add", "status": "completed",
                               "ip_addresses": ["198.51.100.10/32"], "error_message": None,
                               "ip_notes": {}, "push_statuses": [
                                   {"status": "success", "error_message": None, "note": None}]}]},
        errors=((404, "No device work exists for this operation_id."),),
    ),
    Endpoint(
        "external_api.create_feed", "POST", "/api/v1/feeds",
        "Subscribe to an external blocklist feed. The feed is fetched once before it is saved.",
        fields=(Field("name", "JSON body", "string", True, "Unique name."),
                Field("url", "JSON body", "string", True,
                      "Unique http or https URL of the list file."),
                Field("refresh_interval", "JSON body", "integer", False,
                      "Seconds, 60 to 86400. Default 3600."),
                Field("enabled", "JSON body", "boolean", False, "Default true.")),
        body={"name": "Threat intel", "url": "https://feeds.example.com/blocklist.txt",
              "refresh_interval": 3600},
        response={"success": True, "list": _FEED_ITEM},
        errors=((400, "A field is invalid, the name or URL is taken, or the test fetch failed."),),
    ),
    Endpoint(
        "external_api.create_dns_block", "POST", "/api/v1/dns-blocks",
        "Block the addresses that a domain resolves to.",
        fields=(Field("domain", "JSON body", "string", True, "Domain name to resolve."),
                Field("dns_server", "JSON body", "string", True, "DNS server to ask."),
                Field("refresh_interval", "JSON body", "integer", False,
                      "Seconds, 30 to 86400. Default 300."),
                Field("stale_cleanup", "JSON body", "boolean", False,
                      "Unblock addresses the domain no longer resolves to. Default false."),
                Field("enabled", "JSON body", "boolean", False, "Default true.")),
        body={"domain": "bad.example.com", "dns_server": "192.0.2.53", "refresh_interval": 300},
        response={"success": True, "list": _DNS_ITEM},
        errors=((400, "A field is invalid or the domain already has an entry."),),
    ),
    Endpoint(
        "honeypot.api_instances", "GET", "/api/v1/honeypot/instances",
        "Read the registered honeypots. Tokens are not returned.",
        response={"success": True, "instances": [{
            "id": 1, "name": "hp-dmz-1", "ip_address": "192.0.2.30", "services": ["ssh"],
            "service_ports": {"ssh": 2222}, "server_url": "", "token_prefix": "abcd1234",
            "token_expires_at": "2027-02-14 09:30:00", "remaining_seconds": 2592000,
            "time_left": "30 d 0 h left", "expired": False, "expiring_soon": False,
            "registered_at": _TIME, "last_alert_at": _TIME, "alert_count": 3,
            "status": "active"}]},
    ),
    Endpoint(
        "honeypot.api_register_instance", "POST", "/api/v1/honeypot/instances",
        "Register a honeypot. The token is returned only in this response.",
        fields=(Field("name", "JSON body", "string", True, "Up to 64 characters."),
                Field("ip_address", "JSON body", "string", True, "Address of the honeypot."),
                Field("services", "JSON body", "object", True,
                      "Service name to port, for example {\"ssh\": 2222}. Services: ssh, ftp,"
                      " http, https, telnet, rdp, vnc, smb, mysql, mssql, redis, httpproxy, git,"
                      " snmp, tftp, sip."),
                Field("lifetime_days", "JSON body", "integer", False,
                      "Token Lifetime, 1 to 365. Default 30."),
                Field("server_url", "JSON body", "string", False,
                      "Address this honeypot uses to reach the Application.")),
        body={"name": "hp-dmz-1", "ip_address": "192.0.2.30", "services": {"ssh": 2222},
              "lifetime_days": 30},
        response={"success": True, "id": 1, "name": "hp-dmz-1", "token": TOKEN_PLACEHOLDER,
                  "token_expires_at": "2027-02-14 09:30:00",
                  "soc_url": "https://soc.example.com",
                  "config": {"device.node_id": "hp-dmz-1", "ssh.enabled": True,
                             "ssh.port": 2222}, "bundle_available": False, "verify_tls": False},
        errors=((400, "A field is invalid."),),
    ),
    Endpoint(
        "honeypot.api_alerts", "GET", "/api/v1/honeypot/alerts",
        "Read honeypot alerts, newest first.",
        fields=(Field("page", "query", "integer", False, "Page number, from 1."),
                Field("per_page", "query", "integer", False,
                      "Alerts per page, 1 to 500. Default 50."),
                Field("search", "query", "string", False,
                      "Part of an attacker address, service or honeypot name.")),
        example_path="/api/v1/honeypot/alerts?page=1&per_page=50",
        response={"success": True, "total": 1, "page": 1, "pages": 1, "alerts": [{
            "id": 1, "attacker_ip": "198.51.100.20/32", "service_name": "ssh", "instance_id": 1,
            "instance_name": "hp-dmz-1", "alert_timestamp": _TIME, "received_at": _TIME,
            "status": "blocked", "raw_payload": "{\"logtype\": 4002}"}]},
    ),
    Endpoint(
        "honeypot.api_blocked", "GET", "/api/v1/honeypot/blocked",
        "Read the addresses that honeypots blocked.",
        response={"success": True, "blocked": [{
            "ip_address": "198.51.100.20/32", "instance_id": 1, "instance_name": "hp-dmz-1",
            "service_name": "ssh", "blocked_at": _TIME, "lateral_movement": False,
            "port_scanner": False}]},
    ),
    Endpoint(
        "honeypot.api_stats", "GET", "/api/v1/honeypot/stats",
        "Read honeypot totals.",
        response={"success": True, "stats": {
            "total_instances": 1, "active_instances": 1, "alerts_24h": 3, "blocked_ips": 1,
            "offline_bundle_available": False, "offline_bundle_size_bytes": 0}},
    ),
    Endpoint(
        "honeypot.receive_alert", "POST", "/api/v1/honeypot/alert",
        "Report an event from a honeypot (the OpenCanary webhook). The attacker is blocked"
        " unless the address is protected.",
        fields=(Field("logtype", "JSON body", "integer", False,
                      "OpenCanary event type. 1000 and 1001 are heartbeats."),
                Field("src_host", "JSON body", "string", False,
                      "Attacker address. Required unless the event is a heartbeat."),
                Field("local_time_adjusted", "JSON body", "string", False, "Event time.")),
        body={"logtype": 4002, "src_host": "198.51.100.20", "local_time_adjusted": _TIME},
        response={"success": True, "action": "blocked"},
        errors=((400, "The payload cannot be read, or src_host is missing or invalid."),),
    ),
    Endpoint(
        "honeypot.offline_config_download", "GET", "/api/v1/honeypot/offline/config",
        "Download the opencanary.conf of the honeypot that owns the token.",
        response={"device.node_id": "hp-dmz-1", "server.ip": "0.0.0.0", "ip.ignorelist": [],
                  "logtype.ignorelist": [], "logger": {"class": "PyLogger", "kwargs": {}},
                  "ssh.enabled": True, "ssh.port": 2222},
        download="opencanary.conf",
    ),
    Endpoint(
        "honeypot.offline_bundle_download", "GET", "/api/v1/honeypot/offline/bundle",
        "Download the archive that installs OpenCanary on a host without internet access.",
        response="The file opencanary-offline.tar.gz (application/gzip).",
        errors=((404, "The bundle has not been built."),),
        download="opencanary-offline.tar.gz",
    ),
)


def _headers(endpoint: Endpoint) -> tuple:
    if endpoint.uses_token:
        return "X-Honeypot-Token", TOKEN_PLACEHOLDER
    return "X-API-Key", KEY_PLACEHOLDER


def _url(endpoint: Endpoint, base: str) -> str:
    return base.rstrip("/") + (endpoint.example_path or endpoint.path)


def _sh(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _ps(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def curl_example(endpoint: Endpoint, base: str) -> str:
    name, value = _headers(endpoint)
    lines = [f"curl -X {endpoint.method} {_sh(_url(endpoint, base))}",
             f"-H {_sh(f'{name}: {value}')}"]
    if endpoint.body is not None:
        lines += ["-H 'Content-Type: application/json'", f"-d {_sh(json.dumps(endpoint.body))}"]
    if endpoint.download:
        lines.append(f"-o {endpoint.download}")
    return " \\\n  ".join(lines)


def powershell_example(endpoint: Endpoint, base: str) -> str:
    name, value = _headers(endpoint)
    lines = [f"Invoke-RestMethod -Method {endpoint.method.title()}",
             f"-Uri {_ps(_url(endpoint, base))}",
             f"-Headers @{{ {_ps(name)} = {_ps(value)} }}"]
    if endpoint.body is not None:
        lines += ["-ContentType 'application/json'", f"-Body {_ps(json.dumps(endpoint.body))}"]
    if endpoint.download:
        lines.append(f"-OutFile {_ps(endpoint.download)}")
    return " `\n  ".join(lines)


def documentation(base: str) -> list:
    """What the page shows for each endpoint, with example addresses under *base*."""
    return [{
        "spec": e,
        "curl": curl_example(e, base),
        "powershell": powershell_example(e, base),
        "response": (e.response if isinstance(e.response, str)
                     else json.dumps(e.response, indent=2)),
    } for e in ENDPOINTS]
