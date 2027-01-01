"""Who may call which endpoint. An endpoint listed nowhere needs the Admin role.

Endpoints are Flask endpoint names (``blueprint.function``).
"""

ADMIN = "admin"
HONEYPOT_ADMIN = "honeypot_admin"
PRIVILEGED_SOC_OPERATOR = "privileged_soc_operator"
SOC_OPERATOR = "soc_operator"
# Highest first. Each Role may do everything the ones after it may (Requirement 14).
ROLES = (ADMIN, HONEYPOT_ADMIN, PRIVILEGED_SOC_OPERATOR, SOC_OPERATOR)
ROLE_NAMES = {
    ADMIN: "Admin",
    HONEYPOT_ADMIN: "Honeypot Admin",
    PRIVILEGED_SOC_OPERATOR: "Privileged SOC Operator",
    SOC_OPERATOR: "SOC Operator",
}

# Reachable without signing in.
PUBLIC = {"static", "auth.login", "auth.logout", "sso.start", "sso.callback"}

# What a SOC_Operator may use (Requirements 2.1 to 2.4).
OPERATOR = {
    "auth.change_password",  # own password only; the route checks that
    "auth.welcome_seen",
    "settings.index",  # redirects a SOC_Operator to the account section
    "settings.account",
    "dashboard.root",
    "dashboard.index",
    "dashboard.api_dashboard",
    "dashboard.api_honeypot_alerts",
    "dashboard.api_honeypot_blocked",
    "blocklist.add_ip",
    "blocklist.add_bulk",
    "blocklist.remove_ip",
    "blocklist.remove_bulk",
    "dns_blocks.index",
    "dns_blocks.api_dns_blocks",
    "dns_blocks.preview_entry",
    "dns_blocks.add_entry",
    "dns_blocks.edit_entry",
    "dns_blocks.refresh_entry",
    "dns_blocks.toggle_entry",
    "dns_blocks.delete_entry",
    "operations.operations_log",
    "operations.list_operations",
    "operations.list_operation_rows",
    "operations.get_operation_status",
    "operations.get_operation_summary",
    "operations.list_audit",
    "operations.list_push_items",
}

# Honeypot endpoints, every one of them classified:
#   PRIVILEGED_OPERATOR  view, register, renew tokens, fetch the bundle (14.1)
#   HONEYPOT_ADMIN_ONLY  remove, settings and SIEM, unblock, build (14.2)
#   TOKEN                alert webhook and the honeypot's own downloads
#   API_PERMISSION       /api/v1/honeypot/* with an API key
#   OPERATOR             the Dashboard's honeypot alerts and blocked IPs
PRIVILEGED_OPERATOR = OPERATOR | {
    "honeypot.index",
    "honeypot.add_instance",  # a server address entered here is this instance's only
    "honeypot.instance_status",  # polled by the setup wizard
    "honeypot.extend_token",
    "honeypot.regenerate_token",
    "honeypot.offline_bundle_browser_download",
}

HONEYPOT_ADMIN_ONLY = {
    "honeypot.delete_instance",
    "honeypot.update_settings",  # block timeout, staleness and SIEM forwarding
    "honeypot.test_elasticsearch",  # a saved key goes only to its saved host
    "honeypot.test_syslog",
    "honeypot.unblock_ip",
    "honeypot.offline_bundle_build",
    "settings.honeypot_section",
    "settings.update_honeypot_server",  # the address for every honeypot
}

_ALLOWED = {
    SOC_OPERATOR: OPERATOR,
    PRIVILEGED_SOC_OPERATOR: PRIVILEGED_OPERATOR,
    HONEYPOT_ADMIN: PRIVILEGED_OPERATOR | HONEYPOT_ADMIN_ONLY,
}

# The API_Permissions a key can hold: stored value -> name (Requirement 6)
PERMISSIONS = {
    "view": "View",
    "add_ips": "Add_IPs",
    "delete_ips": "Delete_IPs",
    "add_lists": "Add_Lists",
    "add_honeypots": "Add_Honeypots",
}

# The two groups below carry no session. Their own decorators and token checks
# authenticate them, so the session policy lets them through.
API_PERMISSION = {  # API-key endpoint -> the API_Permission it needs. No entry: refused
    "external_api.block_ip": "add_ips",
    "external_api.block_bulk": "add_ips",
    "external_api.unblock_ip": "delete_ips",
    "honeypot.api_instances": "view",
    "honeypot.api_alerts": "view",
    "honeypot.api_blocked": "view",
    "honeypot.api_stats": "view",
    "external_api.get_blocklist": "view",
    "external_api.get_lists": "view",
    "external_api.get_operation": "view",
    "external_api.create_feed": "add_lists",
    "external_api.create_dns_block": "add_lists",
    "honeypot.api_register_instance": "add_honeypots",
}

TOKEN = {  # honeypot token endpoints
    "honeypot.receive_alert",
    "honeypot.offline_bundle_download",
    "honeypot.offline_config_download",
}

NO_SESSION_NEEDED = PUBLIC | TOKEN | set(API_PERMISSION)


def role_allows(role: str, endpoint: str) -> bool:
    """Whether a signed-in user with *role* may call *endpoint*."""
    if role == ADMIN:
        return True
    if endpoint in PUBLIC:
        return True
    return endpoint in _ALLOWED.get(role, ())
