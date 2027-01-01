"""Form templates for Identity_Providers (design "Presets").

A preset asks for one value of its own (tenant ID or team name) and builds the
issuer from it. The generic form asks for the issuer itself.
"""

import re

PRESETS = {
    "entra": {
        "label": "Microsoft Entra ID",
        "issuer": "https://login.microsoftonline.com/{tenant}/v2.0",
        "scopes": "openid email profile",
        "group_claim": "groups",
        "field": ("tenant", "Tenant ID", "00000000-0000-0000-0000-000000000000"),
        "help": ("Group values are group object IDs. Entra ID leaves the group list out for "
                 "users in very many groups, which counts as no groups, so limit the groups "
                 "claim to groups assigned to the application."),
    },
    "cloudflare": {
        "label": "Cloudflare Access",
        "issuer": "https://{team}.cloudflareaccess.com/cdn-cgi/access/sso/oidc/{client_id}",
        "scopes": "openid email profile",
        "group_claim": "groups",
        "field": ("team", "Team name", "your-team"),
        "help": ("Create a SaaS application of type OIDC in Cloudflare Access. "
                 "Group values are group names. Group mappings are optional."),
    },
    "generic": {
        "label": "Generic OIDC",
        "issuer": None,
        "scopes": "openid email profile",
        "group_claim": "groups",
        "field": ("issuer", "Issuer URL", "https://id.example.com"),
        "help": "Use the issuer exactly as the provider publishes it, including any final slash.",
    },
}

# What may replace a placeholder in an issuer address
_VALUES = {
    "tenant": re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}"),
    "team": re.compile(r"[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"),
    "client_id": re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]{0,254}"),
}
# Entra's multi-tenant names: their tokens never carry this issuer
_SHARED_TENANTS = {"common", "organizations", "consumers"}


def build_issuer(preset: str, value: str, client_id: str) -> str:
    """The issuer for *preset*, from its own field and the client ID.

    Raises:
        ValueError: If a value cannot be part of the preset's address.
    """
    name, label, _ = PRESETS[preset]["field"]
    template = PRESETS[preset]["issuer"]
    if template is None:
        return value
    if not _VALUES[name].fullmatch(value) or value.lower() in _SHARED_TENANTS:
        raise ValueError(f"Enter your {label.lower()}.")
    if "{client_id}" in template and not _VALUES["client_id"].fullmatch(client_id):
        raise ValueError("The client ID may hold only letters, digits, '.', '_' and '-'.")
    return template.format(**{name: value, "client_id": client_id})


def field_value(preset: str, issuer: str) -> str:
    """The preset's own field, read back from a stored issuer."""
    template = PRESETS[preset]["issuer"]
    if template is None:
        return issuer
    name = PRESETS[preset]["field"][0]
    pattern = (re.escape(template)
               .replace(re.escape("{%s}" % name), "(?P<value>[^/]+?)")
               .replace(re.escape("{client_id}"), "[^/]+"))
    match = re.fullmatch(pattern, issuer)
    return match["value"] if match else ""
