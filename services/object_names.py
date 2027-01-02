"""Blocklist Object_Name rules, one per device type (Requirement 20).

Sources for each rule are in the design of the engine-scale-review spec. Every
rule is also limited to the characters of ``security.NAME_RE``. Linux, Azure
NSG, GCP and OCI devices have no Object_Name and so no rule.
"""

import re
import string
from typing import NamedTuple, Optional

from clients import vendors
from database import get_db

INITIAL_DEFAULT = "SOC_BLOCKLIST"

_ALNUM = string.ascii_letters + string.digits
_ANY = _ALNUM + "_.-"  # NAME_RE


class Rule(NamedTuple):
    label: str
    allowed: str
    maximum: int  # includes the suffix the client appends
    suffix: str = ""  # longest suffix the client appends to the name
    letter_first: bool = False


RULES = {
    # pfSense first: it is the strictest, which makes the message for a bad default useful
    "pfsense": Rule("pfSense", _ALNUM + "_", 31),
    "cisco_ios": Rule("Cisco IOS", _ANY, 64, "_V6", True),
    "cisco_asa": Rule("Cisco ASA", _ANY, 64),
    "palo_alto": Rule("Palo Alto", _ALNUM + "_-", 63),
    "fortinet": Rule("Fortinet", _ANY, 79, "_V6"),
    "juniper_srx": Rule("Juniper SRX", _ANY, 63, "_NNN", True),
    "juniper_mx": Rule("Juniper MX", _ANY, 63, "_NNN", True),
    "checkpoint": Rule("Check Point", _ALNUM + "_-", 64, "_NNN", True),
    "unifi": Rule("UniFi", _ANY, 64, "_V6"),
    "aws_waf": Rule("AWS WAF", _ALNUM + "_-", 128, "-ipv4"),
}

# Interface, gateway, PF keyword and system table names. The exact list pfSense
# refuses is unverified, so this is a cautious choice.
_PFSENSE_RESERVED = frozenset("""
    all anchor antispoof any block bogons bogonsv6 egress flags from icmp in
    inet inet6 interface keep label lan lo0 log match modulate nat no on out
    pass port proto quick rdr reply route scrub self set snort2c sshguard state
    synproxy table tag tagged tcp to udp virusprot wan
""".split())


def _describe(rule: Rule) -> str:
    extra = "".join(c for c in "_.-" if c in rule.allowed)
    text = f"letters, digits and {' '.join(extra)}"
    if rule.letter_first:
        text += ", starting with a letter"
    text += f", at most {rule.maximum} characters"
    if rule.suffix:
        text += f" including the {rule.suffix} suffix the Engine appends"
    return text


def rule_of(device_type: str) -> Optional[Rule]:
    """The naming rule of a built-in or vendor device type, if it has one."""
    spec = vendors.get(device_type)
    if spec is None or spec.object_name is None:
        return RULES.get(device_type)
    name = spec.object_name
    return Rule(spec.label, name.allowed, name.maximum, name.suffix, name.letter_first)


def validate(device_type: str, name: str, *, suffixed: bool = True) -> Optional[str]:
    """Return why *name* is not a valid Object_Name, or None if it is.

    Pass ``suffixed=False`` for a name the client uses as it is, such as an
    explicit AWS WAF ``-ipv4`` IP set name.
    """
    rule = rule_of(device_type)
    if rule is None:
        return None
    bad = list(dict.fromkeys(c for c in name if c not in rule.allowed))
    limit = rule.maximum - (len(rule.suffix) if suffixed else 0)
    if bad:
        problem = f"Invalid characters in the {rule.label} object name: " \
                  f"{', '.join(map(repr, bad))}."
    elif not name:
        problem = f"The {rule.label} object name is empty."
    elif rule.letter_first and name[0] not in string.ascii_letters:
        problem = f"The {rule.label} object name must start with a letter, not {name[0]!r}."
    elif len(name) > limit:
        problem = f"The {rule.label} object name is longer than {limit} characters."
    elif device_type == "pfsense" and name.lower() in _PFSENSE_RESERVED:
        problem = f"'{name}' is a reserved name on pfSense."
    else:
        return None
    return f"{problem} Rule: {_describe(rule)}."


# The further names a client derives from an Object_Name (splits, IPv6 object)
_DERIVED = {
    "juniper_srx": r"_\d+", "juniper_mx": r"_\d+", "checkpoint": r"_\d+",
    "fortinet": "_V6", "unifi": "_V6", "cisco_ios": "_V6",
}


def overlaps(device_type: str, first: str, second: str) -> bool:
    """True if one name is among those the client derives from the other.

    Both names would then share an object on the device, so removing the one
    would delete entries of the other.
    """
    spec = vendors.get(device_type)
    suffix = (spec.object_name.derived if spec and spec.object_name
              else _DERIVED.get(device_type))
    return bool(suffix) and any(
        re.fullmatch(re.escape(base) + suffix, name)
        for base, name in ((first, second), (second, first)))


def validate_default(name: str) -> Optional[str]:
    """The default must be valid on every device type that has an Object_Name."""
    return next((error for error in (validate(t, name) for t in RULES) if error), None)


def default_name(conn) -> str:
    """The default Object_Name, read through the open connection *conn*."""
    row = conn.execute(
        "SELECT default_object_name FROM app_settings WHERE id = 1").fetchone()
    return (row[0] if row else None) or INITIAL_DEFAULT


def resolve(db_path, device_type: str, name: str) -> str:
    """The Object_Name to store for a new device: *name*, or the default if blank.

    Raises ValueError if *name* breaks the rule of the device type.
    """
    name = (name or "").strip()
    if not name:
        with get_db(db_path) as conn:
            default = default_name(conn)
        spec = vendors.get(device_type)
        # The default name is only checked against the built-in types' rules
        if spec and spec.object_name and validate(device_type, default):
            name = spec.object_name.fallback
        else:
            return default
    error = validate(device_type, name)
    if error:
        raise ValueError(error)
    return name
