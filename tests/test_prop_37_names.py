"""Property 37: Naming rules.

**Validates: Requirements 20.6, 20.7, 20.8**

The table below is written from the design's "Object names" section,
independently of ``services.object_names``.
"""

import re
import string

from hypothesis import given, settings
from hypothesis import strategies as st

from security import NAME_RE
from services import object_names

ALNUM = string.ascii_letters + string.digits
ANY = ALNUM + "_.-"
# type: (label, allowed, maximum, suffix, starts with a letter)
RULES = {
    "pfsense": ("pfSense", ALNUM + "_", 31, "", False),
    "cisco_ios": ("Cisco IOS", ANY, 64, "_V6", True),
    "cisco_asa": ("Cisco ASA", ANY, 64, "", False),
    "palo_alto": ("Palo Alto", ALNUM + "_-", 63, "", False),
    "fortinet": ("Fortinet", ANY, 79, "_V6", False),
    "juniper_srx": ("Juniper SRX", ANY, 63, "_NNN", True),
    "juniper_mx": ("Juniper MX", ANY, 63, "_NNN", True),
    "checkpoint": ("Check Point", ALNUM + "_-", 64, "_NNN", True),
    "unifi": ("UniFi", ANY, 64, "_V6", False),
    "aws_waf": ("AWS WAF", ALNUM + "_-", 128, "-ipv4", False),
}
NAMELESS = ("linux", "azure_nsg", "gcp_firewall", "oci_nsg")
# Interface, gateway, PF keyword and system table names (design: reserved names)
RESERVED = tuple("""
    all anchor antispoof any block bogons bogonsv6 egress flags from icmp in
    inet inet6 interface keep label lan lo0 log match modulate nat no on out
    pass port proto quick rdr reply route scrub self set snort2c sshguard state
    synproxy table tag tagged tcp to udp virusprot wan
""".split())


def holds(kind, name):
    """The type's rule, as the design states it."""
    if kind in NAMELESS:
        return True
    _, allowed, maximum, suffix, letter_first = RULES[kind]
    return (0 < len(name) <= maximum - len(suffix)
            and all(c in allowed for c in name)
            and (not letter_first or name[0] in string.ascii_letters)
            and not (kind == "pfsense" and name.lower() in RESERVED))


# Lengths around every maximum, with and without the suffix
LENGTHS = sorted({m - len(s) + d for _, _, m, s, _ in RULES.values() for d in (-1, 0, 1)})
characters = st.sampled_from(ALNUM + "_.- /:!é\n'\"")
names = st.one_of(
    st.text(characters, max_size=8),
    st.text(st.characters(), max_size=5),
    st.sampled_from(RESERVED).flatmap(lambda w: st.sampled_from((w, w.upper()))),
    st.tuples(st.sampled_from("a1_-"), st.sampled_from(LENGTHS),
              st.sampled_from(("", "_", "-", ".", " "))).map(
        lambda t: (t[0] + "a" * (t[1] - 1 - len(t[2])) + t[2])))


# Feature: engine-scale-review, Property 37: Naming rules
@settings(max_examples=100, deadline=None)
@given(kind=st.sampled_from((*RULES, *NAMELESS)), name=names)
def test_prop_37_naming_rules(kind, name):
    """**Validates: Requirements 20.6, 20.7, 20.8**"""
    error = object_names.validate(kind, name)

    assert (error is None) is holds(kind, name)
    if error:
        label, allowed = RULES[kind][:2]
        assert label in error and "Rule:" in error
        bad = {c for c in name if c not in allowed}
        if bad:
            listed = error.split("object name: ", 1)[1].split(". Rule:", 1)[0]
            assert listed == ", ".join(map(repr, dict.fromkeys(
                c for c in name if c in bad)))
    elif kind in RULES:
        # 20.7: nothing is accepted that NAME_RE would refuse
        assert NAME_RE.fullmatch(name) and not re.search(r"\s", name)


# Feature: engine-scale-review, Property 37: Naming rules
@settings(max_examples=100, deadline=None)
@given(name=names)
def test_prop_37_an_accepted_default_passes_every_type(name):
    """**Validates: Requirements 20.8**"""
    error = object_names.validate_default(name)

    assert (error is None) is all(holds(kind, name) for kind in RULES)
    if error is None:
        assert all(object_names.validate(kind, name) is None for kind in RULES)
    else:  # the message is the one the failing type gives for a device name
        assert error in [object_names.validate(kind, name) for kind in RULES]
