"""Per-device-type entry limits shown by a Subscription preview (Requirement 23).

The numbers come from the Requirement 23 table: hard limits, vendor defaults
and size guidance. A preview only warns about them.

A device is a mapping with the ``managed_devices`` columns ``id``,
``hostname``, ``friendly_name``, ``device_type`` and ``block_method``.
"""

from clients import vendors

# device_type -> (label, limit). Types not listed have no known limit.
_LIMITS = {
    "pfsense": ("pfSense floating rule", 5000),
    "aws_waf": ("AWS WAF", 10000),  # per IP set, one set per IP version
    "azure_nsg": ("Azure NSG", 1000),
    "gcp_firewall": ("GCP firewall", 500),
    "cisco_ios": ("Cisco IOS", 1000),
    "cisco_asa": ("Cisco ASA", 1000),
    "juniper_srx": ("Juniper SRX", 7500),
    "checkpoint": ("Check Point", 10000),
    "juniper_mx": ("Juniper MX", 85325),
}


def device_limit(device):
    """Return the entry limit of *device*, or None if it has none."""
    # pfSense null routes have no limit; only the floating rule's alias does.
    if (device["device_type"] == "pfsense"
            and device["block_method"] != "floating_rule"):
        return None
    spec = vendors.get(device["device_type"])
    if spec:
        return spec.limit_for(device["block_method"])
    entry = _LIMITS.get(device["device_type"])
    return entry[1] if entry else None


def configured_limits(devices):
    """List each device type among *devices* that has a limit, once (23.5)."""
    types = {d["device_type"] for d in devices if device_limit(d) is not None}
    listed = dict(_LIMITS)
    for spec in vendors.all_specs():
        limits = [device_limit(d) for d in devices if d["device_type"] == spec.device_type]
        limits = [limit for limit in limits if limit is not None]
        if limits:
            listed[spec.device_type] = (f"{spec.label} ({spec.stage})", min(limits))
    return [{"device_type": t, "label": label, "limit": limit}
            for t, (label, limit) in listed.items() if t in types]


def devices_over(devices, total):
    """List the devices whose limit is below *total* entries (23.6).

    *total* is the blocklist count the Subscription would lead to.
    """
    over = []
    for d in devices:
        limit = device_limit(d)
        if limit is not None and total > limit:
            over.append({"id": d["id"],
                         "name": d["friendly_name"] or d["hostname"],
                         "device_type": d["device_type"],
                         "limit": limit})
    return over
