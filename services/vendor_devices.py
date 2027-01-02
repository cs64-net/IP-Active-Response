"""The generic add, edit, probe and client building of vendor device types.

Everything here is driven by the ``VendorSpec`` of ``clients.vendors``.
"""

import json
import logging
import re

from clients import vendors
from clients.net_security import apply_security
from clients.vendors._client import Connection
from database import get_db
from services import object_names, stored_secrets
from services.redaction import redact

logger = logging.getLogger(__name__)

# How the note of a change that is not in force yet starts
STAGED_PREFIX = "staged: "
# Without a scheme: the client always connects with TLS
_HOST = re.compile(r"[A-Za-z0-9_.\-:\[\]]{1,255}")


def _load(text) -> dict:
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _truthy(value) -> bool:
    return value not in (None, False, "", "0", "false", "off", 0)


def settings_of(spec, device: dict) -> dict:
    """The stored non-secret settings, with the defaults filled in."""
    stored = _load(device.get("vendor_settings"))
    return {f.key: stored.get(f.key, f.default) for f in spec.all_fields if not f.secret}


# ── Validation ──

def _clean(item, raw):
    """The value of one field from form or JSON input; ValueError names the field."""
    if item.kind == "checkbox":
        return _truthy(raw)
    text = "" if raw is None else str(raw).replace("\r\n", "\n").strip()
    if not text:
        if item.required:
            raise ValueError(f"{item.label} is required.")
        return "" if item.secret or item.kind != "number" else item.default
    if len(text) > (max(item.max_length, 16384) if item.kind == "textarea"
                    else item.max_length):
        raise ValueError(f"{item.label} is too long.")
    if item.kind != "textarea" and any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError(f"{item.label} contains control characters.")
    if item.pattern and not re.fullmatch(item.pattern, text):
        raise ValueError(f"{item.label} is not in the expected format.")
    if item.kind == "select" and text not in [value for value, _ in item.choices]:
        raise ValueError(f"{item.label} is not one of the offered choices.")
    if item.kind == "number":
        try:
            number = int(text)
        except ValueError:
            raise ValueError(f"{item.label} must be a whole number.") from None
        if ((item.minimum is not None and number < item.minimum)
                or (item.maximum is not None and number > item.maximum)):
            raise ValueError(f"{item.label} is out of range.")
        return number
    return text


def _port(spec, raw):
    if spec.port is None:
        return None
    try:
        port = int(raw or spec.port)
    except (TypeError, ValueError):
        raise ValueError("The port must be a number.") from None
    if not 0 < port < 65536:
        raise ValueError("The port must be between 1 and 65535.")
    return port


def _host(spec, data) -> str:
    host = str(data.get("hostname") or "").strip()
    if not host:
        host = spec.default_host
    if not host and spec.host is None:
        name = str(data.get("friendly_name") or "").lower()
        host = re.sub(r"[^a-z0-9]+", "-", name).strip("-") or spec.device_type
    if not host:
        raise ValueError(f"{spec.host} is required.")
    if not _HOST.fullmatch(host):
        raise ValueError(f"{spec.host or 'Hostname'} must be a host name or IP address "
                         "without a scheme or path.")
    return host


def parse(spec, data) -> dict:
    """Validate the input for a new device.

    Returns the ``managed_devices`` columns, with the two JSON columns as dicts
    under ``settings`` and ``secrets`` and an unresolved ``group_name``.
    """
    method = str(data.get("block_method") or spec.block_methods[0].value).strip()
    if not spec.method(method):
        raise ValueError("Unknown block method.")
    settings, secrets = {}, {}
    for item in spec.all_fields:
        raw = data.get(item.key)
        value = _clean(item, item.default if raw is None else raw)
        (secrets if item.secret else settings)[item.key] = value
    if spec.validate:
        spec.validate(settings, secrets, method)
    verify = data.get("verify_identity")
    return {
        "hostname": _host(spec, data),
        "api_port": _port(spec, data.get("api_port")),
        "block_method": method,
        # Verified unless the user turns it off
        "verify_identity": int(not spec.tls_optional or verify is None or _truthy(verify)),
        "friendly_name": str(data.get("friendly_name") or "").strip(),
        "group_name": str(data.get("group_name") or "").strip(),
        "settings": settings,
        "secrets": {k: v for k, v in secrets.items() if v},
    }


def columns(spec, data, db_path) -> dict:
    """The ``managed_devices`` columns of a new device, secrets still in clear."""
    values = parse(spec, data)
    method = values["block_method"]
    name = (object_names.resolve(db_path, spec.device_type, values["group_name"])
            if spec.uses_object(method) else "")
    secrets = values.pop("secrets")
    result = {
        **values,
        "device_type": spec.device_type,
        "group_name": name,
        "vendor_settings": json.dumps(values.pop("settings"), sort_keys=True),
        "cloud_credentials": json.dumps(secrets) if secrets else "",
    }
    result.pop("settings", None)
    if result["api_port"] is None:
        del result["api_port"]
    return result


def _values(item, value) -> set:
    return set(re.split(r"[ ,]+", str(value))) if item.many else {str(value).casefold()}


def _same_target(spec, new: dict, old: dict) -> bool:
    """True if two device rows manage the same object or routes."""
    uses_object = spec.uses_object(new["block_method"])
    if uses_object != spec.uses_object(old["block_method"]):
        return False
    if spec.host is not None and new["hostname"].casefold() != old["hostname"].casefold():
        return False
    if spec.port and (new.get("api_port") or spec.port) != (old.get("api_port") or spec.port):
        return False
    mine, theirs = settings_of(spec, new), settings_of(spec, old)
    for item in spec.all_fields:
        if item.fixed and not (uses_object and item.routes_only) \
                and not _values(item, mine[item.key]) & _values(item, theirs[item.key]):
            return False
    if not uses_object:
        return True
    first, second = new.get("group_name") or "", old.get("group_name") or ""
    return (first.casefold() == second.casefold()
            or object_names.overlaps(spec.device_type, first, second))


def check_unique(conn, spec, device: dict) -> None:
    """Raise ValueError if another entry manages what *device* would manage.

    Removing or unblocking through one of them would silently lift the other's
    blocks.
    """
    for row in conn.execute("SELECT * FROM managed_devices WHERE device_type = ?",
                            (spec.device_type,)):
        if row["id"] != device.get("id") and _same_target(spec, device, dict(row)):
            raise ValueError(f"This {spec.label} device is already registered: another "
                             "entry manages the same object or routes.")


def edit_fields(spec, device: dict, form, db_path) -> dict:
    """The columns to store for an edit of *device*. Blank secrets are kept.

    Raises ValueError for invalid input, and for a change that would leave
    entries behind on the device.
    """
    with get_db(db_path) as conn:
        sent = conn.execute("SELECT 1 FROM device_records WHERE device_id = ? LIMIT 1",
                            (device["id"],)).fetchone() is not None

    def locked(what):
        if sent:
            raise ValueError(f"{what} cannot be changed after addresses have been sent "
                             "to the device. Remove the device with cleanup and add it again.")

    fields = {}
    method = str(form.get("block_method") or device["block_method"]).strip()
    if method != device["block_method"]:
        if not spec.method(method):
            raise ValueError("Unknown block method.")
        locked("The block method")
        fields["block_method"] = method
    name = str(form.get("group_name") or "").strip()
    if name and name != (device.get("group_name") or "") and spec.uses_object(method):
        if not spec.supports_rename:
            locked(f"The {spec.object_name.what.lower()} name")
        fields["group_name"] = name
    elif spec.uses_object(method) and not device.get("group_name"):
        fields["group_name"] = object_names.resolve(db_path, spec.device_type, "")
    if str(form.get("hostname") or "").strip():
        fields["hostname"] = _host(spec, form)
    if spec.port is not None and str(form.get("api_port") or "").strip():
        fields["api_port"] = _port(spec, form.get("api_port"))
    if str(form.get("friendly_name") or "").strip():
        fields["friendly_name"] = str(form.get("friendly_name")).strip()
    if spec.tls_optional and form.get("verify_identity_present"):
        fields["verify_identity"] = int(_truthy(form.get("verify_identity")))

    # The edit form carries every field, so a missing checkbox is an unticked one
    whole = bool(form.get("verify_identity_present"))
    settings = settings_of(spec, device)
    replaced = {}
    for item in spec.all_fields:
        raw = form.get(item.key)
        if item.secret:
            if str(raw or "").strip():
                replaced[item.key] = _clean(item, raw)
        elif raw is not None or (whole and item.kind == "checkbox"):
            value = _clean(item, raw)
            if value != settings[item.key]:
                if item.fixed:
                    locked(item.label)
                settings[item.key] = value

    try:
        current = _load(stored_secrets.open_device_value(
            device, "cloud_credentials", db_path))
    except stored_secrets.SecretError:
        missing = [f.label for f in spec.all_fields
                   if f.secret and f.required and f.key not in replaced]
        if missing:
            raise ValueError("The stored credentials cannot be decrypted. Enter all of "
                             f"them again; missing: {', '.join(missing)}.") from None
        current = {}
    if spec.validate:
        spec.validate(settings, {**current, **replaced}, method)
    if replaced:
        fields["cloud_credentials"] = json.dumps({**current, **replaced})
    stored = json.dumps(settings, sort_keys=True)
    if stored != (device.get("vendor_settings") or ""):
        fields["vendor_settings"] = stored
    if {"hostname", "api_port", "group_name", "vendor_settings"} & set(fields):
        with get_db(db_path) as conn:
            check_unique(conn, spec, {**device, **fields})
    return fields


# ── Clients ──

def connection(spec, device: dict) -> Connection:
    """The connection of a device row whose credentials are already in clear."""
    return Connection(
        hostname=device["hostname"],
        port=(device.get("api_port") or spec.port) if spec.port else None,
        object_name=device.get("group_name") or "",
        block_method=device.get("block_method") or spec.block_methods[0].value,
        settings=settings_of(spec, device),
        secrets=_load(device.get("cloud_credentials")),
    )


def build_client(spec, device: dict):
    """The client of a revealed device row, with its connection security set."""
    conn = connection(spec, device)
    client = apply_security(spec.create_client(conn), device)
    if not spec.tls_optional:
        client.verify_tls = client.verify_ssl = True
    if spec.deploy and spec.deploy.affects_unrelated and not conn.auto_deploy:
        _report_staged(client, spec.deploy.label)
    return client


def _report_staged(client, step: str) -> None:
    """Note every address the client confirmed as staged rather than in force."""
    note = f"{STAGED_PREFIX}not in force until '{step}' is run on the device"

    def wrap(call):
        def staged(ips):
            try:
                result = call(ips)
            except Exception as exc:
                # What a failed call had saved is not in force, and the
                # application records an error's lists as applied
                exc.success, exc.skipped = [], []
                raise
            done = [*result.get("success", []), *result.get("skipped", [])]
            return {**result, "notes": {**(result.get("notes") or {}),
                                        **dict.fromkeys(done, note)}}
        return staged

    client.add_rules_bulk = wrap(client.add_rules_bulk)
    client.remove_rules_bulk = wrap(client.remove_rules_bulk)


def probe(spec, data) -> tuple:
    """``(ok, message)`` of a connection test with the input of the add wizard."""
    values = parse(spec, data)
    device = {
        **values,
        "device_type": spec.device_type,
        "group_name": values["group_name"] or (
            spec.object_name.fallback if spec.object_name else ""),
        "vendor_settings": json.dumps(values["settings"]),
        "cloud_credentials": json.dumps(values["secrets"]),
    }
    try:
        result = build_client(spec, device).probe()
    except Exception as exc:
        logger.warning("Connection test of a %s device failed: %s", spec.device_type,
                       redact(exc, device))
        return False, f"Connection failed: {type(exc).__name__}"
    if result.reachable and result.kind is None:
        return True, "Connection successful — credentials are valid."
    if result.kind == "auth":
        return False, "Login failed: the device is reachable but refused the credentials."
    return False, f"Connection failed: {redact(result.message, device)[:300]}"


# ── What pages show ──

def card(device: dict):
    """What the device card and its dialogs show, or None for a built-in type."""
    spec = vendors.get(device.get("device_type"))
    if spec is None:
        return None
    method = device.get("block_method") or ""
    settings = settings_of(spec, device)
    return {
        "spec": spec,
        "settings": settings,
        "uses_object": spec.uses_object(method),
        "staged": bool(spec.deploy and spec.deploy.affects_unrelated
                       and not settings.get(vendors.AUTO_DEPLOY)),
        "method_label": spec.method(method).label if spec.method(method) else method,
    }


def ui_types() -> dict:
    """What the page scripts need to know about every vendor type."""
    return {spec.device_type: {
        "label": spec.label,
        "stage": spec.stage,
        "icon": spec.icon,
        "logos": list(spec.logo_files()),
        "host": spec.host,
        "default_host": spec.default_host,
        "fields": [{"key": f.key, "label": f.label, "kind": f.kind,
                    "required": f.required} for f in spec.all_fields],
        "deploy": spec.deploy.label if spec.deploy and spec.deploy.affects_unrelated else None,
    } for spec in vendors.all_specs()}
