"""Change a device's Object_Name without a gap in blocking (Requirements 20.9-20.14).

The new object is built, the rules that reference the old one are repointed,
and only then is the old object removed. The device lock is held throughout, so
queued blocks and unblocks wait and apply to the name then in effect.

``managed_devices.rename_state``:
    building    ``pending_name`` is being built; the old name is in effect.
    repointing  rules may reference either name; both are written.
    incomplete  the new name is in effect; ``previous_name`` may still be
                referenced, so both are written.

The only references the app creates are the pfSense floating rules. On every
other device type an existing old object is kept until the user confirms that
the references are updated.
"""
import json
import logging

from clients import vendors
from database import get_db
from services import device_records, lockout, object_names
from services.redaction import reason

logger = logging.getLogger(__name__)

# How long a web request waits for a device that a worker is using
LOCK_WAIT = 30
_AWS_FIELDS = ("cloud_resource_id", "ipv4_group_name", "ipv6_group_name")
_VERSIONS = ("IPV4", "IPV6")
# Juniper and pfSense null routes use no named object
_NULL_ROUTE_TYPES = ("pfsense", "juniper_srx", "juniper_mx")


def name_fields(device_type: str) -> tuple:
    """The ``managed_devices`` columns that hold the Object_Name."""
    return _AWS_FIELDS if device_type == "aws_waf" else ("group_name",)


def _uses_object(device: dict) -> bool:
    kind = device["device_type"]
    spec = vendors.get(kind)
    if spec:
        return spec.supports_rename and spec.uses_object(device.get("block_method"))
    if kind == "pfsense":
        return device.get("block_method") == "floating_rule"
    if kind in _NULL_ROUTE_TYPES:
        return device.get("block_method") != "null_route"
    return kind in object_names.RULES


def _object_names(device: dict) -> tuple:
    """The names of the device's object as they appear on the device."""
    if device["device_type"] != "aws_waf":
        return (device.get("group_name") or "",)
    return tuple(
        device.get(f"ipv{n}_group_name") or f"{device.get('cloud_resource_id')}-ipv{n}"
        for n in (4, 6))


def needed(device: dict, changes: dict) -> bool:
    """True if storing *changes* renames an object on the device."""
    return (_uses_object(device)
            and _object_names(device) != _object_names({**device, **changes}))


def _encode(device: dict, values: dict) -> str:
    if device["device_type"] == "aws_waf":
        return json.dumps({f: values.get(f) or "" for f in _AWS_FIELDS})
    return values["group_name"]


def _overlay(device: dict, stored: str) -> dict:
    """*device* under the name kept in ``pending_name`` or ``previous_name``."""
    if device["device_type"] == "aws_waf":
        return {**device, **json.loads(stored)}
    return {**device, "group_name": stored}


def describe(device: dict, stored: str = None) -> str:
    """The object name of *device*, or of a stored name, for messages."""
    named = _overlay(device, stored) if stored else device
    return ", ".join(_object_names(named))


def _other(device: dict):
    """The device under the second name that must be written too, or None."""
    state = device.get("rename_state")
    stored = (device.get("previous_name") if state == "incomplete"
              else device.get("pending_name") if state == "repointing" else None)
    if not stored or not _uses_object(device):
        return None
    return _overlay(device, stored)


class _BothNames:
    """Writes each change to two objects whose entries are independent values.

    An IP is done only once both objects took it.
    """

    def __init__(self, current, other):
        self._clients = (current, other)

    def add_rules_bulk(self, ip_addresses):
        return self._write("add_rules_bulk", ip_addresses)

    def remove_rules_bulk(self, ip_addresses):
        return self._write("remove_rules_bulk", ip_addresses)

    def _write(self, method, ips):
        results = []
        for client in self._clients:
            try:
                result = getattr(client, method)(ips)
            except Exception as exc:
                exc.success, exc.skipped = [], []
                raise
            if not any(result.get(k) for k in ("success", "failed", "skipped")):
                result = {**result, "success": list(ips)}  # all succeeded
            results.append(result)
        failed, notes = {}, {}
        for result in results:
            for item in result.get("failed", []):
                failed.setdefault(item["ip"] if isinstance(item, dict) else item, item)
            notes.update(result.get("notes") or {})
        ok = {ip for r in results for ip in r.get("success", [])} - set(failed)
        present = set(results[0].get("skipped", [])) & set(results[1].get("skipped", []))
        return {"success": [ip for ip in ips if ip in ok],
                "skipped": [ip for ip in ips if ip in present - ok - set(failed)],
                "failed": list(failed.values()), "notes": notes}


def writer(device: dict, factory):
    """The client to add and remove with, covering both names while needed.

    Clients whose groups share member objects take the second name in
    ``also_names``; removing through two clients would fail on a member that
    the other group still holds.
    """
    client = factory(device)
    other = _other(device)
    if other is None:
        return client
    if hasattr(client, "also_names"):
        client.also_names = (other["group_name"],)
        return client
    return _BothNames(client, factory(other))


def write_alias(client, device: dict, ips: list):
    """Rewrite the whole pfSense alias, and the second one while it is needed."""
    client.ensure_alias_exists(client.alias_name, ips)
    other = _other({**device, "block_method": "floating_rule"})
    if other:
        client.ensure_alias_exists(other["group_name"], ips)


def _load(db_path, device_id) -> dict:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone()
    return dict(row) if row else None


def _store(db_path, device_id, **columns):
    with get_db(db_path) as conn:
        conn.execute(
            f"UPDATE managed_devices SET {', '.join(f'{c} = ?' for c in columns)} "
            "WHERE id = ?", (*columns.values(), device_id))


def _factory(db_path, device: dict, versions=None):
    """The registry factory, limited to the AWS IP sets that are renamed."""
    from services.push_orchestrator import client_factory
    factory = client_factory(device["device_type"], db_path)

    def build(named):
        client = factory(named)
        if device["device_type"] == "aws_waf" and versions:
            client.versions = versions
        return client

    return build


def _changed_versions(old: dict, new: dict) -> tuple:
    if old["device_type"] != "aws_waf":
        return None
    return tuple(v for v, a, b in zip(_VERSIONS, _object_names(old), _object_names(new))
                 if a != b)


def _build(client, device: dict, ips: list):
    """Create the client's object holding *ips*; raise unless all of it is there."""
    if device["device_type"] == "pfsense":
        client.ensure_alias_exists(client.alias_name, ips)
        return
    result = getattr(client, "build_object", client.add_rules_bulk)(ips)
    failed = result.get("failed", [])
    if failed:
        first = failed[0]
        text = first.get("error") if isinstance(first, dict) else first
        raise RuntimeError(f"{len(failed)} IPs were rejected: {text}")
    if ips and not client.object_exists():
        raise RuntimeError("the device did not create the object")


def rename(db_path, device_id: int, changes: dict) -> tuple:
    """Rename the device's object to the names in *changes*.

    Returns:
        ``(ok, message)``. *ok* False means the old name is still in effect.
    """
    from services.push_orchestrator import device_lock
    lock = device_lock(device_id)
    if not lock.acquire(timeout=LOCK_WAIT):
        return False, "The device is busy; the object name was not changed. Try again."
    try:
        return _rename(db_path, device_id, changes)
    finally:
        lock.release()


def _rename(db_path, device_id, changes):
    device = _load(db_path, device_id)
    if device is None:
        return False, "Device not found."
    if device["pending_name"]:
        device = recover(db_path, device)
    if device["decommissioning"]:
        return False, "The device is being removed; the object name was not changed."
    if device["pending_name"] or device["previous_name"]:
        return False, ("An earlier name change of this device is not finished; "
                       "the object name was not changed.")
    updated = {**device, **changes}
    old_name, new_name = describe(device), describe(updated)
    if object_names.overlaps(device["device_type"], old_name, new_name):
        return False, (
            f"Object name not changed, '{old_name}' stays in use: the app adds "
            f"suffixes to object names, so '{old_name}' and '{new_name}' would share "
            "an object on the device. Choose a different name.")
    factory = _factory(db_path, device, _changed_versions(device, updated))

    def refused(why):
        return False, f"Object name not changed, '{old_name}' stays in use: {why}"

    try:
        old, new = factory(device), factory(updated)
        probe = new.probe()
        if not probe.reachable:
            return refused("the device is unreachable.")
        if probe.kind is not None:
            return refused(f"the device could not be checked ({probe.kind} failure).")
        if new.object_exists():
            return refused(f"an object named '{new_name}' already exists on the device.")
    except Exception as exc:
        return refused(f"checking the device failed: {reason(str(exc), device, db_path)}")

    _store(db_path, device_id, pending_name=_encode(device, updated),
           rename_state="building")
    step = "building the new object"
    try:
        lockout.refresh(db_path, device, factory)
        with get_db(db_path) as conn:
            ips = [r["ip_address"] for r in conn.execute(
                "SELECT ip_address FROM block_entries ORDER BY id")]
            ips = lockout.skip_covering(conn, device, ips)[0]
            # Before the write, so that an unblock made meanwhile is sent
            device_records.add_unconfirmed(
                conn, device_id, ips,
                "floating_rule" if device["device_type"] == "pfsense" else None)
        _build(new, device, ips)
        if device["device_type"] == "pfsense":
            step = "repointing the floating rules"
            _store(db_path, device_id, rename_state="repointing")
            old.repoint_floating_rules(old.alias_name, new.alias_name)
    except Exception as exc:
        logger.warning("Name change of device %s failed while %s: %s",
                       device_id, step, reason(str(exc), device, db_path))
        ok, message = refused(f"{step} failed: {reason(str(exc), device, db_path)}")
        if recover(db_path, _load(db_path, device_id))["pending_name"]:
            message += (f" The new object '{new_name}' could not be cleaned up yet; "
                        "this is retried before the next dispatch.")
        return ok, message

    with get_db(db_path) as conn:
        device_records.confirm(conn, device_id, ips)
    _store(db_path, device_id, pending_name=None, rename_state="incomplete",
           previous_name=_encode(device, device),
           **{f: updated[f] for f in name_fields(device["device_type"]) if f in updated})

    try:
        if device["device_type"] == "pfsense":
            old.remove_object()  # pfSense refuses while something refers to it
            gone = True
        else:
            # Other references cannot be listed, so an existing object is kept
            gone = not old.object_exists()
    except Exception as exc:
        logger.warning("Old object of device %s kept: %s",
                       device_id, reason(str(exc), device, db_path))
        gone = False
    if gone:
        _store(db_path, device_id, previous_name=None, rename_state=None)
        return True, f"Object name changed to '{new_name}'."
    return True, (
        f"Name change incomplete. '{new_name}' is in use and the old object "
        f"'{old_name}' is left on the device, still receiving every block and "
        f"unblock. Update the references to '{old_name}' in your rules and "
        f"policies to '{new_name}', then press 'References updated, remove old object'.")


def recover(db_path, device: dict) -> dict:
    """Undo an unfinished name change, keeping the old name (20.10).

    The caller holds the device lock. The change stays pending if rules cannot be
    moved back or the device is unreachable. Returns the reloaded device row.
    """
    if not device or not device.get("pending_name"):
        return device
    device_id = device["id"]
    try:
        updated = _overlay(device, device["pending_name"])
        factory = _factory(db_path, device, _changed_versions(device, updated))
        new = factory(updated)
        if device["rename_state"] == "repointing":
            old = factory(device)
            old.repoint_floating_rules(new.alias_name, old.alias_name)
            _store(db_path, device_id, rename_state="building")
        try:
            if new.object_exists():
                new.remove_object()
        except Exception as exc:
            if not new.probe().reachable:
                raise
            logger.warning("Left the new object '%s' on device %s: %s",
                           describe(updated), device_id, reason(str(exc), device, db_path))
        _store(db_path, device_id, pending_name=None, rename_state=None)
    except Exception as exc:
        logger.warning("Could not undo the name change of device %s: %s",
                       device_id, reason(str(exc), device, db_path))
    return _load(db_path, device_id)


def remove_old(db_path, device_id: int) -> tuple:
    """Remove the old object once the user has updated the references.

    Returns:
        ``(ok, message)``. On failure both names are still written.
    """
    from services.push_orchestrator import device_lock
    lock = device_lock(device_id)
    if not lock.acquire(timeout=LOCK_WAIT):
        return False, "The device is busy. Try again."
    try:
        device = _load(db_path, device_id)
        if not device or device["rename_state"] != "incomplete":
            return False, "This device has no old object to remove."
        previous = _overlay(device, device["previous_name"])
        name = describe(previous)
        try:
            old = _factory(db_path, device, _changed_versions(previous, device))(previous)
            old.remove_object()
            if old.object_exists():
                raise RuntimeError("the object is still there")
        except Exception as exc:
            return False, (f"The old object '{name}' is left on the device: "
                           f"{reason(str(exc), device, db_path)}")
        _store(db_path, device_id, previous_name=None, rename_state=None)
        return True, f"Old object '{name}' removed."
    finally:
        lock.release()
