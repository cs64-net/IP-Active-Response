"""Settings routes for app configuration and floating rule management."""

from clients.net_security import GLOBAL_SETTINGS, apply_security, forget_host_keys
import logging
import threading

from flask import (Blueprint, abort, flash, jsonify, redirect, render_template, request,
                   session, url_for)

from auth import login_required
from config import Config
from database import get_db
from routes import slack_routes, sso_routes
from security import can, key_file_path
from services import access_audit, access_policy, api_docs, lifetime, stored_secrets
from services import device_records, lockout, object_names, object_rename
from services.blocklist_service import BlocklistService
from services.device_manager import DeviceManager
from services.push_orchestrator import device_lock
from services.rules_engine import RulesEngine
from services.server_address import configured_server_url, normalize_server_url, public_url
from services.settings import SETTINGS, clamp, validate_settings
from services.status_monitor import StatusMonitor
from clients.pfsense_client import PfSenseClient

logger = logging.getLogger(__name__)

settings_bp = Blueprint("settings", __name__)



SECTIONS = ("general", "engine", "security", "users", "sso", "slack", "honeypot", "api")


def _section(name):
    return redirect(url_for("settings.section", section=name))


@settings_bp.route("/settings")
@login_required
def index():
    """Send each Role to the first section it can use."""
    if can("settings.section"):
        return _section("general")
    if can("settings.honeypot_section"):
        return _section("honeypot")
    return redirect(url_for("settings.account"))


@settings_bp.route("/settings/account")
@login_required
def account():
    """The one section every User has: their own password."""
    return render_template("settings/account.html", section="account")


@settings_bp.route("/settings/api/docs")
@login_required
def api_docs_page():
    """The external API documentation (Requirements 10.1 to 10.5)."""
    base = (public_url() or request.url_root).rstrip("/")
    return render_template("settings/api_docs.html", section="api", base_url=base,
                           endpoints=api_docs.documentation(base),
                           permissions=access_policy.PERMISSIONS,
                           key_placeholder=api_docs.KEY_PLACEHOLDER,
                           token_placeholder=api_docs.TOKEN_PLACEHOLDER,
                           lifetime=lifetime)


@settings_bp.route("/settings/honeypot")
@login_required
def honeypot_section():
    """The one section a Honeypot_Admin shares with the Admin.

    Its own endpoint, so that the policy can allow it without the others. It
    takes precedence over ``/settings/<section>``.
    """
    return render_template("settings/honeypot.html", section="honeypot",
                           settings={"honeypot_server_url": configured_server_url()})


@settings_bp.route("/settings/<section>")
@login_required
def section(section):
    """One Admin section of Settings, each at its own address."""
    if section not in SECTIONS:
        abort(404)
    try:
        with get_db(Config.DATABASE_PATH) as conn:
            row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
        settings = dict(row) if row else {}
    except Exception as e:
        logger.error("Error fetching app settings: %s", e)
        settings = {}
    settings.update(_engine_values(settings))
    pages = {"sso": sso_routes.page_context, "slack": slack_routes.page_context}
    context = pages[section]() if section in pages else {}

    return render_template(f"settings/{section}.html", section=section, settings=settings,
                           engine_settings=SETTINGS, **context,
                           key_file=key_file_path(Config.SECRET_KEY, Config.DATABASE_PATH))


def _engine_values(row):
    """The engine settings of *row*, each limited to its range."""
    return {name: clamp(name, row.get(name)) for name in SETTINGS}


def _save_settings(db_path, values):
    """Write *values*, whose keys are column names fixed by this module."""
    with get_db(db_path) as conn:
        conn.execute(
            f"UPDATE app_settings SET {', '.join(f'{n} = ?' for n in values)} WHERE id = 1",
            tuple(values.values()),
        )


@settings_bp.route("/settings/update", methods=["POST"])
@login_required
def update():
    """Validate and save the engine settings submitted by the Settings page."""
    # The default object name is on General; every other field is on Engine
    page = "general" if "default_object_name" in request.form else "engine"
    values, errors = validate_settings(request.form, from_form=True)
    # Blank means "leave unchanged". Only new devices get the default.
    default_name = request.form.get("default_object_name", "").strip()
    if default_name:
        error = object_names.validate_default(default_name)
        if error:
            errors.append(error.rstrip("."))
        else:
            values["default_object_name"] = default_name
    if errors:
        values = {}
        flash(f"Settings not saved: {'; '.join(errors)}.", "error")
        return _section(page)

    try:
        if values:
            _save_settings(Config.DATABASE_PATH, values)
        flash("Settings updated successfully.")
    except Exception as e:
        logger.error("Error saving settings: %s", e)
        flash("An unexpected error occurred while saving settings.", "error")

    return _section(page)

@settings_bp.route("/settings/animations", methods=["POST"])
@login_required
def update_animations():
    """Turn the Web UI's animations on or off for everyone (an unchecked box is off)."""
    on = 1 if request.form.get("animations_enabled") else 0
    with get_db(Config.DATABASE_PATH) as conn:
        changed = conn.execute(
            "UPDATE app_settings SET animations_enabled = ? "
            "WHERE id = 1 AND COALESCE(animations_enabled, 0) != ?", (on, on)).rowcount
    if changed:
        access_audit.record(access_audit.CHANGE, f"Turned animations {'on' if on else 'off'}",
                            user=session.get("user"), animations_enabled=bool(on))
    flash(f"Animations turned {'on' if on else 'off'}.")
    return _section("general")


@settings_bp.route("/settings/connection-security", methods=["POST"])
@login_required
def update_connection_security():
    """Save the global TLS / SSH options (unchecked boxes are off)."""
    values = [1 if request.form.get(name) else 0 for name in GLOBAL_SETTINGS]
    with get_db(Config.DATABASE_PATH) as conn:
        conn.execute(
            f"UPDATE app_settings SET {', '.join(f'{n} = ?' for n in GLOBAL_SETTINGS)} WHERE id = 1",
            values,
        )
    flash("Connection security settings saved.")
    return _section("security")


@settings_bp.route("/settings/honeypot-server", methods=["POST"])
@login_required
def update_honeypot_server():
    """Save the address honeypots use to reach this server (blank = browser address)."""
    try:
        url = normalize_server_url(request.form.get("honeypot_server_url", ""), request.host_url)
    except ValueError as e:
        flash(str(e), "error")
        return _section("honeypot")
    with get_db(Config.DATABASE_PATH) as conn:
        conn.execute("UPDATE app_settings SET honeypot_server_url = ? WHERE id = 1", (url,))
    flash(f"Honeypot server address saved: {url}" if url else "Honeypot server address cleared.")
    return _section("honeypot")


@settings_bp.route("/settings/forget-host-keys", methods=["POST"])
@login_required
def forget_ssh_host_keys():
    forget_host_keys()
    flash("Saved SSH host keys removed.")
    return _section("security")


@settings_bp.route("/settings/engine-config")
@login_required
def get_engine_config():
    """Return current engine configuration as JSON."""
    try:
        with get_db(Config.DATABASE_PATH) as conn:
            row = conn.execute("SELECT * FROM app_settings WHERE id = 1").fetchone()
        return jsonify({"success": True, "config": _engine_values(dict(row) if row else {})})
    except Exception as e:
        logger.error("Error fetching engine config: %s", e)
        return jsonify({"success": False, "message": "Failed to fetch engine configuration."}), 500


@settings_bp.route("/settings/engine-config", methods=["POST"])
@login_required
def update_engine_config():
    """Validate and save engine configuration settings."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"success": False, "errors": ["Expected a JSON object"]}), 400

    updates, errors = validate_settings(data)
    if errors:
        return jsonify({"success": False, "errors": errors}), 400

    if not updates:
        return jsonify({"success": True, "message": "No fields to update."})

    try:
        _save_settings(Config.DATABASE_PATH, updates)
        return jsonify({"success": True, "message": "Engine configuration updated."})
    except Exception as e:
        logger.error("Error saving engine config: %s", e)
        return jsonify({"success": False, "message": "Failed to save engine configuration."}), 500



@settings_bp.route("/settings/protected-ranges")
@login_required
def get_protected_ranges():
    """Return current protected IP ranges as JSON list."""
    db_path = Config.DATABASE_PATH
    try:
        with get_db(db_path) as conn:
            row = conn.execute(
                "SELECT protected_ranges FROM app_settings WHERE id = 1"
            ).fetchone()
            raw = row["protected_ranges"] if row and row["protected_ranges"] else ""
            ranges = [r.strip() for r in raw.split("\n") if r.strip()]
        return jsonify({"ranges": ranges})
    except Exception as e:
        logger.error("Error fetching protected ranges: %s", e)
        return jsonify({"ranges": []})


@settings_bp.route("/settings/protected-ranges/add", methods=["POST"])
@login_required
def add_protected_range():
    """Add a single protected IP range."""
    import ipaddress as _ipaddress

    db_path = Config.DATABASE_PATH
    data = request.get_json(silent=True) or {}
    new_range = (data.get("range") or "").strip()

    if not new_range:
        return jsonify({"success": False, "message": "No range provided."})

    try:
        network = _ipaddress.ip_network(new_range, strict=False)
        normalized = str(network)
    except ValueError:
        return jsonify({"success": False, "message": f"Invalid range: '{new_range}'. Use CIDR notation (e.g. 10.0.0.0/8)."})

    try:
        with get_db(db_path) as conn:
            row = conn.execute(
                "SELECT protected_ranges FROM app_settings WHERE id = 1"
            ).fetchone()
            raw = row["protected_ranges"] if row and row["protected_ranges"] else ""
            existing = [r.strip() for r in raw.split("\n") if r.strip()]

            if normalized in existing:
                return jsonify({"success": False, "message": f"Range {normalized} already exists."})

            existing.append(normalized)
            conn.execute(
                "UPDATE app_settings SET protected_ranges = ? WHERE id = 1",
                ("\n".join(existing),),
            )
        return jsonify({"success": True, "message": f"Added {normalized}."})
    except Exception as e:
        logger.error("Error adding protected range: %s", e)
        return jsonify({"success": False, "message": "An unexpected error occurred."})


@settings_bp.route("/settings/protected-ranges/remove", methods=["POST"])
@login_required
def remove_protected_range():
    """Remove a single protected IP range."""
    db_path = Config.DATABASE_PATH
    data = request.get_json(silent=True) or {}
    target = (data.get("range") or "").strip()

    if not target:
        return jsonify({"success": False, "message": "No range provided."})

    try:
        with get_db(db_path) as conn:
            row = conn.execute(
                "SELECT protected_ranges FROM app_settings WHERE id = 1"
            ).fetchone()
            raw = row["protected_ranges"] if row and row["protected_ranges"] else ""
            existing = [r.strip() for r in raw.split("\n") if r.strip()]

            if target not in existing:
                return jsonify({"success": False, "message": f"Range {target} not found."})

            existing = [r for r in existing if r != target]
            conn.execute(
                "UPDATE app_settings SET protected_ranges = ? WHERE id = 1",
                ("\n".join(existing),),
            )
        return jsonify({"success": True, "message": f"Removed {target}."})
    except Exception as e:
        logger.error("Error removing protected range: %s", e)
        return jsonify({"success": False, "message": "An unexpected error occurred."})


def _alias_ips(db_path, device, ips):
    """The IPs of *ips* to write to the pfSense alias of *device* (Requirement 22)."""
    lockout.refresh(db_path, device, None)  # pfSense addresses need no login
    with get_db(db_path) as conn:
        return lockout.skip_covering(conn, device, ips)[0]


def _record_alias_write(db_path, device_id, ips):
    """Commit device records before *ips* are written to the pfSense alias."""
    with get_db(db_path) as conn:
        device_records.add_unconfirmed(conn, device_id, ips, "floating_rule")


@settings_bp.route("/settings/floating-rule/<int:device_id>", methods=["POST"])
@login_required
def create_floating_rule(device_id):
    """Trigger Central Floating Rule creation on specified pfSense device.

    Returns JSON response for async frontend handling.
    """
    db_path = Config.DATABASE_PATH
    device_manager = DeviceManager(db_path=db_path)
    blocklist_service = BlocklistService(db_path=db_path)

    try:
        devices = device_manager.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)

        if device is None:
            return jsonify({"success": False, "message": f"Device {device_id} not found."}), 404

        if device["device_type"] != "pfsense":
            return jsonify({"success": False, "message": "Floating rules can only be created on pfSense devices."}), 400

        # Get all blocked IPs
        blocklist = blocklist_service.get_blocklist()
        blocked_ips = [entry["ip_address"] for entry in blocklist]

        # Create pfSense client and execute
        client = PfSenseClient(
            host=device["hostname"],
            username=device.get("web_username", ""),
            password=stored_secrets.reveal(device, db_path).get("web_password") or "",
            alias_name=device.get("group_name"),
        )
        apply_security(client, device)
        blocked_ips = _alias_ips(db_path, device, blocked_ips)
        _record_alias_write(db_path, device_id, blocked_ips)
        object_rename.write_alias(client, device, blocked_ips)
        client.create_floating_rule(client.alias_name)

        msg = f"Inbound + Outbound floating rules created on {device['hostname']} with {len(blocked_ips)} blocked IP(s)."
        logger.info(msg)
        return jsonify({"success": True, "message": msg})
    except Exception as e:
        logger.error("Error creating floating rule on device %s: %s", device_id, e)
        return jsonify({"success": False, "message": f"Failed to create floating rule: {e}"}), 500


@settings_bp.route("/settings/sync/<int:device_id>", methods=["POST"])
@login_required
def sync_device(device_id):
    """Sync all current blocked IPs to a device via operation_queue."""
    db_path = Config.DATABASE_PATH
    device_manager = DeviceManager(db_path=db_path)

    try:
        devices = device_manager.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)

        if device is None:
            return jsonify({"success": False, "message": f"Device {device_id} not found."}), 404

        engine = RulesEngine(db_path=db_path)
        operation_id = engine.onboard_device(device_id)

        return jsonify({
            "success": True,
            "message": f"Sync queued for {device['hostname']}. Check Operations Log for progress.",
            "operation_id": operation_id,
        })
    except Exception as e:
        logger.error("Error syncing device %s: %s", device_id, e)
        return jsonify({"success": False, "message": f"Sync failed: {e}"}), 500


@settings_bp.route("/settings/refresh-all", methods=["POST"])
@login_required
def refresh_all():
    """Health check + queue blocklist sync for all online devices via operation_queue."""
    db_path = Config.DATABASE_PATH
    device_manager = DeviceManager(db_path=db_path)
    monitor = StatusMonitor(db_path=db_path)

    try:
        devices = device_manager.get_all_devices()
        if not devices:
            return jsonify({"success": True, "message": "No devices registered.", "results": []})

        # Health check all devices
        health_results = monitor.check_all_devices()

        # Queue sync for online devices via operation_queue
        online_devices = [d for d in devices if health_results.get(d["id"]) == "online"]
        engine = RulesEngine(db_path=db_path)
        for device in online_devices:
            engine.onboard_device(device["id"])

        online = sum(1 for s in health_results.values() if s == "online")
        offline = sum(1 for s in health_results.values() if s == "offline")
        sync_msg = f" Sync queued for {len(online_devices)} online device(s)." if online_devices else ""

        return jsonify({
            "success": True,
            "message": f"Health check: {online} online, {offline} offline.{sync_msg}",
            "online": online,
            "offline": offline,
            "syncing": len(online_devices),
        })
    except Exception as e:
        logger.error("Error in refresh-all: %s", e)
        return jsonify({"success": False, "message": f"Refresh failed: {e}"}), 500


@settings_bp.route("/settings/setup-device/<int:device_id>", methods=["POST"])
@login_required
def setup_device(device_id):
    """Test connectivity, optionally create floating rules, and sync blocklist."""
    db_path = Config.DATABASE_PATH
    device_manager = DeviceManager(db_path=db_path)
    blocklist_service = BlocklistService(db_path=db_path)
    monitor = StatusMonitor(db_path=db_path)

    try:
        devices = device_manager.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)
        if device is None:
            return jsonify({"success": False, "message": f"Device {device_id} not found."}), 404

        steps = []

        # Step 1: Test connectivity
        status = monitor.check_and_record(device)
        steps.append({"step": "Connectivity Test", "success": status == "online", "message": f"Device is {status}."})

        if status != "online":
            return jsonify({"success": False, "message": "Device is offline.", "steps": steps})

        data = request.get_json(silent=True) or {}
        create_rules = data.get("create_floating_rules", False)
        sync_blocklist = data.get("sync_blocklist", False)

        # Step 2: Create floating rules if pfSense + floating_rule
        if create_rules and device["device_type"] == "pfsense" and device.get("block_method") == "floating_rule":
            try:
                blocklist = blocklist_service.get_blocklist()
                blocked_ips = [entry["ip_address"] for entry in blocklist]
                client = PfSenseClient(
                    host=device["hostname"],
                    username=device.get("web_username", ""),
                    password=stored_secrets.reveal(device, db_path).get("web_password") or "",
                    alias_name=device.get("group_name"),
                )
                apply_security(client, device)
                blocked_ips = _alias_ips(db_path, device, blocked_ips)
                _record_alias_write(db_path, device_id, blocked_ips)
                object_rename.write_alias(client, device, blocked_ips)
                client.create_floating_rule(client.alias_name)
                steps.append({"step": "Floating Rules", "success": True, "message": f"Floating rules created with {len(blocked_ips)} IP(s)."})
            except Exception as e:
                steps.append({"step": "Floating Rules", "success": False, "message": str(e)})

        # Step 3: Sync blocklist via operation_queue
        if sync_blocklist:
            try:
                engine = RulesEngine(db_path=db_path)
                operation_id = engine.onboard_device(device_id)
                steps.append({"step": "Blocklist Sync", "success": True, "message": f"Sync queued (operation {operation_id[:8]}...). Check Operations Log."})
            except Exception as e:
                steps.append({"step": "Blocklist Sync", "success": False, "message": str(e)})

        all_ok = all(s["success"] for s in steps)
        return jsonify({"success": all_ok, "steps": steps, "message": "Setup complete." if all_ok else "Setup completed with issues."})
    except Exception as e:
        logger.error("Error in setup-device %s: %s", device_id, e)
        return jsonify({"success": False, "message": f"Setup failed: {e}"}), 500


@settings_bp.route("/settings/switch-block-method/<int:device_id>", methods=["POST"])
@login_required
def switch_block_method(device_id):
    """Switch a pfSense device between floating_rule and null_route block methods.

    The new method is saved only if every step succeeds. Otherwise the current
    one is kept and its rules are queued again (Requirements 12.12, 12.13).
    - floating_rule → null_route: remove floating rules + alias, queue the routes
    - null_route → floating_rule: create alias + floating rules, remove owned routes
    """
    db_path = Config.DATABASE_PATH

    def refused(message, status):
        return jsonify({"success": False, "message": message}), status

    try:
        logger.info("switch_block_method called for device %s", device_id)
        devices = DeviceManager(db_path=db_path).get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)
        if device is None:
            return refused(f"Device {device_id} not found.", 404)

        if device["device_type"] != "pfsense":
            return refused("Block method switching is only for pfSense devices.", 400)

        data = request.get_json(silent=True) or {}
        new_method = data.get("new_method", "").strip()
        cleanup_old = data.get("cleanup_old", True)
        if new_method not in ("null_route", "floating_rule"):
            return refused("Invalid block method.", 400)

        # Queued sends wait, and then run under the method in effect
        lock = device_lock(device_id)
        if not lock.acquire(timeout=object_rename.LOCK_WAIT):
            return refused("The device is busy; the block method was not changed. Try again.", 409)
        try:
            with get_db(db_path) as conn:
                row = conn.execute(
                    "SELECT * FROM managed_devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                return refused(f"Device {device_id} not found.", 404)
            device = object_rename.recover(db_path, dict(row))
            old_method = device.get("block_method") or "null_route"
            if old_method == new_method:
                return jsonify({"success": True, "message": "Block method is already set to " + new_method + "."})
            if device["decommissioning"]:
                return refused("The device is being removed; the block method was not changed.", 409)
            if device["pending_name"]:
                return refused("A name change of this device is not finished; "
                               "the block method was not changed.", 409)
            # Null routes write no alias, so the old one would never be updated again
            if new_method == "null_route" and device["rename_state"] == "incomplete":
                return refused(
                    f"The old object '{object_rename.describe(device, device['previous_name'])}' "
                    "is still on the device. Press 'References updated, remove old object' "
                    "before switching to Null Route.", 409)

            client = PfSenseClient(
                host=device["hostname"],
                username=device.get("web_username", ""),
                password=stored_secrets.reveal(device, db_path).get("web_password") or "",
                alias_name=device.get("group_name"),
            )
            apply_security(client, device)
            probe = client.probe()
            if not probe.reachable or probe.kind is not None:
                why = ("the device is unreachable" if not probe.reachable
                       else f"the device could not be checked ({probe.kind} failure)")
                return refused(f"Block method not changed: {why}.", 503)

            logger.info("Switching device %s from %s to %s (cleanup_old=%s)",
                        device_id, old_method, new_method, cleanup_old)
            return _switch_method(db_path, device, client, new_method, cleanup_old)
        finally:
            lock.release()
    except Exception as e:
        logger.error("Error switching block method for device %s: %s", device_id, e)
        return jsonify({"success": False, "message": f"Switch failed: {e}"}), 500


def _switch_method(db_path, device, client, new_method, cleanup_old):
    """Run the steps of a block method switch. The caller holds the device lock."""
    device_id = device["id"]
    old_method = device.get("block_method") or "null_route"
    steps = []

    def run(name, action):
        """Run one step; *action* returns its message. True if it succeeded."""
        try:
            steps.append({"step": name, "success": True, "message": action()})
        except Exception as e:
            logger.warning("Step %s of the method switch of device %s failed: %s",
                           name, device_id, e)
            steps.append({"step": name, "success": False, "message": str(e)})
        return steps[-1]["success"]

    with get_db(db_path) as conn:
        listed = [r["ip_address"] for r in conn.execute(
            "SELECT ip_address FROM block_entries ORDER BY id")]
        # Unblocked IPs that may still be on the device are removed here too
        recorded = [r["ip"] for r in conn.execute(
            "SELECT ip FROM device_records WHERE device_id = ?", (device_id,))]
        # Committed before the device changes: nothing counts as applied until
        # the queued sync has confirmed it
        device_records.unconfirm(conn, device_id)
    on_device = list(dict.fromkeys(recorded + listed))
    removed = []  # IPs confirmed to be gone from the old method

    if new_method == "floating_rule":
        def create_alias():
            ips = _alias_ips(db_path, device, listed)
            _record_alias_write(db_path, device_id, ips)
            object_rename.write_alias(client, device, ips)
            return f"Alias created with {len(ips)} IP(s)."

        def create_rules():
            client.create_floating_rule(client.alias_name)
            return "Floating rules created."

        def remove_routes():
            # Owned routes the records and blocklist no longer name go too
            owned = [str(r.network) for r in client.get_route_table().routes() if r.owned]
            result = client.remove_null_routes_bulk(list(dict.fromkeys(on_device + owned)))
            if result["failed"]:
                raise RuntimeError(
                    f"{len(result['failed'])} null route(s) could not be removed: "
                    f"{result['failed'][0]['error']}")
            removed.extend(result["success"] + result["skipped"])
            return (f"Removed null routes for {len(result['success'])} IP(s). "
                    f"{len(result.get('notes') or {})} manual route(s) left in place.")

        # The new rules are in place before the routes go, so there is no gap
        if run("create_alias", create_alias) and run("create_floating_rules", create_rules):
            if cleanup_old:
                run("remove_null_routes", remove_routes)
            else:
                steps.append({"step": "skip_cleanup", "success": True, "message": "Old null routes left in place."})

    elif cleanup_old:
        def remove_rules():
            client.remove_floating_rules(client.alias_name)
            return "Floating rules removed."

        def remove_alias():
            client.remove_alias(client.alias_name)
            removed.extend(on_device)
            return "Alias removed."

        if not (run("remove_floating_rules", remove_rules) and run("remove_alias", remove_alias)):
            def restore_rules():
                ips = _alias_ips(db_path, device, listed)
                _record_alias_write(db_path, device_id, ips)
                object_rename.write_alias(client, device, ips)
                client.create_floating_rule(client.alias_name)
                return "Floating rules restored."

            run("restore_floating_rules", restore_rules)
    else:
        steps.append({"step": "skip_cleanup", "success": True, "message": "Old floating rules and alias left in place."})

    all_ok = all(s["success"] for s in steps)
    with get_db(db_path) as conn:
        if all_ok:
            conn.execute(
                "UPDATE managed_devices SET block_method = ? WHERE id = ?",
                (new_method, device_id))
            device_records.delete_records(conn, device_id, removed, old_method)
        # After a failure each record still names both methods, so an unblock
        # removes both
        device_records.unconfirm(conn, device_id)

    # Queued after the method is settled, so the worker sends under it
    RulesEngine(db_path=db_path).onboard_device(device_id)
    if all_ok and new_method == "null_route" and listed:
        steps.append({"step": "create_null_routes", "success": True, "message": f"Sync queued for {len(listed)} IP(s). Check Operations Log."})

    return jsonify({
        "success": all_ok,
        "steps": steps,
        "message": (f"Switched to {new_method}." if all_ok else
                    f"Switch failed; {old_method} stays in use and its rules are queued again."),
    })
