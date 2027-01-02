"""Device management routes for adding, editing, removing, and testing devices."""

from clients import vendors
from clients.net_security import apply_security
import json
import logging

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from auth import login_required
from config import Config
from database import get_db
from services import (connectivity, lockout, manual_retry, object_names,
                      object_rename, paging, pending_work, settings, stored_secrets,
                      vendor_devices)
from services.device_manager import API_KEY_TYPES, DeviceManager, CLOUD_CREDENTIAL_KEYS
from services.rules_engine import RulesEngine

logger = logging.getLogger(__name__)

devices_bp = Blueprint("devices", __name__)


# Device cards per page above the Summary_Threshold; fills the four-column grid
CARDS_PER_PAGE = 24


def _card_page(devices, args):
    """The matching page of *devices* and what the pager needs."""
    search = args.get("search", "").strip()
    matches = [d for d in devices
               if search.casefold() in f"{d.get('friendly_name') or ''}\n{d['hostname']}".casefold()]
    pages = max(1, -(-len(matches) // CARDS_PER_PAGE))
    page = min(max(args.get("page", 1, type=int), 1), pages)
    shown = matches[(page - 1) * CARDS_PER_PAGE:page * CARDS_PER_PAGE]
    return shown, {"search": search, "page": page, "pages": pages, "total": len(matches),
                   "all_ids": [d["id"] for d in devices]}


@devices_bp.route("/devices")
@login_required
def devices_page():
    """Render the dedicated devices management page."""
    db_path = Config.DATABASE_PATH
    device_manager = DeviceManager(db_path=db_path)
    devices = device_manager.get_all_devices()
    with get_db(db_path) as conn:
        default_object_name = object_names.default_name(conn)
        threshold = settings.read_setting(conn, "status_summary_threshold")
    counts = {"total": len(devices),
              "online": sum(d["status"] == "online" for d in devices),
              "offline": sum(d["status"] == "offline" for d in devices)}
    pager = None
    if len(devices) > threshold:  # Requirement 27: search and page the cards
        devices, pager = _card_page(devices, request.args)
    for device in devices:
        device["unreadable"] = stored_secrets.unreadable(device, db_path)
        device["protected"] = (None if lockout.is_cloud(device["device_type"])
                               else lockout.cached(device))
        device["vendor"] = vendor_devices.card(device)
        if device["rename_state"] == "incomplete":
            device["old_object_name"] = object_rename.describe(
                device, device["previous_name"])
    return render_template("devices.html", devices=devices, counts=counts, pager=pager,
                           default_object_name=default_object_name)


_DEVICE_STATES = ("online", "offline", "unknown")
# Any other stored status counts as unknown
_STATE = "CASE WHEN status IN ('online', 'offline') THEN status ELSE 'unknown' END"
_NAME = "COALESCE(NULLIF(friendly_name, ''), hostname)"
_STATUS_VIEW = paging.View(
    sorts={"name": _NAME, "state": _STATE},
    default_sort="name",
    search=(_NAME, "hostname"),
    filters={"state": (_STATE, _DEVICE_STATES)},
    key="id",
)


@devices_bp.route("/api/devices/status")
@login_required
def device_status():
    """Return one page of devices and the number of devices in each state.

    ``pending_count`` is the number of IPs with Pending_Work. ``sync`` holds the
    Initial_Sync counts and state, and is None once every listed IP is applied.
    ``offline_since`` and ``next_check_at`` (UTC) are set for offline devices.
    """
    query = paging.parse(request.args, _STATUS_VIEW)
    with get_db(Config.DATABASE_PATH) as conn:
        result = paging.fetch(
            conn, query,
            columns=f"""id, {_NAME} AS name, hostname, device_type, {_STATE} AS state,
                CASE WHEN status = 'offline' THEN offline_since END AS offline_since,
                CASE WHEN status = 'offline' THEN next_check_at END AS next_check_at,
                decommissioning""",
            source="managed_devices",
        )
        states = dict.fromkeys(_DEVICE_STATES, 0)
        states.update(conn.execute(
            f"SELECT {_STATE}, COUNT(*) FROM managed_devices GROUP BY 1").fetchall())
        pending, applied = pending_work.device_counts(conn)
        # Listed IPs confirmed per device, so that complete devices need no further query
        listed = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
        for device in result["items"]:
            device["pending_count"] = pending.get(device["id"], 0)
            # A device being removed has no Initial_Sync to report
            complete = device.pop("decommissioning") or applied.get(device["id"], 0) == listed
            sync = None if complete else pending_work.sync_status(conn, device["id"])
            device["sync"] = sync if sync and sync["state"] else None
    return jsonify({**result, "states": states})


@devices_bp.route("/devices/add", methods=["POST"])
@login_required
def add_device():
    """Parse form and add a pfSense or Linux device. Returns JSON for AJAX, redirect for forms."""
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)
    device_type = request.form.get("device_type", "").strip()
    wants_json = request.accept_mimetypes.best == "application/json" or request.headers.get("X-Requested-With") == "XMLHttpRequest"

    try:
        device = None
        spec = vendors.get(device_type)
        if spec:
            device = dm.add_vendor(spec, request.form)
            msg = f"{spec.label} device {device['hostname']} added successfully."
        elif device_type == "pfsense":
            hostname = request.form.get("hostname", "").strip()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "").strip()
            block_method = request.form.get("block_method", "floating_rule").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_pfsense(hostname, username, password, block_method, friendly_name,
                                    group_name=request.form.get("group_name", ""))
            msg = f"pfSense device {hostname} added successfully."
        elif device_type == "linux":
            hostname = request.form.get("hostname", "").strip()
            port = int(request.form.get("port", 22))
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "").strip() or None
            key_path = request.form.get("key_path", "").strip() or None
            friendly_name = request.form.get("friendly_name", "").strip()
            ssh_key = request.form.get("ssh_key", "").strip() or ""
            sudo_password = request.form.get("sudo_password", "").strip() or ""
            device = dm.add_linux(hostname, port, username, password, key_path, friendly_name, ssh_key, sudo_password=sudo_password)
            msg = f"Linux device {hostname} added successfully."
        elif device_type == "cisco_ios":
            hostname = request.form.get("hostname", "").strip()
            port = int(request.form.get("ssh_port", 22))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            enable_password = request.form.get("enable_password", "").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_cisco_ios(hostname, port, username, password, enable_password, acl_name=group_name, friendly_name=friendly_name)
            msg = f"Cisco IOS device {hostname} added successfully."
        elif device_type == "cisco_asa":
            hostname = request.form.get("hostname", "").strip()
            port = int(request.form.get("ssh_port", 22))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            enable_password = request.form.get("enable_password", "").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_cisco_asa(hostname, port, username, password, enable_password, object_group_name=group_name, friendly_name=friendly_name)
            msg = f"Cisco ASA device {hostname} added successfully."
        elif device_type == "fortinet":
            hostname = request.form.get("hostname", "").strip()
            connection_protocol = request.form.get("connection_protocol", "ssh").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            if connection_protocol == "https":
                api_key = request.form.get("api_key", "").strip()
                api_port = int(request.form.get("api_port", 443))
                device = dm.add_fortinet(hostname, 22, "", "", address_group_name=group_name, friendly_name=friendly_name, connection_protocol="https", api_key=api_key, api_port=api_port)
            else:
                port = int(request.form.get("ssh_port", 22))
                username = request.form.get("ssh_username", "").strip()
                password = request.form.get("ssh_password", "").strip()
                device = dm.add_fortinet(hostname, port, username, password, address_group_name=group_name, friendly_name=friendly_name, connection_protocol="ssh")
            msg = f"Fortinet device {hostname} added successfully."
        elif device_type == "palo_alto":
            hostname = request.form.get("hostname", "").strip()
            connection_protocol = request.form.get("connection_protocol", "ssh").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            if connection_protocol == "https":
                api_key = request.form.get("api_key", "").strip()
                api_port = int(request.form.get("api_port", 443))
                device = dm.add_palo_alto(hostname, 22, "", "", address_group_name=group_name, friendly_name=friendly_name, connection_protocol="https", api_key=api_key, api_port=api_port)
            else:
                port = int(request.form.get("ssh_port", 22))
                username = request.form.get("ssh_username", "").strip()
                password = request.form.get("ssh_password", "").strip()
                device = dm.add_palo_alto(hostname, port, username, password, address_group_name=group_name, friendly_name=friendly_name, connection_protocol="ssh")
            msg = f"Palo Alto device {hostname} added successfully."
        elif device_type == "unifi":
            hostname = request.form.get("hostname", "").strip()
            api_port = int(request.form.get("api_port", 443))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_unifi(hostname, api_port, username, password, network_list_name=group_name, friendly_name=friendly_name)
            msg = f"UniFi device {hostname} added successfully."
        elif device_type == "juniper_srx":
            hostname = request.form.get("hostname", "").strip()
            port = int(request.form.get("ssh_port", 22))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            group_name = request.form.get("group_name", "").strip()
            block_method = request.form.get("block_method", "address_group").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_juniper_srx(hostname, port, username, password, address_group_name=group_name, block_method=block_method, friendly_name=friendly_name)
            msg = f"Juniper SRX device {hostname} added successfully."
        elif device_type == "juniper_mx":
            hostname = request.form.get("hostname", "").strip()
            port = int(request.form.get("ssh_port", 22))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            group_name = request.form.get("group_name", "").strip()
            block_method = request.form.get("block_method", "address_group").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_juniper_mx(hostname, port, username, password, address_group_name=group_name, block_method=block_method, friendly_name=friendly_name)
            msg = f"Juniper MX device {hostname} added successfully."
        elif device_type == "checkpoint":
            hostname = request.form.get("hostname", "").strip()
            api_port = int(request.form.get("api_port", 443))
            username = request.form.get("ssh_username", "").strip()
            password = request.form.get("ssh_password", "").strip()
            domain = request.form.get("domain", "").strip()
            group_name = request.form.get("group_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_checkpoint(hostname, api_port, username, password, domain=domain, object_group_name=group_name, friendly_name=friendly_name)
            msg = f"Check Point device {hostname} added successfully."
        elif device_type == "aws_waf":
            hostname = request.form.get("hostname", "").strip()
            access_key = request.form.get("access_key", "").strip()
            secret_key = request.form.get("secret_key", "").strip()
            region = request.form.get("region", "").strip()
            ip_set_name = request.form.get("ip_set_name", "").strip()
            ip_set_scope = request.form.get("ip_set_scope", "REGIONAL").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            ipv4_ip_set_name = request.form.get("ipv4_ip_set_name", "").strip()
            ipv6_ip_set_name = request.form.get("ipv6_ip_set_name", "").strip()
            device = dm.add_aws_waf(hostname, access_key, secret_key, region, ip_set_name, ip_set_scope, friendly_name, ipv4_ip_set_name=ipv4_ip_set_name, ipv6_ip_set_name=ipv6_ip_set_name)
            msg = f"AWS WAF device {hostname} added successfully."
        elif device_type == "azure_nsg":
            hostname = request.form.get("hostname", "").strip()
            tenant_id = request.form.get("tenant_id", "").strip()
            client_id = request.form.get("client_id", "").strip()
            client_secret = request.form.get("client_secret", "").strip()
            subscription_id = request.form.get("subscription_id", "").strip()
            resource_group = request.form.get("resource_group", "").strip()
            nsg_name = request.form.get("nsg_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_azure_nsg(hostname, tenant_id, client_id, client_secret, subscription_id, resource_group, nsg_name, friendly_name)
            msg = f"Azure NSG device {hostname} added successfully."
        elif device_type == "gcp_firewall":
            hostname = request.form.get("hostname", "").strip()
            service_account_json = request.form.get("service_account_json", "").strip()
            project_id = request.form.get("project_id", "").strip()
            network_name = request.form.get("network_name", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_gcp_firewall(hostname, service_account_json, project_id, network_name, friendly_name)
            msg = f"GCP Firewall device {hostname} added successfully."
        elif device_type == "oci_nsg":
            hostname = request.form.get("hostname", "").strip()
            tenancy_ocid = request.form.get("tenancy_ocid", "").strip()
            user_ocid = request.form.get("user_ocid", "").strip()
            api_key_pem = request.form.get("api_key_pem", "").strip()
            fingerprint = request.form.get("fingerprint", "").strip()
            region = request.form.get("region", "").strip()
            nsg_ocid = request.form.get("nsg_ocid", "").strip()
            friendly_name = request.form.get("friendly_name", "").strip()
            device = dm.add_oci_nsg(hostname, tenancy_ocid, user_ocid, api_key_pem, fingerprint, region, nsg_ocid, friendly_name)
            msg = f"OCI NSG device {hostname} added successfully."
        else:
            if wants_json:
                return jsonify({"success": False, "message": "Invalid device type."}), 400
            flash("Invalid device type.", "error")
            return redirect(url_for("devices.devices_page"))

        # Trigger full blocklist sync for the new device
        engine = RulesEngine(db_path=db_path)
        operation_id = engine.onboard_device(device["id"])

        if wants_json:
            return jsonify({"success": True, "message": msg, "device_id": device["id"], "operation_id": operation_id})
        flash(msg)
    except ValueError as e:
        if wants_json:
            return jsonify({"success": False, "message": str(e)}), 400
        flash(str(e), "error")
    except Exception as e:
        logger.error("Error adding device: %s", e)
        if wants_json:
            return jsonify({"success": False, "message": "An unexpected error occurred while adding the device."}), 500
        flash("An unexpected error occurred while adding the device.", "error")

    return redirect(url_for("devices.devices_page"))


@devices_bp.route("/devices/add-json", methods=["POST"])
@login_required
def add_device_json():
    """Purely JSON-based device add for the AJAX wizard flow."""
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid JSON body."}), 400

    device_type = (data.get("device_type") or "").strip()

    try:
        spec = vendors.get(device_type)
        if spec:
            device = dm.add_vendor(spec, data)
            hostname = device["hostname"]
        elif device_type == "pfsense":
            hostname = (data.get("hostname") or "").strip()
            username = (data.get("username") or "").strip()
            password = (data.get("password") or "").strip()
            block_method = (data.get("block_method") or "floating_rule").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            if not hostname or not username or not password:
                return jsonify({"success": False, "message": "Hostname, username, and password are required."}), 400
            device = dm.add_pfsense(hostname, username, password, block_method, friendly_name,
                                    group_name=data.get("group_name") or "")
        elif device_type == "linux":
            hostname = (data.get("hostname") or "").strip()
            port = int(data.get("port") or 22)
            username = (data.get("username") or "").strip()
            password = (data.get("password") or "").strip() or None
            key_path = (data.get("key_path") or "").strip() or None
            friendly_name = (data.get("friendly_name") or "").strip()
            ssh_key = (data.get("ssh_key") or "").strip() or ""
            sudo_password = (data.get("sudo_password") or "").strip() or ""
            if not hostname or not username:
                return jsonify({"success": False, "message": "Hostname and username are required."}), 400
            device = dm.add_linux(hostname, port, username, password, key_path, friendly_name, ssh_key, sudo_password=sudo_password)
        elif device_type == "cisco_ios":
            hostname = (data.get("hostname") or "").strip()
            port = int(data.get("ssh_port") or 22)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            enable_password = (data.get("enable_password") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_cisco_ios(hostname, port, username, password, enable_password, acl_name=group_name, friendly_name=friendly_name)
        elif device_type == "cisco_asa":
            hostname = (data.get("hostname") or "").strip()
            port = int(data.get("ssh_port") or 22)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            enable_password = (data.get("enable_password") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_cisco_asa(hostname, port, username, password, enable_password, object_group_name=group_name, friendly_name=friendly_name)
        elif device_type == "fortinet":
            hostname = (data.get("hostname") or "").strip()
            connection_protocol = (data.get("connection_protocol") or "ssh").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            if connection_protocol == "https":
                api_key = (data.get("api_key") or "").strip()
                api_port = int(data.get("api_port") or 443)
                device = dm.add_fortinet(hostname, 22, "", "", address_group_name=group_name, friendly_name=friendly_name, connection_protocol="https", api_key=api_key, api_port=api_port)
            else:
                port = int(data.get("ssh_port") or 22)
                username = (data.get("ssh_username") or "").strip()
                password = (data.get("ssh_password") or "").strip()
                device = dm.add_fortinet(hostname, port, username, password, address_group_name=group_name, friendly_name=friendly_name, connection_protocol="ssh")
        elif device_type == "palo_alto":
            hostname = (data.get("hostname") or "").strip()
            connection_protocol = (data.get("connection_protocol") or "ssh").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            if connection_protocol == "https":
                api_key = (data.get("api_key") or "").strip()
                api_port = int(data.get("api_port") or 443)
                device = dm.add_palo_alto(hostname, 22, "", "", address_group_name=group_name, friendly_name=friendly_name, connection_protocol="https", api_key=api_key, api_port=api_port)
            else:
                port = int(data.get("ssh_port") or 22)
                username = (data.get("ssh_username") or "").strip()
                password = (data.get("ssh_password") or "").strip()
                device = dm.add_palo_alto(hostname, port, username, password, address_group_name=group_name, friendly_name=friendly_name, connection_protocol="ssh")
        elif device_type == "unifi":
            hostname = (data.get("hostname") or "").strip()
            api_port = int(data.get("api_port") or 443)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_unifi(hostname, api_port, username, password, network_list_name=group_name, friendly_name=friendly_name)
        elif device_type == "juniper_srx":
            hostname = (data.get("hostname") or "").strip()
            port = int(data.get("ssh_port") or 22)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            block_method = (data.get("block_method") or "address_group").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_juniper_srx(hostname, port, username, password, address_group_name=group_name, block_method=block_method, friendly_name=friendly_name)
        elif device_type == "juniper_mx":
            hostname = (data.get("hostname") or "").strip()
            port = int(data.get("ssh_port") or 22)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            block_method = (data.get("block_method") or "address_group").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_juniper_mx(hostname, port, username, password, address_group_name=group_name, block_method=block_method, friendly_name=friendly_name)
        elif device_type == "checkpoint":
            hostname = (data.get("hostname") or "").strip()
            api_port = int(data.get("api_port") or 443)
            username = (data.get("ssh_username") or "").strip()
            password = (data.get("ssh_password") or "").strip()
            domain = (data.get("domain") or "").strip()
            group_name = (data.get("group_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_checkpoint(hostname, api_port, username, password, domain=domain, object_group_name=group_name, friendly_name=friendly_name)
        elif device_type == "aws_waf":
            hostname = (data.get("hostname") or "").strip()
            access_key = (data.get("access_key") or "").strip()
            secret_key = (data.get("secret_key") or "").strip()
            region = (data.get("region") or "").strip()
            ip_set_name = (data.get("ip_set_name") or "").strip()
            ip_set_scope = (data.get("ip_set_scope") or "REGIONAL").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            ipv4_ip_set_name = (data.get("ipv4_ip_set_name") or "").strip()
            ipv6_ip_set_name = (data.get("ipv6_ip_set_name") or "").strip()
            device = dm.add_aws_waf(hostname, access_key, secret_key, region, ip_set_name, ip_set_scope, friendly_name, ipv4_ip_set_name=ipv4_ip_set_name, ipv6_ip_set_name=ipv6_ip_set_name)
        elif device_type == "azure_nsg":
            hostname = (data.get("hostname") or "").strip()
            tenant_id = (data.get("tenant_id") or "").strip()
            client_id = (data.get("client_id") or "").strip()
            client_secret = (data.get("client_secret") or "").strip()
            subscription_id = (data.get("subscription_id") or "").strip()
            resource_group = (data.get("resource_group") or "").strip()
            nsg_name = (data.get("nsg_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_azure_nsg(hostname, tenant_id, client_id, client_secret, subscription_id, resource_group, nsg_name, friendly_name)
        elif device_type == "gcp_firewall":
            hostname = (data.get("hostname") or "").strip()
            service_account_json = (data.get("service_account_json") or "").strip()
            project_id = (data.get("project_id") or "").strip()
            network_name = (data.get("network_name") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_gcp_firewall(hostname, service_account_json, project_id, network_name, friendly_name)
        elif device_type == "oci_nsg":
            hostname = (data.get("hostname") or "").strip()
            tenancy_ocid = (data.get("tenancy_ocid") or "").strip()
            user_ocid = (data.get("user_ocid") or "").strip()
            api_key_pem = (data.get("api_key_pem") or "").strip()
            fingerprint = (data.get("fingerprint") or "").strip()
            region = (data.get("region") or "").strip()
            nsg_ocid = (data.get("nsg_ocid") or "").strip()
            friendly_name = (data.get("friendly_name") or "").strip()
            device = dm.add_oci_nsg(hostname, tenancy_ocid, user_ocid, api_key_pem, fingerprint, region, nsg_ocid, friendly_name)
        else:
            return jsonify({"success": False, "message": "Invalid device type."}), 400

        if data.get("ssh_legacy"):
            dm.update_device(device["id"], ssh_legacy=1)

        # Trigger full blocklist sync for the new device
        engine = RulesEngine(db_path=db_path)
        operation_id = engine.onboard_device(device["id"])

        return jsonify({"success": True, "message": f"Device {hostname} added.", "device_id": device["id"], "operation_id": operation_id})
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    except Exception as e:
        logger.error("Error adding device via JSON: %s", e)
        return jsonify({"success": False, "message": "An unexpected error occurred."}), 500


# Prefix of each cloud type's credential inputs in the Edit Device form
_CLOUD_INPUT_PREFIXES = {"aws_waf": "edit_aws_waf_", "azure_nsg": "edit_azure_",
                         "gcp_firewall": "edit_gcp_", "oci_nsg": "edit_oci_"}

# Stored address, port and credential columns
_CONNECTION_FIELDS = (
    "hostname", "ssh_port", "api_port", "cloud_region", "cloud_resource_id",
    "web_username", "web_password", "ssh_username", "ssh_password",
    "ssh_key_path", "ssh_key", "sudo_password", "enable_password",
    "cloud_credentials", "connection_protocol", "vendor_settings",
)


def _retry_after_connection_change(db_path, device_id):
    """Retry the failures that new connection settings may fix."""
    kinds = ("auth", "config")
    try:
        if manual_retry.has_failures(db_path, device_id, kinds):
            manual_retry.retry(db_path, session["user"], "device",
                               device_id=device_id, kinds=kinds)
    except Exception:
        # The device is saved either way
        logger.exception("Retry after editing device %s failed", device_id)


@devices_bp.route("/devices/edit/<int:device_id>", methods=["POST"])
@login_required
def edit_device(device_id):
    """Update device configuration from form fields."""
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)

    with get_db(db_path) as conn:
        row = conn.execute("SELECT * FROM managed_devices WHERE id = ?",
                           (device_id,)).fetchone()
    spec = vendors.get(row["device_type"]) if row else None
    # A vendor type's fields come from its spec, not from the names read below
    form = {} if spec else request.form

    fields = {}
    for key in ("hostname", "web_username", "web_password", "block_method",
                "ssh_username", "ssh_password", "ssh_key_path", "friendly_name",
                "ssh_key", "sudo_password", "enable_password", "group_name",
                "cloud_region", "cloud_resource_id",
                "connection_protocol", "ipv4_group_name", "ipv6_group_name"):
        val = form.get(key, "").strip()
        if val:
            fields[key] = val

    port_val = form.get("ssh_port", "").strip()
    if port_val:
        fields["ssh_port"] = int(port_val)

    api_port_val = form.get("api_port", "").strip()
    if api_port_val:
        fields["api_port"] = int(api_port_val)

    if form.get("verify_identity_present"):
        fields["verify_identity"] = 1 if form.get("verify_identity") else 0
        fields["ssh_legacy"] = 1 if form.get("ssh_legacy") else 0

    # The Edit dialog saves by script before it switches the pfSense block method
    scripted = request.headers.get("X-Requested-With") == "fetch"
    messages = []
    ok = False
    try:
        with get_db(db_path) as conn:
            before = conn.execute(
                "SELECT * FROM managed_devices WHERE id = ?", (device_id,)
            ).fetchone()
        kind = before["device_type"] if before else None
        # A pfSense method change needs rules set up on the firewall, which only
        # /settings/switch-block-method does
        method = fields.pop("block_method", None) if kind == "pfsense" else None
        entered = {}
        if kind in _CLOUD_INPUT_PREFIXES:
            prefix = _CLOUD_INPUT_PREFIXES[kind]
            keys = CLOUD_CREDENTIAL_KEYS[kind]
            if kind == "aws_waf":
                keys = (*keys, "ip_set_scope")
            entered = {key: request.form.get(prefix + key, "") for key in keys}
        elif kind in API_KEY_TYPES:
            entered = {"api_key": request.form.get("api_key", "")}
        if entered:
            credentials = dm.merge_cloud_credentials(device_id, entered)
            if credentials:
                fields["cloud_credentials"] = credentials
        if spec:
            fields = vendor_devices.edit_fields(spec, dict(before), request.form, db_path)
        # Nothing changed on a vendor form is not an error
        updated = dict(before) if spec and not fields else dm.update_device(device_id, **fields)
        ok = True
        messages.append(("Device updated successfully.", "message"))
        if "rename_notice" in updated:
            renamed, message = updated["rename_notice"]
            messages.append((message, "message" if renamed else "error"))
        if method and method != before["block_method"] and not scripted:
            messages.append(("The block method was not changed. Changing it "
                             "needs JavaScript in the browser.", "error"))
        if before and any(before[k] != updated[k] for k in _CONNECTION_FIELDS):
            _retry_after_connection_change(db_path, device_id)
    except ValueError as e:
        messages.append((str(e), "error"))
    except Exception as e:
        logger.error("Error editing device %s: %s", device_id, e)
        messages.append(("An unexpected error occurred while updating the device.", "error"))

    if scripted:
        return (jsonify({"success": ok, "message": " ".join(m for m, _ in messages)}),
                200 if ok else 400)
    for message, category in messages:
        flash(message, category)
    return redirect(url_for("devices.devices_page"))




@devices_bp.route("/devices/remove-old-object/<int:device_id>", methods=["POST"])
@login_required
def remove_old_object(device_id):
    """Finish a name change once the user has updated the references."""
    ok, message = object_rename.remove_old(Config.DATABASE_PATH, device_id)
    flash(message, "message" if ok else "error")
    return redirect(url_for("devices.devices_page"))


@devices_bp.route("/devices/remove/<int:device_id>", methods=["POST"])
@login_required
def remove_device(device_id):
    """Remove a device from the registry, optionally cleaning up rules on the device."""
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)

    # Support JSON body for cleanup option
    cleanup = False
    is_json = request.is_json
    if is_json:
        data = request.get_json(silent=True) or {}
        cleanup = data.get("cleanup", False)

    try:
        # Get device info before deletion (needed for cleanup)
        devices = dm.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)
        if device is None:
            if is_json:
                return jsonify({"success": False, "message": f"Device {device_id} not found."}), 404
            flash("Device not found.", "error")
            return redirect(url_for("devices.devices_page"))

        # Decommission via RulesEngine (handles cleanup and deletion)
        engine = RulesEngine(db_path=db_path)
        operation_id = engine.decommission_device(device_id, cleanup=cleanup)

        msg = "Device removed successfully."
        if cleanup:
            msg = "Device removal with cleanup initiated."

        if is_json:
            return jsonify({"success": True, "message": msg, "operation_id": operation_id})
        flash(msg)
    except ValueError as e:
        if is_json:
            return jsonify({"success": False, "message": str(e)}), 400
        flash(str(e), "error")
    except Exception as e:
        logger.error("Error removing device %s: %s", device_id, e)
        if is_json:
            return jsonify({"success": False, "message": f"Failed to remove device: {e}"}), 500
        flash("An unexpected error occurred while removing the device.", "error")

    return redirect(url_for("devices.devices_page"))


@devices_bp.route("/devices/test/<int:device_id>", methods=["POST"])
@login_required
def test_device(device_id):
    """Test connectivity to a device and return JSON result.

    Logs in through the device's client, so that a refused login and an
    unreachable device get different messages. ``status`` is "online" for
    any reachable device, including one that refuses the login.
    """
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)

    try:
        devices = dm.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)
        if device is None:
            return jsonify({"success": False, "message": f"Device {device_id} not found."}), 404

        device_type = device.get("device_type", "")
        from services.push_orchestrator import client_factory
        factory = client_factory(device_type, db_path)
        if factory is None:
            return jsonify({"success": False, "message": f"No client registered for type '{device_type}'."}), 400
        try:
            probe = factory(device).probe()
        except stored_secrets.SecretError as e:
            return jsonify({"success": False, "message": str(e), "status": device["status"]})
        status = "online" if probe.reachable else "offline"

        # A manual check: it starts Recovery, or takes the device offline
        record = (connectivity.record_reached if probe.reachable
                  else connectivity.record_unreachable)
        record(device_id, by_call=False, db_path=db_path)

        success = probe.reachable and probe.kind is None
        if success:
            message = "Connection successful."
        elif not probe.reachable:
            message = "Connection failed: device is unreachable."
        elif probe.kind == "auth":
            message = "Login failed: the device is reachable but refused the credentials."
        else:
            message = "Connection failed."
        return jsonify({"success": success, "message": message, "status": status})
    except Exception as e:
        logger.error("Error testing device %s: %s", device_id, e)
        return jsonify({"success": False, "message": str(e)}), 500

@devices_bp.route("/devices/sync/<int:device_id>", methods=["POST"])
@login_required
def sync_device(device_id):
    """Trigger blocklist sync for a single device and return JSON result."""
    db_path = Config.DATABASE_PATH
    dm = DeviceManager(db_path=db_path)

    try:
        devices = dm.get_all_devices()
        device = next((d for d in devices if d["id"] == device_id), None)
        if device is None:
            return jsonify({"success": False, "message": "Device not found"}), 404

        engine = RulesEngine(db_path=db_path)
        engine.onboard_device(device_id)

        return jsonify({"success": True, "message": "Blocklist synced successfully"})
    except Exception as e:
        logger.error("Error syncing device %s: %s", device_id, e)
        return jsonify({"success": False, "message": f"Sync failed: {e}"}), 500


@devices_bp.route("/devices/validate-credentials", methods=["POST"])
@login_required
def validate_credentials():
    """Validate device credentials before adding. Returns JSON."""
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"success": False, "message": "Invalid request."}), 400

    device_type = (data.get("device_type") or "").strip()
    hostname = (data.get("hostname") or "").strip()

    # A vendor type may have a default address, which its validation applies
    if not hostname and not vendors.get(device_type):
        return jsonify({"success": False, "message": "Hostname is required."}), 400

    try:
        spec = vendors.get(device_type)
        if spec:
            try:
                ok, message = vendor_devices.probe(spec, data)
            except ValueError as e:
                return jsonify({"success": False, "message": str(e)}), 400
            return jsonify({"success": ok, "message": message}), 200 if ok else 400

        if device_type == "pfsense":
            username = (data.get("username") or "").strip()
            password = (data.get("password") or "").strip()
            if not username or not password:
                return jsonify({"success": False, "message": "Username and password are required."}), 400

            from clients.pfsense_client import PfSenseClient, PfSenseError
            client = PfSenseClient(host=hostname, username=username, password=password)
            apply_security(client, data)
            try:
                client.login(timeout=10)
                return jsonify({"success": True, "message": "Login successful — credentials are valid."})
            except PfSenseError as e:
                return jsonify({"success": False, "message": f"Login failed: {e}"}), 400

        elif device_type == "linux":
            username = (data.get("username") or "").strip()
            password = (data.get("password") or "").strip() or None
            ssh_key = (data.get("ssh_key") or "").strip() or None
            port = int(data.get("port") or 22)

            if not username:
                return jsonify({"success": False, "message": "SSH username is required."}), 400
            if not password and not ssh_key:
                return jsonify({"success": False, "message": "SSH password or key is required."}), 400

            from clients.linux_client import LinuxClient, LinuxClientError
            client = LinuxClient(host=hostname, port=port, username=username,
                                 password=password, key_content=ssh_key)
            apply_security(client, data)
            try:
                ssh = client._get_ssh_client()
                ssh.close()
                return jsonify({"success": True, "message": "SSH connection successful — credentials are valid."})
            except LinuxClientError as e:
                return jsonify({"success": False, "message": f"SSH connection failed: {e}"}), 400
            except Exception as e:
                return jsonify({"success": False, "message": f"Connection failed: {e}"}), 400

        elif device_type in ("cisco_ios", "cisco_asa", "unifi", "juniper_srx", "juniper_mx"):
            from services.push_orchestrator import CLIENT_REGISTRY
            # Build a device dict from the submitted data
            dev = {
                "hostname": hostname,
                "ssh_port": int(data.get("ssh_port") or 22),
                "ssh_username": (data.get("ssh_username") or "").strip(),
                "ssh_password": (data.get("ssh_password") or "").strip(),
                "enable_password": (data.get("enable_password") or "").strip(),
                "group_name": (data.get("group_name") or "SOC_BLOCKLIST").strip(),
                "api_port": int(data.get("api_port") or 443),
            }
            factory = CLIENT_REGISTRY.get(device_type)
            if factory is None:
                return jsonify({"success": False, "message": f"No client for type '{device_type}'."}), 400
            try:
                client = factory(dev)
                healthy = client.check_health()
                if healthy:
                    return jsonify({"success": True, "message": "Connection successful — credentials are valid."})
                else:
                    return jsonify({"success": False, "message": "Connection failed — check credentials and connectivity."}), 400
            except Exception as e:
                return jsonify({"success": False, "message": f"Connection failed: {e}"}), 400

        elif device_type in ("fortinet", "palo_alto"):
            from services.push_orchestrator import CLIENT_REGISTRY
            connection_protocol = (data.get("connection_protocol") or "ssh").strip()
            dev = {
                "hostname": hostname,
                "device_type": device_type,
                "ssh_port": int(data.get("ssh_port") or 22),
                "ssh_username": (data.get("ssh_username") or "").strip(),
                "ssh_password": (data.get("ssh_password") or "").strip(),
                "group_name": (data.get("group_name") or "SOC_BLOCKLIST").strip(),
                "api_port": int(data.get("api_port") or 443),
                "connection_protocol": connection_protocol,
                "cloud_credentials": "",
            }
            if connection_protocol == "https":
                import json as _json
                dev["cloud_credentials"] = _json.dumps({"api_key": (data.get("api_key") or "").strip()})
            factory = CLIENT_REGISTRY.get(device_type)
            if factory is None:
                return jsonify({"success": False, "message": f"No client for type '{device_type}'."}), 400
            try:
                client = factory(dev)
                healthy = client.check_health()
                if healthy:
                    return jsonify({"success": True, "message": "Connection successful — credentials are valid."})
                else:
                    return jsonify({"success": False, "message": "Connection failed — check credentials and connectivity."}), 400
            except Exception as e:
                return jsonify({"success": False, "message": f"Connection failed: {e}"}), 400

        elif device_type == "checkpoint":
            from services.push_orchestrator import CLIENT_REGISTRY
            import json as _json
            dev = {
                "hostname": hostname,
                "device_type": "checkpoint",
                "api_port": int(data.get("api_port") or 443),
                "ssh_username": (data.get("ssh_username") or "").strip(),
                "ssh_password": (data.get("ssh_password") or "").strip(),
                "group_name": (data.get("group_name") or "SOC_BLOCKLIST").strip(),
                "cloud_credentials": _json.dumps({"domain": (data.get("domain") or "").strip()}),
            }
            factory = CLIENT_REGISTRY.get("checkpoint")
            if factory is None:
                return jsonify({"success": False, "message": "No client for type 'checkpoint'."}), 400
            try:
                client = factory(dev)
                healthy = client.check_health()
                if healthy:
                    return jsonify({"success": True, "message": "Connection successful — credentials are valid."})
                else:
                    return jsonify({"success": False, "message": "Connection failed — check credentials and connectivity."}), 400
            except Exception as e:
                return jsonify({"success": False, "message": f"Connection failed: {e}"}), 400

        elif device_type in ("aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg"):
            import json as _json
            from services.push_orchestrator import CLIENT_REGISTRY

            # Build a device dict with cloud_credentials JSON matching what
            # the CLIENT_REGISTRY factory functions expect.
            cloud_creds = {}
            cloud_region = ""
            cloud_resource_id = ""

            if device_type == "aws_waf":
                cloud_creds = {
                    "access_key": (data.get("access_key") or "").strip(),
                    "secret_key": (data.get("secret_key") or "").strip(),
                    "ip_set_scope": (data.get("ip_set_scope") or "REGIONAL").strip(),
                }
                cloud_region = (data.get("region") or "").strip()
                cloud_resource_id = (data.get("ip_set_name") or "").strip()
            elif device_type == "azure_nsg":
                cloud_creds = {
                    "tenant_id": (data.get("tenant_id") or "").strip(),
                    "client_id": (data.get("client_id") or "").strip(),
                    "client_secret": (data.get("client_secret") or "").strip(),
                    "subscription_id": (data.get("subscription_id") or "").strip(),
                    "resource_group": (data.get("resource_group") or "").strip(),
                }
                cloud_resource_id = (data.get("nsg_name") or "").strip()
            elif device_type == "gcp_firewall":
                cloud_creds = {
                    "service_account_json": (data.get("service_account_json") or "").strip(),
                    "network_name": (data.get("network_name") or "").strip(),
                }
                cloud_resource_id = (data.get("project_id") or "").strip()
            elif device_type == "oci_nsg":
                cloud_creds = {
                    "tenancy_ocid": (data.get("tenancy_ocid") or "").strip(),
                    "user_ocid": (data.get("user_ocid") or "").strip(),
                    "api_key_pem": (data.get("api_key_pem") or "").strip(),
                    "fingerprint": (data.get("fingerprint") or "").strip(),
                }
                cloud_region = (data.get("region") or "").strip()
                cloud_resource_id = (data.get("nsg_ocid") or "").strip()

            dev = {
                "hostname": hostname,
                "device_type": device_type,
                "cloud_credentials": _json.dumps(cloud_creds),
                "cloud_region": cloud_region,
                "cloud_resource_id": cloud_resource_id,
            }

            factory = CLIENT_REGISTRY.get(device_type)
            if factory is None:
                return jsonify({"success": False, "message": f"No client for type '{device_type}'."}), 400
            try:
                client = factory(dev)
                healthy = client.check_health()
                if healthy:
                    return jsonify({"success": True, "message": "Connection successful — credentials are valid."})
                else:
                    return jsonify({"success": False, "message": "Connection failed — check credentials and connectivity."}), 400
            except Exception as e:
                return jsonify({"success": False, "message": f"Connection failed: {e}"}), 400

        else:
            return jsonify({"success": False, "message": "Invalid device type."}), 400
    except Exception as e:
        logger.error("Error validating credentials: %s", e)
        return jsonify({"success": False, "message": f"Validation error: {e}"}), 500

