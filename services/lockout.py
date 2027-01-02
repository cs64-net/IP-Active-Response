"""Self-lockout protection: the addresses a block must never cover (Requirement 22).

Each on-premises device has up to three kinds of Protected_Address: its
management address, the application's source address as the device sees it, and
its default gateway. Whatever can be determined is protected (22.6). The result
is cached in ``managed_devices.protected_addresses`` as a JSON list of
``{"kind": ..., "address": ...}``. Adds left off a device are stored in
``lockout_skips``; they count as settled until the addresses change.
"""

import ipaddress
import json
import logging
import socket
from urllib.parse import urlsplit

from clients import vendors
from clients.errors import DeviceError
from database import get_db
from services import clock
from services.ip_validation import canonical_ip, ip_variants

logger = logging.getLogger(__name__)

MANAGEMENT, SOURCE, GATEWAY = "management", "source", "gateway"

# No management address, gateway or visible source address
CLOUD_TYPES = ("aws_waf", "azure_nsg", "gcp_firewall", "oci_nsg")

# Types whose client is asked over its connection. Gateway output of the other
# types is unverified, so none is parsed until a transcript is captured.
CLIENT_READERS = ("linux",)
# How the note of a skipped push status starts; the reason follows "skipped: "
NOTE_PREFIX = "skipped: covers "


def is_cloud(device_type: str) -> bool:
    spec = vendors.get(device_type)
    return spec.cloud if spec else device_type in CLOUD_TYPES


def split(ips, protected):
    """Separate the entries that would cover a Protected_Address.

    Args:
        ips: IPs or CIDR ranges.
        protected: Protected_Addresses, as cached records or address strings.

    Returns:
        ``(allowed, skipped)``: a list of entries and a list of
        ``(entry, covered address)``, each in input order.
    """
    addresses = []
    for item in protected:
        text = item["address"] if isinstance(item, dict) else item
        address = _address(text)
        if address is not None:
            addresses.append(address)
    allowed, skipped = [], []
    for ip in ips:
        try:
            network = ipaddress.ip_network(ip, strict=False)
        except ValueError:
            network = None  # not an address, so it covers nothing
        covered = next(
            (a for a in addresses if network is not None and a in network), None)
        if covered is None:
            allowed.append(ip)
        else:
            skipped.append((ip, str(covered)))
    return allowed, skipped


def skip_reason(note) -> str:
    """``covers <kind> <address>`` for the note of a skip, else an empty string."""
    note = note or ""
    return note[len("skipped: "):] if note.startswith(NOTE_PREFIX) else ""


def skip_reasons(conn, device_ids_sql: str, params) -> dict:
    """``{(device_id, ip): reason}`` of the skips of the selected devices.

    Args:
        device_ids_sql: SQL placed inside ``IN (...)``, with *params* bound to it.
    """
    rows = conn.execute(
        f"""SELECT s.device_id, s.ip, s.address, m.protected_addresses
            FROM lockout_skips s JOIN managed_devices m ON m.id = s.device_id
            WHERE s.device_id IN ({device_ids_sql})""", params)
    reasons = {}
    for device_id, ip, address, addresses in rows:
        kinds = {r["address"]: r["kind"]
                 for r in cached({"protected_addresses": addresses})}
        reasons[device_id, ip] = f"covers {kinds.get(address, 'address')} {address}"
    return reasons


def summarize(reasons) -> dict:
    """The count of skips and up to three of their distinct reasons."""
    reasons = list(reasons)
    return {"count": len(reasons), "reasons": sorted(set(reasons))[:3]}


def skip_covering(conn, device: dict, ips):
    """Leave the entries that cover a Protected_Address of *device* off an add.

    Records each in ``lockout_skips`` and notes it on its push status. Failed
    items are not touched: a skip does not resolve them (21.2).

    Args:
        conn: Open database connection; written to without committing.
        device: ``managed_devices`` row with its cached addresses.
        ips: Entries about to be added. Never pass removals.

    Returns:
        ``(allowed, skipped)``, both lists of entries.
    """
    records = cached(device)
    allowed, skipped = split(ips, records)
    kinds = {r["address"]: r["kind"] for r in records}
    now = clock.now().strftime("%Y-%m-%d %H:%M:%S")
    for ip, address in skipped:
        conn.execute(
            "INSERT OR REPLACE INTO lockout_skips (device_id, ip, address) "
            "VALUES (?, ?, ?)", (device["id"], canonical_ip(ip), address))
        spellings = list(ip_variants(ip))
        conn.execute(
            f"""UPDATE push_statuses SET status = 'success', pushed_at = ?,
                       error_message = NULL, note = ?
                WHERE device_id = ? AND block_entry_id IN (
                    SELECT id FROM block_entries
                    WHERE ip_address IN ({",".join("?" for _ in spellings)}))""",
            (now, f"{NOTE_PREFIX}{kinds.get(address, 'address')} {address}",
             device["id"], *spellings))
    return allowed, [ip for ip, _ in skipped]


def has_skips(conn, device_id) -> bool:
    return conn.execute("SELECT 1 FROM lockout_skips WHERE device_id = ? LIMIT 1",
                        (device_id,)).fetchone() is not None


def _forget_skips(conn, device_id):
    """Have the skipped IPs of a device evaluated again (22.7)."""
    conn.execute(
        """UPDATE push_statuses SET note = NULL, status = CASE WHEN EXISTS (
                   SELECT 1 FROM device_records r JOIN block_entries b ON b.ip_address = r.ip
                   WHERE b.id = push_statuses.block_entry_id AND r.confirmed = 1
                     AND r.device_id = push_statuses.device_id)
               THEN 'success' ELSE 'pending' END
           WHERE device_id = ? AND status = 'success' AND block_entry_id IN (
               SELECT b.id FROM lockout_skips s JOIN block_entries b ON b.ip_address = s.ip
               WHERE s.device_id = ?)""", (device_id, device_id))
    conn.execute("DELETE FROM lockout_skips WHERE device_id = ?", (device_id,))


def cached(device: dict) -> list:
    """The stored Protected_Addresses of a ``managed_devices`` row."""
    try:
        return json.loads(device.get("protected_addresses") or "[]")
    except ValueError:
        return []


def _address(text):
    """The address in *text* without a zone id, or None if it is not one."""
    try:
        address = ipaddress.ip_address(str(text).strip().partition("%")[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _host(stored: str) -> str:
    """The host in a stored hostname, which may be a URL or carry a port."""
    text = (stored or "").strip()
    if "://" not in text:
        if _address(text) is not None:
            return text  # a bare IPv6 address has colons but no port
        text = f"//{text}"
    host = urlsplit(text).hostname
    if not host:  # getaddrinfo(None) would answer with loopback
        raise ValueError("No host name")
    return host


def _management(hostname: str) -> list:
    """Every IPv4 and IPv6 address the host of *hostname* resolves to."""
    infos = socket.getaddrinfo(_host(hostname), None, type=socket.SOCK_STREAM)
    found = [_address(info[4][0]) for info in infos]
    return [str(a) for a in found if a is not None]


def _local_sources(addresses) -> list:
    """The source address the operating system picks towards each address.

    A UDP ``connect`` sends no packet. Behind NAT the device sees another
    address; the protected ranges setting covers that case.
    """
    sources = []
    for address in addresses:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((address, 9))
                sources.append(sock.getsockname()[0])
        except OSError:
            logger.debug("No route from here to %s", address)
    return sources


def _records(kind: str, addresses) -> list:
    found = (_address(a) for a in addresses)
    return [{"kind": kind, "address": str(a)} for a in dict.fromkeys(found)
            if a is not None and not a.is_unspecified]


def refresh(db_path, device: dict, factory):
    """Determine and cache the Protected_Addresses of *device*.

    A kind that cannot be read now (the call raises) keeps its cached value. A
    kind that is read and yields nothing is cleared. ``device`` is updated too.
    A change of addresses drops the device's ``lockout_skips``.

    Args:
        factory: Client factory, or None to skip the reads that need a login.

    Returns:
        The ``DeviceError`` of a failed client read, else None. Never raises.
    """
    if is_cloud(device["device_type"]):
        return None
    previous = cached(device)

    def kept(kind):
        return [r for r in previous if r["kind"] == kind]

    try:
        management = _records(MANAGEMENT, _management(device["hostname"]))
    except (OSError, ValueError) as exc:  # UnicodeError is a ValueError
        logger.warning("Could not resolve the management address of device %s: %s",
                       device["id"], type(exc).__name__)
        management = kept(MANAGEMENT)

    reads = device["device_type"] in CLIENT_READERS
    source = kept(SOURCE)
    gateway = kept(GATEWAY)
    if not reads:
        source = _records(SOURCE, _local_sources(r["address"] for r in management))

    spec = vendors.get(device["device_type"])
    wanted = [(SOURCE, "source_addresses"), (GATEWAY, "default_gateway")] if reads else []
    if spec and spec.reads_gateway:
        wanted = [(GATEWAY, "default_gateway")]
    failure = None
    if wanted and factory is not None:
        client = None
        # Read separately, so that one failed read does not hide the other (22.6)
        for kind, name in wanted:
            try:
                client = client or factory(device)
                reader = getattr(client, name, None)
                if reader is None:
                    continue
                found = _records(kind, reader())
                if kind == SOURCE:
                    source = found
                else:
                    gateway = found
            except DeviceError as exc:
                failure = failure or exc
                if exc.kind in ("auth", "unreachable"):
                    break  # no second refused login or timeout
            except Exception as exc:
                # Type name only: library messages can carry credentials
                logger.warning("Could not read the protected addresses of device %s: %s",
                               device["id"], type(exc).__name__)

    value = json.dumps(management + source + gateway)
    try:
        with get_db(db_path) as conn:
            conn.execute(
                "UPDATE managed_devices SET protected_addresses = ? WHERE id = ?",
                (value, device["id"]))
            if ({r["address"] for r in previous}
                    != {r["address"] for r in management + source + gateway}):
                _forget_skips(conn, device["id"])
        device["protected_addresses"] = value
    except Exception:
        logger.exception("Could not store the protected addresses of device %s",
                         device["id"])
    return failure
