"""Stored SSO_Connections and their Group_Mappings (Requirements 3.1 to 3.8, 5).

The client secret is held only as vault ciphertext. Nothing here returns it in
clear except ``client_secret``, which is for calling the Identity_Provider.
"""

from urllib.parse import urlsplit

from database import get_db
from services import server_address, url_guard, vault
from services.access_policy import (ADMIN, HONEYPOT_ADMIN, PRIVILEGED_SOC_OPERATOR, ROLES,
                                    SOC_OPERATOR)
from services.sso import presets

_SECRET = ("sso_connections", "secret_enc")

DEFAULT_ACCESS = ("none", *ROLES)
MAX_MAPPINGS = 200
MAX_GROUP_LENGTH = 256
# Form field of each Role's group list, one group value per line
_GROUP_FIELDS = ((ADMIN, "admin_groups"), (HONEYPOT_ADMIN, "honeypot_admin_groups"),
                 (PRIVILEGED_SOC_OPERATOR, "privileged_groups"),
                 (SOC_OPERATOR, "operator_groups"))

PUBLIC_URL_RULE = ("The Public URL must use HTTPS or a localhost address "
                   "while a connection is enabled.")


def public_url_allows_sso(url: str) -> bool:
    """Whether a connection may be enabled with this Public_URL (Requirement 3.6)."""
    parts = urlsplit(url or "")
    if not parts.hostname:
        return False
    return parts.scheme == "https" or (
        parts.scheme == "http" and server_address.is_localhost(parts.hostname))


def redirect_address(base: str, connection_id: int) -> str:
    """The redirect address to register with the Identity_Provider, or ''."""
    return f"{base}/sso/{connection_id}/callback" if base else ""


def check_issuer(issuer: str) -> None:
    """Raise ValueError unless *issuer* is an address the server may call.

    HTTPS only, except on this machine. Names that resolve to loopback or
    link-local addresses (cloud metadata) are refused; private addresses are
    allowed, as for feeds.
    """
    error = ValueError("The issuer must be an https:// address without user name, "
                       "query or fragment (http:// is accepted for localhost).")
    if not issuer or "?" in issuer:
        raise error
    _check_address(issuer, error, allow_localhost=True)


def check_endpoint(url: str, issuer: str) -> None:
    """Raise ValueError unless *url*, from *issuer*'s discovery, may be used.

    The rules of ``check_issuer``, except that a query is allowed. An address on
    this machine is accepted only when the issuer is on this machine too.
    """
    error = ValueError("The provider returned an address that is not allowed.")
    local = server_address.is_localhost(urlsplit(issuer).hostname or "")
    _check_address(url, error, allow_localhost=local)


def _check_address(url, error: ValueError, allow_localhost: bool) -> None:
    if (not isinstance(url, str) or not url or len(url) > 512 or "\\" in url or "#" in url
            or any(c.isspace() or not c.isprintable() for c in url)):
        raise error
    try:
        parts = urlsplit(url)
        parts.port  # raises for a port that is not a number in range
    except ValueError:
        raise error from None
    if not parts.hostname or "@" in parts.netloc:
        raise error
    if server_address.is_localhost(parts.hostname):
        if not allow_localhost or parts.scheme not in ("http", "https"):
            raise error
        return
    if parts.scheme != "https":
        raise error
    url_guard.check_url(url)


def list_connections(db_path) -> list:
    """Every connection with its Group_Mappings, without its secret.

    ``secret_unreadable`` marks one whose secret has to be entered again.
    """
    with get_db(db_path) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM sso_connections ORDER BY id")]
        for row in rows:
            found = _mappings(conn, row["id"])
            row["mapping_count"] = len(found)
            for role, field in _GROUP_FIELDS:
                row[field] = "\n".join(sorted(g for g, r in found.items() if r == role))
    for row in rows:
        try:
            _open(row, db_path)
            row["secret_unreadable"] = False
        except vault.DecryptError:
            row["secret_unreadable"] = True
        del row["secret_enc"]
    return rows


def _mappings(conn, connection_id: int) -> dict:
    return {r["group_value"]: r["role"] for r in conn.execute(
        "SELECT group_value, role FROM sso_group_mappings WHERE connection_id = ?",
        (connection_id,))}


def mappings(connection_id: int, db_path) -> dict:
    """The Group_Mappings of a connection: group value -> Role."""
    with get_db(db_path) as conn:
        return _mappings(conn, connection_id)


def _save_mappings(conn, connection_id: int, found: dict) -> None:
    conn.execute("DELETE FROM sso_group_mappings WHERE connection_id = ?", (connection_id,))
    conn.executemany(
        "INSERT INTO sso_group_mappings (connection_id, group_value, role) VALUES (?, ?, ?)",
        [(connection_id, group, role) for group, role in found.items()])


def _submitted_mappings(form) -> dict:
    """The Group_Mappings of a submitted form, or ValueError."""
    found = {}
    for role, field in _GROUP_FIELDS:
        for line in (form.get(field) or "").splitlines():
            group = line.strip()
            if not group:
                continue
            if len(group) > MAX_GROUP_LENGTH:
                raise ValueError(f"A group value has at most {MAX_GROUP_LENGTH} characters.")
            if found.setdefault(group, role) != role:
                raise ValueError(f"The group '{group}' is mapped to more than one role. "
                                 "Keep it in one list.")
    if len(found) > MAX_MAPPINGS:
        raise ValueError(f"Map at most {MAX_MAPPINGS} groups.")
    return found


def client_secret(connection_id: int, db_path) -> str:
    """The client secret in clear; raises ``vault.DecryptError``."""
    with get_db(db_path) as conn:
        row = conn.execute("SELECT id, secret_enc FROM sso_connections WHERE id = ?",
                           (connection_id,)).fetchone()
    if row is None:
        raise LookupError(f"No SSO connection {connection_id}")
    return _open(row, db_path)


def _open(row, db_path) -> str:
    return vault.decrypt(row["secret_enc"], *_SECRET, row["id"], db_path)


def _validated(form, preset: str) -> dict:
    """The columns of one submitted connection form, or ValueError."""
    def text(name):
        return (form.get(name) or "").strip()

    name, client_id = text("name"), text("client_id")
    if not 1 <= len(name) <= 64:
        raise ValueError("Enter a name of at most 64 characters.")
    if not 1 <= len(client_id) <= 255:
        raise ValueError("Enter the client ID.")
    issuer = presets.build_issuer(preset, text(presets.PRESETS[preset]["field"][0]), client_id)
    check_issuer(issuer)
    scopes = " ".join(dict.fromkeys(text("scopes").split()))
    if "openid" not in scopes.split() or len(scopes) > 255:
        raise ValueError("The scopes must include 'openid'.")
    # Only Group_Mappings read the claim, so without them it may be left empty
    group_claim = text("group_claim")
    if not group_claim and not _submitted_mappings(form):
        group_claim = "groups"
    if not 1 <= len(group_claim) <= 128:
        raise ValueError("Enter the name of the group claim.")
    default_access = text("default_access") or "none"
    if default_access not in DEFAULT_ACCESS:
        raise ValueError("Choose the default access.")
    return {"name": name, "issuer": issuer, "client_id": client_id,
            "scopes": scopes, "group_claim": group_claim, "default_access": default_access}


def add_connection(preset: str, form, db_path) -> int:
    """Store a new, disabled connection and return its ID."""
    if preset not in presets.PRESETS:
        raise ValueError("Unknown connection type.")
    values = _validated(form, preset)
    found = _submitted_mappings(form)
    secret = (form.get("client_secret") or "").strip()
    if not secret:
        raise ValueError("Enter the client secret.")
    with get_db(db_path) as conn:
        connection_id = conn.execute(
            f"INSERT INTO sso_connections (preset, {', '.join(values)}) "
            f"VALUES (?, {', '.join('?' * len(values))})",
            (preset, *values.values())).lastrowid
        # The ciphertext is bound to the row ID, which exists only now
        conn.execute("UPDATE sso_connections SET secret_enc = ? WHERE id = ?",
                     (vault.encrypt(secret, *_SECRET, connection_id, db_path), connection_id))
        _save_mappings(conn, connection_id, found)
    return connection_id


def _access_rules(values, found: dict) -> tuple:
    """What decides who signs in through a connection, and with which Role."""
    return (values["issuer"], values["client_id"],
            (values["group_claim"], found) if found else values["default_access"])


def update_connection(connection_id: int, form, db_path) -> bool:
    """Change a connection. A blank secret keeps the stored one.

    A change to the access rules (issuer, client ID, Group_Mappings, their claim
    name, or the default access where there are none) ends the sessions of the
    connection, because their Roles came from the old rules. Returns whether it did.

    A new issuer needs the secret again, so that a stored secret is never sent
    to an address it was not entered for.
    """
    row = _get(connection_id, db_path)
    values = _validated(form, row["preset"])
    found = _submitted_mappings(form)
    secret = (form.get("client_secret") or "").strip()
    if secret:
        values["secret_enc"] = vault.encrypt(secret, *_SECRET, connection_id, db_path)
    elif values["issuer"] != row["issuer"]:
        raise ValueError("Enter the client secret again, because the issuer changes.")
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        old = conn.execute("SELECT * FROM sso_connections WHERE id = ?",
                           (connection_id,)).fetchone()
        if old is None:
            raise LookupError(f"No SSO connection {connection_id}")
        changed = _access_rules(old, _mappings(conn, connection_id)) != _access_rules(values, found)
        conn.execute(
            f"UPDATE sso_connections SET {', '.join(f'{c} = ?' for c in values)} WHERE id = ?",
            (*values.values(), connection_id))
        _save_mappings(conn, connection_id, found)
        if changed:
            conn.execute("UPDATE sso_connections SET generation = generation + 1 WHERE id = ?",
                         (connection_id,))
    return changed


def set_enabled(connection_id: int, enabled: bool, db_path) -> None:
    """Enable or disable a connection.

    Enabling needs a Public_URL that satisfies Requirement 3.6 and a readable
    secret; ValueError states which is missing.
    """
    row = _get(connection_id, db_path)
    if enabled:
        try:
            _open(row, db_path)
        except vault.DecryptError:
            raise ValueError("The stored client secret cannot be decrypted. "
                             "Edit the connection and enter it again.") from None
    with get_db(db_path) as conn:
        # Read the URL and write the flag under one write lock
        conn.execute("BEGIN IMMEDIATE")
        url = conn.execute("SELECT public_url FROM app_settings WHERE id = 1").fetchone()[0]
        if enabled and not public_url_allows_sso(url):
            raise ValueError("Set a Public URL that uses HTTPS or a localhost address "
                             "before enabling a connection.")
        conn.execute("UPDATE sso_connections SET enabled = ? WHERE id = ?",
                     (int(enabled), connection_id))
        if not enabled:
            # Ends the sessions and pending sign-ins of this connection (Requirement 4.8)
            conn.execute("UPDATE sso_connections SET generation = generation + 1 WHERE id = ?",
                         (connection_id,))
            conn.execute("DELETE FROM sso_requests WHERE connection_id = ?", (connection_id,))


def find_connection(connection_id: int, db_path):
    """The row of a connection, enabled or not, or None."""
    with get_db(db_path) as conn:
        return conn.execute("SELECT * FROM sso_connections WHERE id = ?",
                            (connection_id,)).fetchone()


def sign_in_buttons(db_path) -> list:
    """ID and name of every enabled connection (Requirement 4.1)."""
    with get_db(db_path) as conn:
        return [dict(r) for r in conn.execute(
            "SELECT id, name FROM sso_connections WHERE enabled = 1 ORDER BY id")]


def sso_primary(db_path) -> bool:
    """Whether an Admin made SSO the primary sign-in (Requirement 15.1)."""
    with get_db(db_path) as conn:
        row = conn.execute("SELECT sso_primary FROM app_settings WHERE id = 1").fetchone()
    return bool(row and row[0])


def set_sso_primary(on: bool, db_path) -> bool:
    """Store the choice and return whether it changed."""
    with get_db(db_path) as conn:
        return conn.execute(
            "UPDATE app_settings SET sso_primary = ? WHERE id = 1 AND sso_primary IS NOT ?",
            (int(on), int(on))).rowcount > 0


def primary_sign_in(db_path) -> bool:
    """Whether the login page leads with SSO (Requirements 15.2, 15.3).

    Only while an enabled connection can be used, so that a changed secret key
    or an unusable Public_URL does not push Users to buttons that all fail.
    """
    if not sso_primary(db_path) or not public_url_allows_sso(server_address.public_url(db_path)):
        return False
    with get_db(db_path) as conn:
        rows = conn.execute("SELECT id, secret_enc FROM sso_connections "
                            "WHERE enabled = 1").fetchall()
    for row in rows:
        try:
            _open(row, db_path)
            return True
        except vault.DecryptError:
            pass
    return False


def save_public_url(url: str, db_path) -> None:
    """Store the normalised Public_URL, keeping enabled connections valid."""
    with get_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not public_url_allows_sso(url) and conn.execute(
                "SELECT 1 FROM sso_connections WHERE enabled = 1").fetchone():
            raise ValueError(PUBLIC_URL_RULE)
        conn.execute("UPDATE app_settings SET public_url = ? WHERE id = 1", (url,))


def remove_connection(connection_id: int, db_path) -> None:
    """Delete a connection with its mappings, accounts and pending requests."""
    with get_db(db_path) as conn:
        if not conn.execute("DELETE FROM sso_connections WHERE id = ?",
                            (connection_id,)).rowcount:
            raise LookupError(f"No SSO connection {connection_id}")


def _get(connection_id: int, db_path):
    row = find_connection(connection_id, db_path)
    if row is None:
        raise LookupError(f"No SSO connection {connection_id}")
    return row
