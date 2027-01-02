"""Vendor modules: one file per device type, found here automatically.

Each module ``clients/vendors/<type>.py`` defines ``SPEC``, a ``VendorSpec``
that supplies everything the application needs to know about the type. See
README.md in this directory. Nothing here imports the database or the services,
because they import this package.
"""

import importlib
import logging
import pkgutil
import re
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger(__name__)

STAGE = "Alpha"
AUTO_DEPLOY = "auto_deploy"
FIELD_KINDS = ("text", "password", "textarea", "number", "select", "checkbox")
_NAME_CHARS = set(string.ascii_letters + string.digits + "_.-")  # security.NAME_RE
# Form and column names that the generic add and edit paths use themselves
_RESERVED_KEYS = frozenset("""
    device_type hostname friendly_name api_port block_method group_name verify_identity
    verify_identity_present ssh_legacy csrf_token cleanup vendor_settings
    cloud_credentials cloud_resource_id cloud_region acl_name ipv4_group_name
    ipv6_group_name ipv4_ip_set_name ipv6_ip_set_name auto_deploy
""".split())
# The types the application handles itself; a module must not take one over
BUILTIN_TYPES = frozenset("""
    pfsense linux cisco_ios cisco_asa fortinet palo_alto unifi aws_waf azure_nsg
    gcp_firewall oci_nsg juniper_srx juniper_mx checkpoint
""".split())
_LOGOS = Path(__file__).resolve().parents[2] / "static" / "vendor" / "logos"


@dataclass(frozen=True)
class Field:
    """One input of the add and edit forms.

    A ``secret`` field is stored encrypted and never sent back to a page. Any
    other value is stored in ``managed_devices.vendor_settings``. A ``fixed``
    field selects what the application manages, so it cannot change once
    anything has been sent to the device.
    """

    key: str
    label: str
    kind: str = "text"
    default: object = ""
    help: str = ""
    required: bool = False
    secret: bool = False
    fixed: bool = False
    routes_only: bool = False  # a fixed field that only the route methods use
    many: bool = False  # the value is a list, separated by commas or spaces
    choices: tuple = ()  # (value, label) pairs of a select
    minimum: Optional[int] = None
    maximum: Optional[int] = None
    pattern: str = ""  # the whole value must match
    max_length: int = 256
    placeholder: str = ""


@dataclass(frozen=True)
class BlockMethod:
    value: str  # stored in managed_devices.block_method
    label: str
    uses_object: bool = True  # False for routes: no object name applies
    limit: Optional[int] = None  # entries the device holds, if known


@dataclass(frozen=True)
class ObjectName:
    """The naming rule of the object that holds the blocked addresses."""

    what: str  # e.g. "Address group"
    maximum: int  # includes ``suffix``
    allowed: str = string.ascii_letters + string.digits + "_-"
    suffix: str = ""  # longest suffix the client appends
    letter_first: bool = False
    derived: str = ""  # regex of the suffixes of the further names the client uses
    fallback: str = "SOC_BLOCKLIST"  # used if the default name breaks this rule
    reference: str = "reference it in a deny rule"


@dataclass(frozen=True)
class Deploy:
    """A publish, deploy or install step that puts changes in force.

    With ``affects_unrelated`` the step would also apply other people's pending
    changes, so it runs only if an Admin ticks the automatic deployment box.
    """

    label: str  # e.g. "Install policy package"
    affects_unrelated: bool


@dataclass(frozen=True)
class VendorSpec:
    device_type: str
    label: str
    summary: str  # one line under the wizard tile
    api_name: str  # e.g. "RouterOS REST API"
    doc_sources: tuple  # URLs of the documentation that was checked
    block_methods: tuple  # BlockMethod, the first is the default
    create_client: Callable  # Connection -> client, without any network call
    fields: tuple = ()
    object_name: Optional[ObjectName] = None
    host: Optional[str] = "Hostname / IP"  # label; None if the user enters none
    default_host: str = ""
    port: Optional[int] = 443  # None: no port input
    cloud: bool = False  # a cloud API: probed, and no lockout protection applies
    tls_optional: bool = True  # False: certificates are always verified
    ipv6: bool = True
    deploy: Optional[Deploy] = None
    batch_size: Optional[int] = None  # addresses per client call, if below 500
    reads_gateway: bool = False  # the client implements default_gateway()
    supports_reconcile: bool = False  # the client implements list_entries()
    supports_rename: bool = False  # the client implements object_exists/remove_object
    validate: Optional[Callable] = None  # (settings, secrets, block_method), ValueError
    icon: str = "bi-hdd-network"  # used when there is no logo file
    stage: str = field(default=STAGE, init=False)

    @property
    def all_fields(self) -> tuple:
        """The declared fields, plus automatic deployment where it is optional."""
        if not (self.deploy and self.deploy.affects_unrelated):
            return self.fields
        return (*self.fields, Field(
            AUTO_DEPLOY, f"Run '{self.deploy.label}' automatically", "checkbox",
            default=False,
            help=f"'{self.deploy.label}' also applies other pending changes. While this "
                 "is off, changes are staged and are not in force until you run it."))

    def method(self, value: str) -> Optional[BlockMethod]:
        return next((m for m in self.block_methods if m.value == value), None)

    def uses_object(self, block_method: str) -> bool:
        method = self.method(block_method)
        return bool(self.object_name and method and method.uses_object)

    def limit_for(self, block_method: str) -> Optional[int]:
        method = self.method(block_method)
        return method.limit if method else None

    def logo_files(self) -> tuple:
        """``static/vendor/logos`` file names: none, one, or light and dark."""
        names = (f"{self.device_type}.svg", f"{self.device_type}-dark.svg")
        return tuple(n for n in names if (_LOGOS / n).is_file())


_REGISTRY: dict = {}
LOAD_ERRORS: dict = {}  # module name -> error text; must stay empty


def register(spec: VendorSpec) -> VendorSpec:
    """Check *spec* and add it. Raises ValueError for an inconsistent one."""
    def require(condition, problem):
        if not condition:
            raise ValueError(f"vendor {spec.device_type!r}: {problem}")

    require(re.fullmatch(r"[a-z][a-z0-9_]{1,31}", spec.device_type), "invalid device_type")
    require(spec.device_type not in BUILTIN_TYPES, "is a built-in type")
    require(spec.device_type not in _REGISTRY, "registered twice")
    require(spec.label and spec.summary and spec.api_name, "label, summary or api_name missing")
    require(spec.doc_sources and all(u.startswith("https://") for u in spec.doc_sources),
            "doc_sources must list https URLs")
    require(spec.block_methods, "no block method")
    require(all(re.fullmatch(r"[a-z_]{1,32}", m.value) for m in spec.block_methods),
            "invalid block method value")
    require(spec.object_name or not any(m.uses_object for m in spec.block_methods),
            "a block method uses an object, so object_name is required")
    rule = spec.object_name
    if rule:
        require(set(rule.allowed) <= _NAME_CHARS and rule.maximum <= 128,
                "object names may use letters, digits, '_', '.', '-' and 128 characters")
    keys = [f.key for f in spec.fields]
    require(len(set(keys)) == len(keys), "duplicate field key")
    for item in spec.fields:
        require(re.fullmatch(r"[a-z][a-z0-9_]*", item.key) and item.key not in _RESERVED_KEYS,
                f"field key {item.key!r} is invalid or reserved")
        require(item.kind in FIELD_KINDS, f"unknown field kind {item.kind!r}")
        require(item.kind != "password" or item.secret, f"{item.key}: a password is secret")
        require(not item.secret or item.kind in ("password", "textarea"),
                f"{item.key}: a secret is a password or textarea")
        require(not item.secret or not item.default, f"{item.key}: a secret has no default")
        require(item.kind != "select" or item.choices, f"{item.key}: no choices")
    _REGISTRY[spec.device_type] = spec
    return spec


def unregister(device_type: str) -> None:
    """For tests."""
    _REGISTRY.pop(device_type, None)


def get(device_type) -> Optional[VendorSpec]:
    return _REGISTRY.get(device_type)


def all_specs() -> list:
    return sorted(_REGISTRY.values(), key=lambda s: s.label.casefold())


def _discover() -> None:
    """Register the ``SPEC`` of every module here whose name has no leading ``_``.

    A broken module is left out and recorded, so that it cannot stop the
    application; the registry test fails while ``LOAD_ERRORS`` is not empty.
    """
    for info in pkgutil.iter_modules(__path__):
        if info.name.startswith("_"):
            continue
        try:
            spec = importlib.import_module(f"{__name__}.{info.name}").SPEC
            if spec.device_type != info.name:
                raise ValueError("device_type must equal the module name")
            register(spec)
        except Exception as exc:
            LOAD_ERRORS[info.name] = f"{type(exc).__name__}: {exc}"
            logger.exception("Vendor module %s was not loaded", info.name)


_discover()
