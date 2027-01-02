# Writing a vendor module

A device type is one module, `clients/vendors/<type>.py`. The registry finds it,
and the pages, validation, secret storage, database constraint, limits, status
checks and client factory follow from its `SPEC`.

## Files you add

| File | Content |
|---|---|
| `clients/vendors/<type>.py` | Docstring with sources, client class, `SPEC` |
| `tests/test_vendor_<type>.py` | Simulated device, conformance subclass, limit and deploy tests |
| `static/vendor/logos/<type>.svg` | Optional logo. Add `<type>-dark.svg` if the dark theme needs its own |

Do not edit shared files. If the vendor cannot be built without a change to
one, stop and report what is missing. Do not add dependencies without
approval. Import an SDK inside the methods that use it, not at module top.

## 1. Check the documentation first

Read the vendor's current API documentation. Record in the module docstring the
endpoints, authentication, limits, each source URL, `Checked: YYYY-MM-DD`, and
the logo's source and licence. A test checks the URLs and the date. If the
documentation does not confirm a call you need, do not ship the module; report
the gap.

## 2. The module

`tests/reference_vendor.py` is a complete, working example.

```python
"""<Vendor> client.

Endpoints: ...
Authentication: ...
Limits: ...
Sources: https://vendor.example/api
Checked: 2027-01-01
Logo: <URL>, <licence>
"""
from clients.vendors import BlockMethod, Deploy, Field, ObjectName, VendorSpec
from clients.vendors._client import VendorClient, network


class ExampleClient(VendorClient):
    def check(self): ...
    def add_rules_bulk(self, ip_addresses): ...
    def remove_rules_bulk(self, ip_addresses): ...


SPEC = VendorSpec(
    device_type="example",          # must equal the module name
    label="Example",                # the Alpha badge is added for you
    summary="Address group via REST API",
    api_name="Example REST API",
    doc_sources=("https://vendor.example/api",),
    block_methods=(BlockMethod("address_group", "Address group", limit=5000),),
    create_client=ExampleClient,    # must not make a network call
    fields=(Field("username", "Username", required=True),
            Field("password", "Password", "password", secret=True, required=True)),
    object_name=ObjectName("Address group", maximum=63),
)
```

### `VendorSpec`

| Attribute | Meaning and default |
|---|---|
| `block_methods` | The first is the default. Use `address_group` or `null_route` (`uses_object=False`) where they fit. `limit` drives the preview warning |
| `fields` | Form inputs; see below |
| `object_name` | Naming rule: `maximum` (including `suffix`), `allowed`, `letter_first`, `derived` (regex of the suffixes you append), `fallback` (used if the default name breaks the rule), `reference` (card hint) |
| `host`, `default_host` | Label of the host input, or `None` to ask for none. The value is a bare host, never a URL |
| `port` | Default port (443), or `None` for no port input |
| `cloud` | `True` for a cloud or SaaS API: status uses `probe()`, and no self-lockout protection applies. `False`: status is an HTTPS request to host and port, and the management address and this server's address are never blocked |
| `reads_gateway` | `True` if `default_gateway()` is implemented and verified |
| `tls_optional` | `True`: a "Verify the TLS certificate" box, ticked by default. `False`: always verified (public cloud APIs) |
| `ipv6` | `False` if the platform cannot block IPv6; report those addresses as failed |
| `deploy` | `Deploy(label, affects_unrelated)`; see below |
| `batch_size` | Addresses per call if fewer than 500 |
| `supports_reconcile` | Default `False`. `True` needs `list_entries()` |
| `supports_rename` | Default `False` (the name is then fixed once used). `True` needs `object_exists()`, `remove_object()`, and an `add_rules_bulk` that builds the new object |
| `validate` | `f(settings, secrets, block_method)` raising `ValueError`. Never put a value of a secret in the message |
| `icon` | Bootstrap icon used without a logo |

### `Field`

`Field(key, label, kind="text", default="", help="", required=False,
secret=False, fixed=False, choices=(), minimum=None, maximum=None, pattern="",
max_length=256, placeholder="")`

- `kind`: `text`, `password`, `textarea`, `number`, `select` or `checkbox`.
- `secret=True` (password or textarea): stored encrypted in
  `cloud_credentials`, redacted from errors, never shown again. Blank on edit
  keeps it. Every credential, token or key must be secret.
- Other values are stored as JSON in `vendor_settings`.
- `routes_only=True`: a fixed field that only the route methods use; `many=True`: a
  list value. Both are used to refuse two entries that manage the same target.
- `fixed=True`: selects what the application manages (VDOM, organisation,
  policy), so it cannot change once addresses have been sent.
- Keys such as `hostname`, `block_method` or `group_name` are reserved.

Your client receives a `Connection`: `hostname`, `port`, `object_name`,
`block_method`, `settings`, `secrets` and `auto_deploy`.

## 3. Client rules

Use `self.request()` and `self.json()`. They apply the TLS setting
(`self.verify_tls`), timeouts and 429 back-off, refuse redirects, and raise
`DeviceError` of the right kind. With an SDK, pass `self.verify_tls` on and
raise `DeviceError` yourself (`unreachable`, `timeout`, `auth`, `config`,
`capacity`, `rejected`).

1. **Change only what the application created.** Mark objects, entries and
   routes with an owner tag or description. Raise `DeviceError("config", ...)`
   if an object of that name is not yours.
2. **Read everything before writing.** Follow pagination. An error, a missing
   field or a truncated list raises before any write.
3. **Confirm explicitly.** Check the status code and the body the documentation
   promises. An empty or unreadable reply confirms nothing.
4. **Give every address one outcome**: `success`, `skipped` (already present or
   absent) or `failed` (`{"ip", "error"}`), or raise `DeviceError` with what was
   confirmed in `success`/`skipped`. An empty result counts as success.
5. Addresses arrive as stored (`192.0.2.1`, `2001:db8::/64`). Compare them with
   `network()` and return them as given.
6. At a platform limit, put the addresses that did not fit in `failed`, or
   raise `DeviceError("capacity", ...)`.

### Deploy steps

- `affects_unrelated=False` (the step applies only your changes): always run
  it, and confirm nothing unless it succeeds.
- `affects_unrelated=True`: run it only if `self.connection.auto_deploy`. The
  box, off by default, and the "staged" notes are added for you.
- Run the step even when every address was skipped: an earlier run may have
  failed after staging them.

## 4. Tests

```python
from vendor_conformance import HttpDevice, VendorConformance


class Device(HttpDevice):
    def managed(self): ...      # addresses in force in the app's object/routes
    def staged(self): ...       # including undeployed changes (deploy only)
    def unrelated(self): ...    # everything the app did not create
    def handle(self, request): ...          # return (status, body)
    def is_deploy(self, request): ...       # deploy vendors
    # override is_write() if a login or a query is a POST


class TestExample(VendorConformance):
    device_type = "example"
    settings = {}
    secrets = {"password": "sim-secret-value"}

    def make_device(self, spec, block_method):
        return Device()
```

Start the device with entries that are not yours, including one naming
`192.0.2.1`, so ownership is tested. Make `handle` check the credentials and
enforce the documented request shape. For an SDK, subclass `SimulatedDevice`:
patch the SDK in `install()`, call `self.fault_for("write" | "read" |
"deploy")` on each call and count `self.writes`.

Add your own tests for pagination, each limit and anything specific to the
platform. Run:

```
.venv\Scripts\python.exe -m pytest tests/test_vendor_<type>.py tests/test_vendor_registry.py
```
