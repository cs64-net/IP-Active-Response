"""Make ``import oci`` work where the real SDK cannot be imported.

The real package is used when it imports. Otherwise a stub with the few names
the OCI client uses, with the SDK's constructor signatures, takes its place.
"""

import sys
import types


def _install_stub():
    for name in [m for m in sys.modules if m == "oci" or m.startswith("oci.")]:
        del sys.modules[name]  # left over from the failed import

    class ServiceError(Exception):
        def __init__(self, status, code, headers, message):
            super().__init__(f"{status} {code}: {message}")
            self.status, self.code = status, code

    class RequestException(Exception):
        pass

    class ConnectTimeout(Exception):
        pass

    class ClientError(Exception):
        pass

    oci = types.ModuleType("oci")
    oci.exceptions = types.ModuleType("oci.exceptions")
    for cls in (ServiceError, RequestException, ConnectTimeout, ClientError):
        setattr(oci.exceptions, cls.__name__, cls)
    oci.core = types.SimpleNamespace(
        VirtualNetworkClient=None,  # tests replace it with a fake
        models=types.SimpleNamespace(
            RemoveNetworkSecurityGroupSecurityRulesDetails=types.SimpleNamespace))
    sys.modules["oci"] = oci
    sys.modules["oci.exceptions"] = oci.exceptions


try:
    import oci  # noqa: F401
    import oci.core  # noqa: F401
except ImportError:
    _install_stub()
