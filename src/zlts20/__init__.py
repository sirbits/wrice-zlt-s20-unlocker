"""zlts20 - device-ownership toolkit for the ZLT S20 (ZTE welink) LTE router.

This is management/control tooling for hardware you own. It reads and edits the
router's own configuration through the same API its web UI uses. It does NOT and
cannot raise your connection speed: the ZLT S20's slowness is a core-network
subscription cap enforced by the carrier, not by the router. See README.md.
"""

from .client import ZltClient, LoginError, ApiError, LockoutError

__all__ = ["ZltClient", "LoginError", "ApiError", "LockoutError"]
__version__ = "0.1.0"
