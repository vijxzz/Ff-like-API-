"""
Shared version values pulled from GitHub.
Both constants are always available — import only what each project needs.

    from versions import RELEASE_VERSION, CLIENT_VERSION
    from versions import RELEASE_VERSION   # release-only projects
    from versions import CLIENT_VERSION    # client-only projects
"""
import time
import httpx

VERSIONS_URL = "https://raw.githubusercontent.com/sagarkumar97739-hue/auto-update/main/versions.json"
CACHE_TTL_SECONDS = 300

_FALLBACK_RELEASE = "OB55"
_FALLBACK_CLIENT = "1.132.1"

_cache = {"release": None, "client": None, "t": 0.0}


def _fetch() -> None:
    try:
        r = httpx.get(VERSIONS_URL, timeout=5.0)
        r.raise_for_status()
        d = r.json()
        _cache["release"] = d.get("release_version", _FALLBACK_RELEASE)
        _cache["client"] = d.get("client_version", _FALLBACK_CLIENT)
    except Exception:
        _cache["release"] = _FALLBACK_RELEASE
        _cache["client"] = _FALLBACK_CLIENT
    _cache["t"] = time.time()


def _refresh_if_stale() -> None:
    if _cache["release"] is None or (time.time() - _cache["t"]) > CACHE_TTL_SECONDS:
        _fetch()


_refresh_if_stale()

RELEASE_VERSION: str = _cache["release"]
CLIENT_VERSION: str = _cache["client"]


def reload() -> None:
    """Force refetch — call after editing versions.json to skip the 5-min cache."""
    global RELEASE_VERSION, CLIENT_VERSION
    _fetch()
    RELEASE_VERSION = _cache["release"]
    CLIENT_VERSION = _cache["client"]