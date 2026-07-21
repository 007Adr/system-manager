"""Public IP / ISP lookup.

A single lightweight HTTPS request (ipapi.co) returns both the public IP
address and the owning ISP/organization, which is exactly what the
Dashboard's KPI banner needs. Deliberately synchronous — callers MUST run
this from a background worker (``QThreadPool``/``FuncWorker``); it must
never be called from the UI thread.

No third-party HTTP dependency is introduced: ``urllib.request`` from the
standard library is sufficient for a single small JSON GET request.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from core.logging_config import get_logger

logger = get_logger(__name__)

_ENDPOINT = 'https://ipapi.co/json/'
_USER_AGENT = 'system-manager/2.0 (+https://github.com/)'


@dataclass
class PublicIpInfo:
    ip: Optional[str] = None
    isp: Optional[str] = None
    city: Optional[str] = None
    country: Optional[str] = None
    error: Optional[str] = None

    @property
    def available(self) -> bool:
        return self.error is None and self.ip is not None


def get_public_ip_info(timeout: float = 4.0) -> PublicIpInfo:
    """Best-effort public IP + ISP lookup. Never raises; on any failure
    (offline, DNS failure, rate limiting, ...) returns a ``PublicIpInfo``
    with ``error`` set so the UI can show a graceful fallback."""
    request = urllib.request.Request(_ENDPOINT, headers={'User-Agent': _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode('utf-8', errors='replace'))
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.info('Public IP lookup failed (network unavailable?): %s', exc)
        return PublicIpInfo(error=str(exc))
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning('Public IP lookup returned unparseable payload: %s', exc)
        return PublicIpInfo(error=str(exc))

    if payload.get('error'):
        reason = payload.get('reason', 'unknown error')
        logger.info('Public IP lookup service returned an error: %s', reason)
        return PublicIpInfo(error=reason)

    return PublicIpInfo(
        ip=payload.get('ip'),
        isp=payload.get('org'),
        city=payload.get('city'),
        country=payload.get('country_name'),
    )
