import hashlib
import hmac
import ipaddress
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from app.models.user import WebhookEndpoint

logger = logging.getLogger(__name__)

# Private/reserved IP ranges that should not be reachable via webhooks
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def is_url_safe(url: str) -> bool:
    """Validate that a webhook URL does not point to a private/internal address."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            return False
        # Block common internal hostnames
        if hostname in ("localhost", "metadata.google.internal", "169.254.169.254"):
            return False
        addr = ipaddress.ip_address(hostname)
        return not any(addr in net for net in _BLOCKED_NETWORKS)
    except ValueError:
        # hostname is a domain name, not an IP -- allow it
        return True


def _sign_payload(payload: str, secret: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


async def dispatch_webhook(endpoint: WebhookEndpoint, event: str, data: dict) -> bool:
    if not endpoint.is_active:
        return False

    if not is_url_safe(endpoint.url):
        logger.warning("Webhook blocked: URL targets private/internal address: %s", endpoint.url)
        return False

    allowed_events = [e.strip() for e in endpoint.events.split(",")]
    if event not in allowed_events and "*" not in allowed_events:
        return False

    payload = json.dumps({
        "event": event,
        "data": data,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })
    signature = _sign_payload(payload, endpoint.secret)

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                endpoint.url,
                content=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Webhook-Signature": signature,
                    "X-Webhook-Event": event,
                },
            )
            if response.status_code >= 400:
                logger.warning("Webhook delivery failed to %s: status %d", endpoint.url, response.status_code)
                return False
            return True
    except Exception as e:
        logger.error("Webhook delivery error to %s: %s", endpoint.url, e)
        return False
