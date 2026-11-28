"""Bounded passive HTTP response inspection."""
import ipaddress
import socket
from urllib.parse import urlsplit
import httpx
from .assessment import Snapshot


def inspect(url):
    validated = Snapshot(url=url, status=200, headers=[])
    parts = urlsplit(validated.url)
    addresses = socket.getaddrinfo(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError("Use a public website URL. Local targets are available through the demo.")
    # Pin the connection to a resolved public address to prevent DNS rebinding.
    address = addresses[0][4][0]
    host = f"[{address}]" if ":" in address else address
    port = parts.port or (443 if parts.scheme == "https" else 80)
    target = f"{parts.scheme}://{host}:{port}{parts.path or '/'}"
    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
        request = client.build_request("GET", target, headers={"Host": parts.netloc})
        request.extensions["sni_hostname"] = parts.hostname
        response = client.send(request, stream=True)
        try:
            return Snapshot(url=validated.url, status=response.status_code, headers=response.headers.multi_items())
        finally:
            response.close()
