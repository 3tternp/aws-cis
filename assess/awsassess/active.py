"""Opt-in network and web testing of addresses that belong to the assessed account.

This sends traffic to live systems, so it runs only when the operator says who
authorised it. It confirms exposure and never exploits it: it opens TCP
connections, makes a few GET requests and sends harmless status commands.
No credentials are tried, nothing is written, and response bodies are not kept.
Targets come only from the account's own inventory.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import warnings
from concurrent.futures import ThreadPoolExecutor

from awsassess.core import Context

PORTS = (21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 1521, 2375, 2376, 3000, 3306, 3389, 5432, 5601, 5900,
         6379, 6443, 8000, 8080, 8443, 9000, 9200, 9300, 10250, 11211, 27017)
_SENSITIVE = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server",
              1521: "Oracle", 2375: "Docker", 2376: "Docker", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
              5601: "Kibana", 5900: "VNC", 6379: "Redis", 9200: "OpenSearch", 9300: "OpenSearch",
              10250: "kubelet", 11211: "memcached", 27017: "MongoDB"}
_TLS_PORTS = {443, 8443}
_WEB_PORTS = {80, 443, 8000, 8080, 8443}
TIMEOUT = 3.0
# offering the old versions is how they are detected
warnings.filterwarnings("ignore", message=r"ssl\.TLSVersion\.TLSv1", category=DeprecationWarning)
_FILES = (
    ("/.git/HEAD", re.compile(rb"^ref: refs/"), "Git repository"),
    ("/.env", re.compile(rb"^\s*(#[^\n]*\n\s*)*[A-Z][A-Z0-9_]+="), "environment file"),
    ("/actuator/env", re.compile(rb'"propertySources"'), "Spring actuator environment"),
    ("/server-status", re.compile(rb"Apache Server Status"), "Apache server status"),
    ("/phpinfo.php", re.compile(rb"PHP Version"), "PHP information page"),
)


def public_address(host: str) -> str | None:
    """The first public address of `host`. Private, loopback and metadata addresses are never probed."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return None
    for entry in found:
        address = entry[4][0]
        if ipaddress.ip_address(address.split("%")[0]).is_global:
            return address
    return None


def _open(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def _talk(address: str, port: int, payload: bytes, tls_name: str | None = None, limit: int = 65536) -> bytes:
    """Sends `payload` and returns what comes back, or b"" if the service does not answer."""
    try:
        sock = socket.create_connection((address, port), timeout=TIMEOUT)
        try:
            if tls_name is not None:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=tls_name)
            sock.sendall(payload)
            data, deadline = b"", time.monotonic() + TIMEOUT * 2
            try:
                while len(data) < limit and time.monotonic() < deadline:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:  # services that keep the connection open end in a timeout
                pass
            return data
        finally:
            sock.close()
    except (OSError, ValueError):
        return b""


def http_get(address: str, port: int, host: str, path: str = "/", tls: bool = False):
    """(status, headers, start of body), or None."""
    request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: security-assessment\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", "ignore")
    raw = _talk(address, port, request, host if tls else None)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        return None
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return int(parts[1]), headers, body


def _head_proof(command: str, status: int, headers: dict) -> dict:
    shown = "\n".join(f"{k}: {v[:120]}" for k, v in headers.items() if k not in ("set-cookie", "authorization"))
    return {"command": command, "output": f"HTTP {status}\n{shown}"}


def old_tls(address: str, port: int, host: str) -> list[str]:
    """TLS 1.0 and 1.1, if the server accepts them."""
    accepted = []
    for name, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
            context.minimum_version = context.maximum_version = version
            with socket.create_connection((address, port), timeout=TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    accepted.append(name)
        except (OSError, ValueError):
            pass
    return accepted


def certificate_problem(address: str, port: int, host: str, now: float | None = None) -> str:
    """Why the certificate chain is not acceptable, or "" if it is."""
    context = ssl.create_default_context()
    context.check_hostname = False  # AWS host names rarely match the site's certificate
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as exc:
        return exc.verify_message or "not trusted"
    except (OSError, KeyError):
        return ""
    days = int((expires - (now or time.time())) / 86400)
    return f"expires in {days} day(s)" if days < 30 else ""


def _service_checks(ctx: Context, address: str, port: int, label: str, region: str) -> None:
    """Whether a data or control service answers without credentials."""
    found = None
    if port == 6379 and _talk(address, port, b"PING\r\n", limit=7).startswith(b"+PONG"):
        found = ("Redis", f"printf 'PING\\r\\n' | nc -w 3 {address} {port}", "+PONG")
    elif port == 11211 and _talk(address, port, b"version\r\n", limit=8).startswith(b"VERSION "):
        found = ("memcached", f"printf 'version\\r\\n' | nc -w 3 {address} {port}", "VERSION ...")
    elif port == 9200:
        got = http_get(address, port, address) or http_get(address, port, address, tls=True)
        if got and got[0] == 200 and b'"cluster_name"' in got[2]:
            found = ("OpenSearch or Elasticsearch", f"curl -m 10 http://{address}:{port}", 'HTTP 200 with "cluster_name"')
    elif port == 2375:
        got = http_get(address, port, address, "/version")
        if got and got[0] == 200 and b'"ApiVersion"' in got[2]:
            found = ("Docker", f"curl -m 10 http://{address}:{port}/version", 'HTTP 200 with "ApiVersion"')
    elif port == 10250:
        got = http_get(address, port, address, "/pods", tls=True)
        if got and got[0] == 200:
            found = ("kubelet", f"curl -m 10 -k https://{address}:{port}/pods", "HTTP 200")
    if found:
        service, command, output = found
        ctx.add("active-no-auth", "Critical", "Service answers without credentials from the internet",
                "A data or control service accepts requests from anyone.",
                "Close the port and require authentication.", label, f"{service} on port {port}", region,
                proof={"command": command, "output": output})


def _web_checks(ctx: Context, address: str, port: int, host: str, region: str) -> None:
    tls = port in _TLS_PORTS
    url = f"{'https' if tls else 'http'}://{host}" + ("" if port in (80, 443) else f":{port}")
    label = f"{host}:{port}"
    got = http_get(address, port, host, tls=tls)
    if tls:
        old = old_tls(address, port, host)
        if old:
            ctx.add("active-old-tls", "Medium", "Old TLS versions are accepted",
                    "The server completes a handshake with a deprecated protocol.", "Allow TLS 1.2 and later only.",
                    label, ", ".join(old), region, proof={"command": f"openssl s_client -connect {host}:{port} -tls1",
                                                          "output": "handshake completed: " + ", ".join(old)})
        problem = certificate_problem(address, port, host)
        if problem:
            ctx.add("active-certificate", "Medium", "Certificate is expired, expiring or not trusted",
                    "Clients are warned, or will be soon.", "Renew or replace the certificate.", label, problem, region,
                    proof={"command": f"openssl s_client -connect {host}:{port}", "output": problem})
    if not got:
        return
    status, headers, _ = got
    proof = _head_proof(f"curl -sI {url}/", status, headers)
    if not tls and 200 <= status < 300:
        ctx.add("active-no-https", "Medium", "Pages are served over plain HTTP",
                "The site answers without redirecting to HTTPS.", "Redirect all HTTP requests to HTTPS.", label,
                f"HTTP {status}", region, proof=proof)
    if tls and status < 400:
        missing = [h for h in ("strict-transport-security", "x-content-type-options", "content-security-policy")
                   if h not in headers]
        if missing:
            ctx.add("active-headers", "Low", "Security headers are missing",
                    "The browser is not told to apply these protections.", "Send the headers from the application or "
                    "the load balancer.", label, ", ".join(missing), region, proof=proof)
    if re.search(r"\d+\.\d+", headers.get("server", "") + headers.get("x-powered-by", "")):
        ctx.add("active-banner", "Low", "Server software versions are disclosed",
                "Attackers can match the version to known weaknesses.", "Remove version numbers from headers.", label,
                (headers.get("server", "") + " " + headers.get("x-powered-by", "")).strip(), region, proof=proof)
    for path, signature, what in _FILES:
        found = http_get(address, port, host, path, tls)
        if found and found[0] == 200 and signature.search(found[2][:4096]):
            ctx.add("active-exposed-file", "High", "Sensitive file or page is public",
                    "It can reveal source code, settings or credentials.", "Remove it or block the path, then change "
                    "any secret it held.", label, f"{what} at {path}", region,
                    proof={"command": f"curl -s -o /dev/null -w '%{{http_code}}' {url}{path}",
                           "output": f"200, content matches a {what} (not copied into this report)"})


def probe(ctx: Context, host: str, label: str, region: str, ports=PORTS) -> list[int]:
    """Port and service checks of one host. Returns the open ports."""
    address = public_address(host)
    if address is None:
        return []
    with ThreadPoolExecutor(max_workers=16) as pool:
        found = [port for port, is_open in zip(ports, pool.map(lambda p: _open(address, p), ports)) if is_open]
    sensitive = [f"{p} {_SENSITIVE[p]}" for p in found if p in _SENSITIVE]
    if sensitive:
        ctx.add("active-open-ports", "High", "Sensitive ports are reachable from the internet",
                "A connection from outside the account succeeded.", "Restrict the security group or remove the public "
                "address.", label, ", ".join(sensitive), region,
                proof={"command": f"for p in {' '.join(map(str, found))}; do nc -zv -w 3 {address} $p; done",
                       "output": "open: " + ", ".join(map(str, found))})
    for port in found:
        _service_checks(ctx, address, port, label, region)
        if port in _WEB_PORTS:
            _web_checks(ctx, address, port, host, region)
    return found


def anonymous_listing(bucket: str, region: str) -> bool:
    """Whether the bucket can be listed without credentials. Asks for zero keys."""
    host = f"s3.{region}.amazonaws.com"
    address = public_address(host)
    got = address and http_get(address, 443, host, f"/{bucket}?list-type=2&max-keys=0", tls=True)
    return bool(got and got[0] == 200 and b"ListBucketResult" in got[2])


def targets(ctx: Context) -> list[tuple[str, str, str]]:
    """(host to connect to, name in the report, region) from the account's own inventory."""
    found = []
    for region in ctx.regions:
        for reservation in ctx.items("ec2", "describe_instances", "Reservations", region) or []:
            found += [(i["PublicIpAddress"], i["InstanceId"], region) for i in reservation["Instances"]
                      if i.get("PublicIpAddress") and i["State"]["Name"] == "running"]
        found += [(lb["DNSName"], lb["LoadBalancerName"], region)
                  for lb in ctx.items("elbv2", "describe_load_balancers", "LoadBalancers", region) or []
                  if lb.get("Scheme") == "internet-facing" and lb.get("DNSName")]
        found += [(db["Endpoint"]["Address"], db["DBInstanceIdentifier"], region)
                  for db in ctx.items("rds", "describe_db_instances", "DBInstances", region) or []
                  if db.get("PubliclyAccessible") and db.get("Endpoint")]
    listed = ctx.call("cloudfront", "list_distributions") or {}
    found += [(d["DomainName"], d["Id"], "global") for d in listed.get("DistributionList", {}).get("Items", [])
              if d.get("Enabled", True)]
    return found


def run(ctx: Context, on_progress=lambda message: None) -> int:
    """Tests every target. Returns how many were reachable."""
    everything = targets(ctx)
    on_progress(f"Active testing of {len(everything)} address(es) ...")

    def one(target) -> bool:
        host, label, region = target
        try:
            return bool(probe(ctx, host, label, region))
        except Exception as exc:  # one odd server must not end the run
            ctx.skip(f"active test of {label}", region, type(exc).__name__)
            return False

    with ThreadPoolExecutor(max_workers=4) as pool:
        reached = sum(pool.map(one, everything))
    for bucket in (ctx.call("s3", "list_buckets") or {}).get("Buckets", []):
        name = bucket["Name"]
        where = ctx.call("s3", "get_bucket_location", Bucket=name)
        if where is None:
            continue
        region = where.get("LocationConstraint") or "us-east-1"
        region = "eu-west-1" if region == "EU" else region
        if anonymous_listing(name, region):
            ctx.add("active-s3-list", "Critical", "Bucket can be listed by anyone",
                    "An unauthenticated request lists the bucket.", "Turn on Block Public Access.", name,
                    region=region, proof={"command": f"curl 'https://s3.{region}.amazonaws.com/{name}?list-type=2&max-keys=0'",
                                          "output": "HTTP 200 ListBucketResult (no object names requested)"})
    if everything and not reached:
        ctx.skip("active testing", None, "no address answered; check that this computer can reach them")
    return reached
