"""
OSINT - passive reconnaissance with a Maltego-style graph.

Pivot types:
    domain      -> DNS, RDAP, CT subdomains, HTTP fingerprint,
                   robots.txt, security.txt, TLS certificate
    ip          -> PTR, geo, ASN, prefix, RDAP
    asn         -> all announced prefixes
    subdomain   -> recursive (treated like a domain)
    username    -> profile URLs on public sites (via UsernameCheck)
    email       -> MX check + format inference
    phone       -> number-plan metadata (country, region, carrier,
                   line type, timezones). No subscriber lookup.
    image       -> Exif metadata (file you already have)
    certificate -> SAN list, subject, issuer

Public data only. No credential lookups. No subscriber lookups.
No phone->IP correlation (that mapping does not exist publicly).
No face recognition. No reverse image search.

Typical use:

    from Intelligence.OSINT import OSINT, Graph, format_graph_report

    o = OSINT(log_callback=lambda l, m: print(l, m))
    g = Graph()

    o.pivot_domain("example.com", g)
    o.pivot_expand(g, max_rounds=2)

    print(format_graph_report(g))
    open("recon.dot", "w").write(g.to_dot())
"""

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

try:
    import phonenumbers
    from phonenumbers import geocoder as pn_geocoder
    from phonenumbers import carrier as pn_carrier
    from phonenumbers import timezone as pn_timezone
    HAS_PHONENUMBERS = True
except ImportError:
    HAS_PHONENUMBERS = False

try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    HAS_PIL = True
except ImportError:
    HAS_PIL = False


DEFAULT_TIMEOUT = 15.0
USER_AGENT = "Lauren-OSINT/1.0 (urllib)"

RATE_LIMITS = {
    "crt.sh":     3.0,
    "ip-api.com": 2.0,
    "bgpview.io": 2.0,
    "rdap.org":   1.5,
    "default":    1.0,
}

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


# ===========================================================================
# Graph
# ===========================================================================
class Node:
    __slots__ = ("id", "type", "label", "properties")

    def __init__(self, node_id, node_type, label, **properties):
        self.id = node_id
        self.type = node_type
        self.label = label
        self.properties = dict(properties)

    def to_dict(self):
        return {
            "id": self.id,
            "type": self.type,
            "label": self.label,
            "properties": self.properties,
        }


class Edge:
    __slots__ = ("source", "target", "label", "properties")

    def __init__(self, source, target, label, **properties):
        self.source = source
        self.target = target
        self.label = label
        self.properties = dict(properties)

    def to_dict(self):
        return {
            "source": self.source,
            "target": self.target,
            "label": self.label,
            "properties": self.properties,
        }


class Graph:
    """Node/edge container with dedup and traversal helpers."""

    def __init__(self):
        self.nodes = {}
        self.edges = []
        self._edge_keys = set()
        self._adj = {}   # node_id -> set of neighbor ids (undirected)
        self._lock = threading.Lock()

    def add_node(self, node_type, label, node_id=None, **properties):
        if node_id is None:
            node_id = f"{node_type}:{label}"
        with self._lock:
            existing = self.nodes.get(node_id)
            if existing is not None:
                for k, v in properties.items():
                    if k not in existing.properties:
                        existing.properties[k] = v
                return existing
            n = Node(node_id, node_type, label, **properties)
            self.nodes[node_id] = n
            self._adj.setdefault(node_id, set())
            return n

    def add_edge(self, source_id, target_id, label, **properties):
        with self._lock:
            key = (source_id, target_id, label)
            if key in self._edge_keys:
                return
            self._edge_keys.add(key)
            self.edges.append(Edge(source_id, target_id, label, **properties))
            self._adj.setdefault(source_id, set()).add(target_id)
            self._adj.setdefault(target_id, set()).add(source_id)

    def find(self, node_type=None, label=None):
        return [n for n in self.nodes.values()
                if (node_type is None or n.type == node_type)
                and (label is None or n.label == label)]

    def neighbors(self, node_id):
        return [self.nodes[nid] for nid in self._adj.get(node_id, ())
                if nid in self.nodes]

    def shortest_path(self, source_id, target_id):
        """BFS path between two node IDs. Returns list of node IDs, or
        None if unreachable."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return None
        if source_id == target_id:
            return [source_id]
        prev = {source_id: None}
        q = deque([source_id])
        while q:
            cur = q.popleft()
            for nb in self._adj.get(cur, ()):
                if nb in prev:
                    continue
                prev[nb] = cur
                if nb == target_id:
                    path = [nb]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])
                    return list(reversed(path))
                q.append(nb)
        return None

    def summary(self):
        counts = {}
        for n in self.nodes.values():
            counts[n.type] = counts.get(n.type, 0) + 1
        counts["_edges"] = len(self.edges)
        return counts

    def __len__(self):
        return len(self.nodes)

    def to_dict(self):
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_dot(self):
        colours = {
            "domain":      "#4a90d9",
            "subdomain":   "#7fb3e0",
            "ip":          "#d97f4a",
            "asn":         "#d9c04a",
            "prefix":      "#c9a94a",
            "nameserver":  "#6fbf73",
            "mx":          "#6fbf73",
            "cert":        "#b06fd9",
            "http-server": "#a0a0a0",
            "phone":       "#d94a7f",
            "image":       "#5fbfbf",
            "username":    "#d9b04a",
            "profile":     "#c9a04a",
            "email":       "#7fbfa0",
            "note":        "#888888",
        }
        lines = ["digraph OSINT {",
                 '  rankdir=LR;',
                 '  node [shape=box, style="filled,rounded", '
                 'fontname="Helvetica"];']
        for n in self.nodes.values():
            colour = colours.get(n.type, "#cccccc")
            label = n.label.replace('"', '\\"')
            lines.append(f'  "{n.id}" [label="{label}", fillcolor="{colour}"];')
        for e in self.edges:
            lines.append(
                f'  "{e.source}" -> "{e.target}" [label="{e.label}"];')
        lines.append("}")
        return "\n".join(lines)


def format_graph_report(graph):
    lines = []
    lines.append("=" * 72)
    lines.append("OSINT Graph Report")
    lines.append("=" * 72)
    summary = graph.summary()
    lines.append(f"Nodes: {len(graph.nodes)}   Edges: {len(graph.edges)}")
    lines.append("")
    lines.append("By type:")
    for t, c in sorted(summary.items()):
        if t == "_edges":
            continue
        lines.append(f"  {t:14s}  {c}")
    lines.append("")
    for node in sorted(graph.nodes.values(), key=lambda n: (n.type, n.label)):
        lines.append(f"[{node.type}] {node.label}")
        for k, v in node.properties.items():
            if k in ("rdap", "http", "dns", "robots_txt", "security_txt"):
                continue
            vs = str(v)
            if len(vs) > 120:
                vs = vs[:117] + "..."
            lines.append(f"    {k}: {vs}")
        lines.append("")
    lines.append("=" * 72)
    return "\n".join(lines)


# ===========================================================================
# Rate limiter
# ===========================================================================
class _RateLimiter:
    def __init__(self, table):
        self.table = dict(table)
        self._last = {}
        self._lock = threading.Lock()

    def wait(self, host):
        interval = self.table.get(host, self.table.get("default", 1.0))
        with self._lock:
            delta = time.time() - self._last.get(host, 0.0)
            if delta < interval:
                time.sleep(interval - delta)
            self._last[host] = time.time()


# ===========================================================================
# OSINT
# ===========================================================================
class OSINT:
    def __init__(self, log_callback=None, timeout=DEFAULT_TIMEOUT,
                 proxy=None, user_agent=USER_AGENT):
        self._external_log = log_callback
        self.log = self._dispatch_log
        self.timeout = timeout
        self.proxy = proxy
        self.user_agent = user_agent
        self._rate = _RateLimiter(RATE_LIMITS)

    def _dispatch_log(self, level, message):
        print(f"[osint/{level}] {message}", flush=True)
        if self._external_log is not None:
            try:
                self._external_log(level, message)
            except Exception:
                pass

    # ==================================================================
    # HTTP
    # ==================================================================
    def _http_get(self, url, host_key=None, accept="application/json",
                  raw=False, timeout=None):
        host = host_key or urllib.parse.urlparse(url).netloc
        self._rate.wait(host)

        handlers = []
        if self.proxy:
            handlers.append(urllib.request.ProxyHandler({
                "http": self.proxy, "https": self.proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        handlers.append(urllib.request.HTTPSHandler(
            context=ssl.create_default_context()))
        opener = urllib.request.build_opener(*handlers)

        req = urllib.request.Request(url, headers={
            "User-Agent": self.user_agent, "Accept": accept})
        try:
            with opener.open(req, timeout=timeout or self.timeout) as r:
                data = r.read()
        except urllib.error.HTTPError as e:
            self.log("warn", f"HTTP {e.code} from {host}: {e.reason}")
            return None
        except urllib.error.URLError as e:
            self.log("warn", f"URLError from {host}: {e.reason}")
            return None
        except (socket.timeout, TimeoutError):
            self.log("warn", f"timeout from {host}")
            return None
        except Exception as e:
            self.log("warn", f"request to {host} failed: {e}")
            return None

        if raw:
            return data
        try:
            return json.loads(data.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            return None

    # ==================================================================
    # Domain pivot
    # ==================================================================
    def pivot_domain(self, domain, graph, skip_ct=False,
                     skip_robots=False, skip_cert=False):
        domain = domain.strip().lower().rstrip(".")
        d_node = graph.add_node("domain", domain)

        self.log("info", f"DNS: {domain}")
        dns = self.lookup_dns(domain)
        d_node.properties["dns"] = dns
        for rtype, values in dns.items():
            for v in values:
                if rtype in ("A", "AAAA"):
                    ip_node = graph.add_node("ip", v)
                    graph.add_edge(d_node.id, ip_node.id, "resolves-to",
                                   record=rtype)
                elif rtype == "NS":
                    ns = v.rstrip(".").lower()
                    ns_node = graph.add_node("nameserver", ns)
                    graph.add_edge(d_node.id, ns_node.id, "uses-ns")
                elif rtype == "MX":
                    mx = v.rstrip(".").lower()
                    if mx:
                        mx_node = graph.add_node("mx", mx)
                        graph.add_edge(d_node.id, mx_node.id, "uses-mx")

        self.log("info", f"RDAP: {domain}")
        rdap = self.lookup_rdap_domain(domain)
        if rdap:
            d_node.properties["rdap"] = rdap

        if not skip_ct:
            self.log("info", f"CT: {domain}")
            for s in self.enumerate_subdomains(domain):
                s_node = graph.add_node("subdomain", s)
                graph.add_edge(d_node.id, s_node.id, "has-subdomain")

        self.log("info", f"HTTP fingerprint: {domain}")
        http = self.fingerprint_http(f"https://{domain}")
        if http:
            d_node.properties["http"] = http
            server = http.get("headers", {}).get("Server")
            if server:
                srv_node = graph.add_node("http-server", server)
                graph.add_edge(d_node.id, srv_node.id, "served-by")

        if not skip_cert:
            self.pivot_certificate(domain, graph)

        if not skip_robots:
            self.pivot_robots(domain, graph)

        self.pivot_security_txt(domain, graph)

        return d_node

    # ==================================================================
    # IP / ASN pivots
    # ==================================================================
    def pivot_ip(self, ip, graph):
        ip = ip.strip()
        ip_node = graph.add_node("ip", ip)

        ptr = self.reverse_dns(ip)
        if ptr:
            ip_node.properties["ptr"] = ptr

        self.log("info", f"Geo: {ip}")
        geo = self.lookup_ip_geo(ip)
        if geo:
            ip_node.properties["geo"] = geo
            if geo.get("as"):
                asn_node = graph.add_node("asn", geo["as"])
                graph.add_edge(ip_node.id, asn_node.id, "announced-by")

        self.log("info", f"ASN/prefixes: {ip}")
        asn_data = self.lookup_asn(ip)
        if asn_data:
            for p in asn_data.get("prefixes", []):
                prefix = p.get("prefix")
                if not prefix:
                    continue
                p_node = graph.add_node("prefix", prefix,
                                        description=p.get("description"))
                graph.add_edge(ip_node.id, p_node.id, "in-prefix")
                if p.get("asn"):
                    a_node = graph.add_node("asn", f"AS{p['asn']}",
                                            name=p.get("asn_name"))
                    graph.add_edge(p_node.id, a_node.id, "owned-by")

        rdap = self.lookup_rdap_ip(ip)
        if rdap:
            ip_node.properties["rdap"] = rdap

        return ip_node

    def pivot_asn(self, asn, graph):
        asn = str(asn).upper().lstrip("AS")
        a_node = graph.add_node("asn", f"AS{asn}")
        url = f"https://api.bgpview.io/asn/{asn}/prefixes"
        data = self._http_get(url, host_key="bgpview.io")
        if not data or data.get("status") != "ok":
            return a_node
        for p in (data.get("data") or {}).get("ipv4_prefixes", []):
            prefix = p.get("prefix")
            if not prefix:
                continue
            p_node = graph.add_node("prefix", prefix,
                                    description=p.get("description"))
            graph.add_edge(a_node.id, p_node.id, "announces")
        return a_node

    # ==================================================================
    # TLS certificate pivot
    # ==================================================================
    def pivot_certificate(self, host, graph, port=443):
        """Connect to host:port, read the presented certificate, extract
        Subject CN, Issuer CN, and Subject Alternative Names. SANs often
        reveal internal or unadvertised hostnames."""
        self.log("info", f"TLS certificate: {host}:{port}")
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port),
                                          timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
        except Exception as e:
            self.log("warn", f"TLS to {host} failed: {e}")
            return None

        if not cert:
            return None

        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        sans = [name for (typ, name) in cert.get("subjectAltName", [])
                if typ == "DNS"]
        san_label = subject.get("commonName") or host

        c_node = graph.add_node(
            "cert", san_label,
            subject=subject, issuer=issuer,
            not_before=cert.get("notBefore"),
            not_after=cert.get("notAfter"))
        host_node = graph.add_node("domain", host)
        graph.add_edge(host_node.id, c_node.id, "presents-cert")

        for san in sans:
            san_clean = san.lower().lstrip("*.")
            if not san_clean or san_clean == host:
                continue
            s_node = graph.add_node("subdomain", san_clean)
            graph.add_edge(c_node.id, s_node.id, "cert-san")

        self.log("info", f"  CN={san_label}, {len(sans)} SANs")
        return c_node

    # ==================================================================
    # robots.txt / sitemap
    # ==================================================================
    def pivot_robots(self, domain, graph):
        self.log("info", f"robots.txt: {domain}")
        body = self._http_get(f"https://{domain}/robots.txt",
                              host_key=domain, accept="text/plain", raw=True)
        if not body:
            return None
        text = body.decode("utf-8", "replace")

        d_node = graph.add_node("domain", domain)
        d_node.properties["robots_txt"] = text[:8192]

        sitemaps = re.findall(r"(?im)^sitemap:\s*(\S+)", text)
        for sm in sitemaps:
            sm_node = graph.add_node("note", f"sitemap:{sm}",
                                     url=sm, kind="sitemap")
            graph.add_edge(d_node.id, sm_node.id, "has-sitemap")

        disallow = re.findall(r"(?im)^disallow:\s*(\S+)", text)
        if disallow:
            d_node.properties["robots_disallow"] = disallow[:64]

        return text

    def pivot_security_txt(self, domain, graph):
        """RFC 9116 security.txt lookup."""
        for path in ("/.well-known/security.txt", "/security.txt"):
            body = self._http_get(f"https://{domain}{path}",
                                  host_key=domain,
                                  accept="text/plain", raw=True)
            if body:
                text = body.decode("utf-8", "replace")
                d_node = graph.add_node("domain", domain)
                d_node.properties["security_txt"] = text[:8192]
                contacts = re.findall(r"(?im)^contact:\s*(\S+)", text)
                for c in contacts:
                    c_node = graph.add_node("note", f"sec-contact:{c}",
                                            contact=c, kind="security-contact")
                    graph.add_edge(d_node.id, c_node.id, "security-contact")
                self.log("info", f"security.txt found at {path}")
                return text
        return None

    # ==================================================================
    # Username pivot (delegates to UsernameCheck)
    # ==================================================================
    def pivot_username(self, username, graph, checker=None, on_hit=None):
        if checker is None:
            try:
                from .UsernameCheck import UsernameChecker
            except ImportError:
                try:
                    from Intelligence.UsernameCheck import UsernameChecker
                except ImportError:
                    self.log("error",
                             "UsernameCheck module not found; "
                             "cannot pivot username")
                    return graph.add_node("username", username), []

            checker = UsernameChecker(
                log_callback=self._external_log,
                proxy=self.proxy,
                user_agent=self.user_agent)

        u_node = graph.add_node("username", username)

        def _on_hit(result):
            p_node = graph.add_node("profile", result["site"],
                                    url=result["url"],
                                    status=result.get("status"))
            graph.add_edge(u_node.id, p_node.id, "profile-on")
            if on_hit is not None:
                try:
                    on_hit(result)
                except Exception:
                    pass

        hits = checker.check(username, on_hit=_on_hit)
        u_node.properties["hit_count"] = len(hits)
        return u_node, hits

    # ==================================================================
    # Email pivot
    # ==================================================================
    COMMON_EMAIL_FORMATS = [
        "{first}.{last}",
        "{first}{last}",
        "{f}{last}",
        "{first}{l}",
        "{first}_{last}",
        "{first}-{last}",
        "{last}.{first}",
        "{last}{first}",
    ]

    def pivot_email(self, email, graph):
        """Check MX for the email's domain and infer common company
        address formats. This is format inference from public DNS, not
        a mailbox verifier -- we never send mail and never SMTP-probe."""
        email = email.strip()
        if "@" not in email:
            return None
        local, _, domain = email.partition("@")
        domain = domain.lower().rstrip(".")

        e_node = graph.add_node("email", email)
        d_node = graph.add_node("domain", domain)
        graph.add_edge(e_node.id, d_node.id, "at-domain")

        self.log("info", f"MX check for {domain}")
        try:
            mx = dns.resolver.resolve(domain, "MX", lifetime=self.timeout) \
                 if HAS_DNSPYTHON else []
            mx_hosts = sorted(str(r.exchange).rstrip(".") for r in mx)
        except Exception:
            mx_hosts = []

        if mx_hosts:
            e_node.properties["mx"] = mx_hosts
            e_node.properties["deliverable_domain"] = True
            for m in mx_hosts:
                m_node = graph.add_node("mx", m)
                graph.add_edge(d_node.id, m_node.id, "uses-mx")
        else:
            e_node.properties["deliverable_domain"] = False

        parts = re.split(r"[._\-+]", local)
        if len(parts) >= 2:
            first, last = parts[0], parts[-1]
            f, l = first[:1], last[:1]
            candidates = [fmt.format(first=first, last=last, f=f, l=l)
                          for fmt in self.COMMON_EMAIL_FORMATS]
            e_node.properties["format_candidates"] = [
                f"{c}@{domain}" for c in candidates]
        else:
            e_node.properties["format_candidates"] = [
                f"{fmt.format(first=local, last='x', f=local[:1], l='x')}"
                f"@{domain}" for fmt in self.COMMON_EMAIL_FORMATS[:3]]

        return e_node

    # ==================================================================
    # Phone pivot
    # ==================================================================
    def lookup_phone(self, number, default_region=None):
        """Public number-plan metadata only.

        Returns:
            country_code, national, international (formatted),
            e164, region, carrier, timezones, line_type,
            valid, possible

        This is the complete set of fields publicly available for a
        phone number. Subscriber identity, current location, and the
        IP of the device are not obtainable from public data.
        """
        number = number.strip()
        if HAS_PHONENUMBERS:
            try:
                parsed = phonenumbers.parse(number, default_region)
            except Exception as e:
                return {"input": number, "valid": False, "error": str(e)}

            return {
                "input": number,
                "valid": phonenumbers.is_valid_number(parsed),
                "possible": phonenumbers.is_possible_number(parsed),
                "country_code": parsed.country_code,
                "national": str(parsed.national_number),
                "international": phonenumbers.format_number(
                    parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                "e164": phonenumbers.format_number(
                    parsed, phonenumbers.PhoneNumberFormat.E164),
                "region": pn_geocoder.description_for_number(parsed, "en"),
                "carrier": pn_carrier.name_for_number(parsed, "en"),
                "timezones": list(pn_timezone.time_zones_for_number(parsed)),
                "line_type": self._line_type(parsed),
            }

        cleaned = re.sub(r"[^\d+]", "", number)
        m = re.match(r"^\+?(\d{1,3})(\d+)$", cleaned)
        if not m:
            return {"input": number, "valid": False,
                    "error": "phonenumbers library not installed"}
        return {"input": number, "valid": False,
                "country_code": int(m.group(1)),
                "national": m.group(2),
                "note": "install 'phonenumbers' for carrier/region/type"}

    @staticmethod
    def _line_type(parsed):
        if not HAS_PHONENUMBERS:
            return None
        t = phonenumbers.number_type(parsed)
        return {
            phonenumbers.PhoneNumberType.MOBILE: "mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "landline",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE:
                "landline-or-mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium",
            phonenumbers.PhoneNumberType.VOIP: "voip",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal",
            phonenumbers.PhoneNumberType.PAGER: "pager",
            phonenumbers.PhoneNumberType.UAN: "uan",
            phonenumbers.PhoneNumberType.VOICEMAIL: "voicemail",
            phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
        }.get(t, "unknown")

    def pivot_phone(self, number, graph, default_region=None):
        meta = self.lookup_phone(number, default_region=default_region)
        label = meta.get("e164") or meta.get("input") or number
        n = graph.add_node("phone", label)
        n.properties.update(meta)
        return n

    # ==================================================================
    # Image Exif pivot
    # ==================================================================
    def extract_image_metadata(self, image_path):
        if not HAS_PIL:
            return {"error": "Pillow not installed (pip install Pillow)"}
        if not os.path.isfile(image_path):
            return {"error": f"file not found: {image_path}"}
        try:
            img = Image.open(image_path)
        except Exception as e:
            return {"error": f"cannot open image: {e}"}

        out = {"file": os.path.basename(image_path),
               "format": img.format, "mode": img.mode,
               "size": list(img.size)}
        try:
            exif_raw = img._getexif()
        except Exception:
            exif_raw = None
        if not exif_raw:
            out["note"] = "no EXIF data"
            return out

        tags = {}
        for tag_id, value in exif_raw.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if tag == "GPSInfo" and isinstance(value, dict):
                tags["GPSInfo"] = self._decode_gps(value)
            else:
                try:
                    json.dumps(value)
                    tags[tag] = value
                except (TypeError, ValueError):
                    tags[tag] = str(value)
        out["exif"] = tags
        for k in ("Make", "Model", "DateTime", "Software",
                  "ImageDescription", "Artist", "Copyright"):
            if k in tags:
                out[k] = tags[k]
        gps = tags.get("GPSInfo")
        if gps and "latitude" in gps and "longitude" in gps:
            out["gps"] = {"lat": gps["latitude"],
                          "lon": gps["longitude"]}
        return out

    @staticmethod
    def _decode_gps(gps_info):
        out = {GPSTAGS.get(k, str(k)): v for k, v in gps_info.items()}

        def to_dec(coords, ref):
            if not coords or len(coords) < 3:
                return None
            try:
                d, m, s = (float(coords[0]), float(coords[1]),
                           float(coords[2]))
            except (TypeError, ValueError):
                return None
            dec = d + m / 60.0 + s / 3600.0
            if ref in ("S", "W"):
                dec = -dec
            return round(dec, 6)

        lat = to_dec(out.get("GPSLatitude"), out.get("GPSLatitudeRef"))
        lon = to_dec(out.get("GPSLongitude"), out.get("GPSLongitudeRef"))
        if lat is not None:
            out["latitude"] = lat
        if lon is not None:
            out["longitude"] = lon
        return out

    def pivot_image(self, image_path, graph):
        meta = self.extract_image_metadata(image_path)
        label = meta.get("file", os.path.basename(image_path))
        n = graph.add_node("image", label)
        n.properties.update(meta)
        return n

    # ==================================================================
    # Graph BFS expander
    # ==================================================================
    def pivot_expand(self, graph, max_rounds=2, username_checker=None,
                     on_progress=None):
        """Walk the graph and apply the right pivot to every node whose
        type we know how to expand. BFS until max_rounds or nothing new."""
        self.log("info", f"Expanding graph (max_rounds={max_rounds})")

        for round_num in range(max_rounds):
            frontier = [n for n in graph.nodes.values()
                        if not n.properties.get("_pivoted")]
            if not frontier:
                self.log("info", "Nothing left to pivot")
                break

            self.log("info",
                     f"Round {round_num + 1}: {len(frontier)} frontier nodes")

            for node in frontier:
                self._pivot_one(node, graph, username_checker)

                if on_progress is not None:
                    try:
                        on_progress(round_num + 1, node,
                                    graph.summary())
                    except Exception:
                        pass

            self.log("info",
                     f"Round {round_num + 1} done: "
                     f"{len(graph.nodes)} nodes, {len(graph.edges)} edges")

        return graph

    def _pivot_one(self, node, graph, username_checker=None):
        t = node.type
        label = node.label
        try:
            if t in ("domain", "subdomain"):
                self.pivot_domain(label, graph,
                                  skip_ct=(t == "subdomain"),
                                  skip_robots=(t == "subdomain"))
            elif t == "ip":
                self.pivot_ip(label, graph)
            elif t == "asn":
                self.pivot_asn(label, graph)
            elif t == "username":
                self.pivot_username(label, graph,
                                    checker=username_checker)
            elif t == "email":
                self.pivot_email(label, graph)
        except Exception as e:
            self.log("warn", f"pivot {t}:{label} failed: {e}")
        finally:
            node.properties["_pivoted"] = True

    # ==================================================================
    # Async helper
    # ==================================================================
    def run_async(self, func, *args, on_complete=None, **kwargs):
        def worker():
            try:
                result = func(*args, **kwargs)
                if on_complete is not None:
                    on_complete(result)
            except Exception as e:
                self.log("error", f"async task failed: {e}")
                if on_complete is not None:
                    on_complete({"error": str(e)})
        t = threading.Thread(target=worker, name="OSINT-task", daemon=True)
        t.start()
        return t

    # ==================================================================
    # Base lookups
    # ==================================================================
    def lookup_dns(self, domain, record_types=None):
        record_types = record_types or ["A", "AAAA", "MX", "NS", "TXT",
                                        "CNAME", "SOA", "CAA"]
        result = {}
        if HAS_DNSPYTHON:
            for rtype in record_types:
                try:
                    answers = dns.resolver.resolve(domain, rtype,
                                                   lifetime=self.timeout)
                    result[rtype] = [str(r).strip() for r in answers]
                except Exception:
                    continue
            return result

        for rtype in ("A", "AAAA"):
            try:
                infos = socket.getaddrinfo(domain, None,
                                           type=socket.SOCK_STREAM)
                addrs = sorted({i[4][0] for i in infos
                                if (rtype == "A" and ":" not in i[4][0])
                                or (rtype == "AAAA" and ":" in i[4][0])})
                if addrs:
                    result[rtype] = addrs
            except socket.gaierror:
                pass
        for rtype in ("MX", "NS", "TXT", "CNAME", "SOA"):
            vals = self._nslookup(domain, rtype)
            if vals:
                result[rtype] = vals
        return result

    def _nslookup(self, domain, rtype):
        dig = shutil.which("dig")
        if dig:
            try:
                proc = subprocess.run(
                    [dig, "+short", domain, rtype],
                    capture_output=True, text=True, timeout=self.timeout,
                    creationflags=_CREATE_NO_WINDOW)
                return [l.strip() for l in proc.stdout.splitlines() if l.strip()]
            except (subprocess.TimeoutExpired, OSError):
                pass
        ns = shutil.which("nslookup")
        if ns:
            try:
                proc = subprocess.run(
                    [ns, f"-type={rtype}", domain],
                    capture_output=True, text=True, timeout=self.timeout,
                    creationflags=_CREATE_NO_WINDOW)
                return self._parse_nslookup(proc.stdout, rtype)
            except (subprocess.TimeoutExpired, OSError):
                pass
        return []

    @staticmethod
    def _parse_nslookup(text, rtype):
        vals = []
        for line in text.splitlines():
            s = line.strip()
            if not s or any(s.startswith(k) for k in
                            ("Server:", "Address:", "Non-authoritative",
                             "Name:", "can't find", "***")):
                continue
            if rtype == "MX":
                m = re.match(r".*mail exchanger\s*=\s*(\S+)", s)
                if m:
                    vals.append(m.group(1).rstrip("."))
            elif rtype in ("NS", "CNAME"):
                m = re.match(r"(\S+)", s)
                if m and "nameserver" not in s.lower():
                    c = m.group(1)
                    if c.endswith(".") or "." in c:
                        vals.append(c.rstrip("."))
            elif rtype == "TXT":
                m = re.search(r'text\s*=\s*"(.*)"', s)
                if m:
                    vals.append(m.group(1))
        return vals

    def lookup_rdap_domain(self, domain):
        url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
        data = self._http_get(url, host_key="rdap.org")
        if not data:
            return {}
        out = {"handle": data.get("handle"),
               "ldhName": data.get("ldhName"),
               "status": data.get("status", []),
               "nameservers": [], "events": {}, "entities": []}
        for ns in data.get("nameservers", []) or []:
            name = ns.get("ldhName") or ns.get("unicodeName")
            if name:
                out["nameservers"].append(name.lower())
        for ev in data.get("events", []) or []:
            a, d = ev.get("eventAction"), ev.get("eventDate")
            if a and d:
                out["events"][a] = d
        for ent in data.get("entities", []) or []:
            vcard = ent.get("vcardArray") or []
            name = None
            if isinstance(vcard, list) and len(vcard) >= 2:
                for e in vcard[1]:
                    if isinstance(e, list) and e and e[0] == "fn":
                        name = e[3] if len(e) > 3 else None
                        break
            out["entities"].append({"roles": ent.get("roles", []),
                                    "name": name})
        return out

    def lookup_rdap_ip(self, ip):
        url = f"https://rdap.org/ip/{urllib.parse.quote(ip)}"
        data = self._http_get(url, host_key="rdap.org")
        if not data:
            return {}
        return {"handle": data.get("handle"),
                "name": data.get("name"),
                "country": data.get("country"),
                "startAddress": data.get("startAddress"),
                "endAddress": data.get("endAddress"),
                "status": data.get("status", []),
                "events": {e.get("eventAction"): e.get("eventDate")
                           for e in (data.get("events") or [])
                           if e.get("eventAction") and e.get("eventDate")}}

    def enumerate_subdomains(self, domain, limit=None):
        url = (f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}"
               f"&output=json")
        data = self._http_get(url, host_key="crt.sh",
                              timeout=max(self.timeout, 30))
        if not data or not isinstance(data, list):
            return []
        names = set()
        for entry in data:
            nv = entry.get("name_value", "") or ""
            for line in nv.splitlines():
                line = line.strip().lower()
                if not line:
                    continue
                if line.startswith("*."):
                    line = line[2:]
                if line.endswith("." + domain) or line == domain:
                    names.add(line)
        out = sorted(names)
        if limit is not None:
            out = out[:limit]
        self.log("info", f"CT found {len(names)} unique names")
        return out

    def lookup_ip_geo(self, ip):
        url = f"http://ip-api.com/json/{urllib.parse.quote(ip)}"
        data = self._http_get(url, host_key="ip-api.com")
        if not data or data.get("status") != "success":
            return {}
        return {"country": data.get("country"),
                "countryCode": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "zip": data.get("zip"),
                "lat": data.get("lat"), "lon": data.get("lon"),
                "timezone": data.get("timezone"),
                "isp": data.get("isp"), "org": data.get("org"),
                "as": data.get("as"), "asname": data.get("asname"),
                "reverse": data.get("reverse"),
                "mobile": data.get("mobile"),
                "proxy": data.get("proxy"),
                "hosting": data.get("hosting")}

    def lookup_asn(self, ip):
        url = f"https://api.bgpview.io/ip/{urllib.parse.quote(ip)}"
        data = self._http_get(url, host_key="bgpview.io")
        if not data or data.get("status") != "ok":
            return {}
        d = data.get("data") or {}
        prefixes = []
        for p in d.get("prefixes", []) or []:
            prefixes.append({"prefix": p.get("prefix"),
                             "description": p.get("description"),
                             "asn": (p.get("asn") or {}).get("asn"),
                             "asn_name": (p.get("asn") or {}).get("name"),
                             "asn_description": (p.get("asn") or {}).get("description"),
                             "country": (p.get("asn") or {}).get("country_code")})
        return {"rir_allocation": d.get("rir_allocation"),
                "prefixes": prefixes}

    def reverse_dns(self, ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return None

    def fingerprint_http(self, url):
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        host = urllib.parse.urlparse(url).netloc
        self._rate.wait(host)

        handlers = []
        if self.proxy:
            handlers.append(urllib.request.ProxyHandler({
                "http": self.proxy, "https": self.proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        handlers.append(urllib.request.HTTPSHandler(
            context=ssl.create_default_context()))
        opener = urllib.request.build_opener(*handlers)

        req = urllib.request.Request(url, method="HEAD", headers={
            "User-Agent": self.user_agent})
        try:
            with opener.open(req, timeout=self.timeout) as r:
                headers = dict(r.headers.items())
                status = r.status
                final_url = r.url
        except urllib.error.HTTPError as e:
            headers = dict(e.headers.items()) if e.headers else {}
            status = e.code
            final_url = url
        except Exception:
            try:
                req = urllib.request.Request(url, headers={
                    "User-Agent": self.user_agent,
                    "Range": "bytes=0-0"})
                with opener.open(req, timeout=self.timeout) as r:
                    headers = dict(r.headers.items())
                    status = r.status
                    final_url = r.url
            except Exception as e:
                self.log("warn", f"fingerprint failed: {e}")
                return {}

        interesting = ["Server", "X-Powered-By", "Via", "X-Cache",
                       "X-Frame-Options", "X-Content-Type-Options",
                       "Strict-Transport-Security",
                       "Content-Security-Policy",
                       "Referrer-Policy", "Permissions-Policy",
                       "Set-Cookie", "Location", "Alt-Svc"]
        out = {"url": url, "final_url": final_url, "status": status,
               "headers": {k: v for k, v in headers.items()
                           if k in interesting}}
        out["missing_security_headers"] = [
            h for h in ("Strict-Transport-Security",
                        "X-Content-Type-Options",
                        "X-Frame-Options",
                        "Content-Security-Policy",
                        "Referrer-Policy")
            if h not in headers]
        return out
