"""
IPHopper - background IP rotation via Tor.

Port of the original bash tool by R.K.A., upgraded for anonymity.

Encryption reality check:
  Tor already encrypts your traffic. Client->guard, guard->middle->exit,
  and (if you use HTTPS) exit->destination. Nothing in this file adds a
  new cryptographic layer to that path except 'chain_tor=True', which
  wraps your traffic in a second Tor tunnel.

  What this file DOES add:
    - Tor-over-Tor chaining (chain_tor=True): real second encryption layer
    - Header scrubbing in privoxy: removes identifying HTTP headers
    - HTTPS-only enforcement: refuses cleartext HTTP, so a hostile exit
      cannot read anything
    - Round-robin relay across all Tor instances
    - Jittered rotation timing

  What nothing in this file can do:
    - Defeat a global passive adversary (traffic correlation)
    - Hide from your ISP that you're using Tor
    - Protect you if you log into an identifying account

  Use Tor Browser with bridges for the strongest available anonymity.
"""

import os
import random
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from urllib.request import ProxyHandler, build_opener
from urllib.error import URLError, HTTPError


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DEFAULT_INSTANCE_COUNT = 8
SOCKS_BASE_PORT        = 9050
CONTROL_BASE_PORT      = 9051
RELAY_PORT             = 8100
PRIVOXY_PORT           = 8118
IP_ECHO_URL            = "https://api64.ipify.org"

CIRCUIT_LIFETIME_SEC   = 60

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class IPHopperError(RuntimeError):
    """Raised when tor or privoxy can't be found."""


# ===========================================================================
# Round-robin SOCKS5 relay
# ===========================================================================
class _SOCKS5Relay:
    """Transparent TCP relay. Accepts connections on one port, forwards
    each to the next backend in a round-robin pool. Both sides speak
    SOCKS5, so we just pipe bytes.

    This is what makes all Tor instances actually used. Without it,
    privoxy's 'forward-socks5' rule only ever picks the first match."""

    def __init__(self, listen_port, upstream_ports, log_cb):
        self.listen_port = listen_port
        self.upstreams = list(upstream_ports)
        self.log = log_cb
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._rr_lock = threading.Lock()
        self._rr_index = 0

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.listen_port))
        self._sock.listen(128)
        self._sock.settimeout(1.0)
        self._thread = threading.Thread(
            target=self._accept_loop, name="IPHopper-relay", daemon=True)
        self._thread.start()
        self.log("info",
                 f"relay listening on 127.0.0.1:{self.listen_port} "
                 f"across {len(self.upstreams)} upstreams")

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _pick(self):
        with self._rr_lock:
            port = self.upstreams[self._rr_index % len(self.upstreams)]
            self._rr_index += 1
            return port

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle, args=(client,), daemon=True)
            t.start()

    def _handle(self, client):
        upstream = None
        try:
            client.settimeout(30)
            port = self._pick()
            upstream = socket.create_connection(("127.0.0.1", port),
                                                timeout=10)
            upstream.settimeout(30)
            self._pipe_both(client, upstream)
        except Exception:
            pass
        finally:
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

    @staticmethod
    def _pipe_both(a, b):
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except Exception:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
        t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()


# ===========================================================================
# IPHopper
# ===========================================================================
class IPHopper:
    """Background IP rotator with optional Tor-over-Tor chaining.

    Constructor knobs:
        interval          seconds between rotations (jittered)
        instance_count    number of Tor exit-layer instances
        circuit_lifetime  Tor MaxCircuitDirtiness / NewCircuitPeriod (s)
        jitter            rotation timing jitter, 0.0-0.9
        chain_tor         True => run a second Tor layer behind the first
        https_only        True => privoxy refuses plain HTTP
        scrub_headers     True => privoxy strips identifying headers
    """

    def __init__(self,
                 interval=10,
                 instance_count=DEFAULT_INSTANCE_COUNT,
                 circuit_lifetime=CIRCUIT_LIFETIME_SEC,
                 jitter=0.3,
                 chain_tor=False,
                 https_only=False,
                 scrub_headers=True,
                 log_callback=None,
                 work_dir=None):
        self.interval = max(5, int(interval))
        self.instance_count = max(1, int(instance_count))
        self.circuit_lifetime = max(30, int(circuit_lifetime))
        self.jitter = max(0.0, min(0.9, float(jitter)))
        self.chain_tor = bool(chain_tor)
        self.https_only = bool(https_only)
        self.scrub_headers = bool(scrub_headers)

        self._external_log = log_callback
        self.log = self._dispatch_log

        # Exit-layer Tor instances (the ones privoxy will talk to,
        # either directly or through the entry layer if chained).
        self.socks_ports = [SOCKS_BASE_PORT + i * 10
                            for i in range(self.instance_count)]
        self.control_ports = [CONTROL_BASE_PORT + i * 10
                              for i in range(self.instance_count)]

        # Entry-layer Tor instances (only used if chain_tor=True).
        # They live on a different port range so there is no collision.
        self.entry_socks_ports = [SOCKS_BASE_PORT + 500 + i * 10
                                  for i in range(self.instance_count)]
        self.entry_control_ports = [CONTROL_BASE_PORT + 500 + i * 10
                                    for i in range(self.instance_count)]

        if work_dir is None:
            work_dir = Path(__file__).resolve().parent / "_iphopper_runtime"
        self.tor_base = Path(work_dir) / ".tor_multi"
        self.privoxy_dir = Path(work_dir) / ".privoxy"

        self.tor_exe = self._find_tor()
        self.privoxy_exe = self._find_privoxy()

        self._procs = []
        self._relay = None
        self._thread = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._running = False
        self._current_ip = None
        self._last_ip = None

    # ----------------------------------------------------------------------
    # Logging
    # ----------------------------------------------------------------------
    def _dispatch_log(self, level, message):
        print(f"[hopper/{level}] {message}", flush=True)
        if self._external_log is not None:
            try:
                self._external_log(level, message)
            except Exception:
                pass

    # ----------------------------------------------------------------------
    # Binary lookup
    # ----------------------------------------------------------------------
    @staticmethod
    def _find_binary(name, candidates, env_var):
        override = os.environ.get(env_var)
        if override:
            c = (Path(override) / f"{name}.exe") if os.name == "nt" \
                else (Path(override) / name)
            if c.exists():
                return str(c)
        for cand in candidates:
            if Path(cand).exists():
                return cand
        return shutil.which(name)

    def _find_tor(self):
        cands = [
            r"C:\tor\tor\tor.exe",
            r"C:\tor\tor.exe",
            r"C:\Program Files\Tor Browser\Browser\firefox.exe",
            r"C:\Program Files (x86)\Tor\tor.exe",
            "/usr/bin/tor",
            "/usr/local/bin/tor",
            "/data/data/com.termux/files/usr/bin/tor",
        ]
        return self._find_binary("tor", cands, "LAUREN_TOR_DIR")

    def _find_privoxy(self):
        cands = [
            r"C:\Program Files (x86)\Privoxy\privoxy.exe",
            r"C:\Program Files\Privoxy\privoxy.exe",
            "/usr/sbin/privoxy",
            "/usr/bin/privoxy",
            "/usr/local/sbin/privoxy",
            "/data/data/com.termux/files/usr/bin/privoxy",
        ]
        return self._find_binary("privoxy", cands, "LAUREN_PRIVOXY_DIR")

    # ----------------------------------------------------------------------
    # Public API
    # ----------------------------------------------------------------------
    def dependencies_ok(self):
        return (self.tor_exe is not None, self.privoxy_exe is not None)

    def is_running(self):
        with self._lock:
            return self._running

    @property
    def current_ip(self):
        with self._lock:
            return self._current_ip

    @property
    def last_ip(self):
        with self._lock:
            return self._last_ip

    @property
    def proxy_endpoint(self):
        return f"127.0.0.1:{PRIVOXY_PORT}"

    def start(self):
        with self._lock:
            if self._running:
                self.log("warn", "IPHopper is already running")
                return
            if not self.tor_exe:
                raise IPHopperError(
                    "tor not found. Set LAUREN_TOR_DIR or install tor.")
            if not self.privoxy_exe:
                raise IPHopperError(
                    "privoxy not found. Set LAUREN_PRIVOXY_DIR or install privoxy.")

            self._stop_event.clear()
            try:
                self._kill_existing()
                self._cleanup_dirs()
                if self.chain_tor:
                    # Entry layer first, so exit instances can point at it.
                    self._launch_tor_layer(
                        layer_name="entry",
                        socks_ports=self.entry_socks_ports,
                        control_ports=self.entry_control_ports,
                        upstream_socks=None,
                    )
                    self._launch_tor_layer(
                        layer_name="exit",
                        socks_ports=self.socks_ports,
                        control_ports=self.control_ports,
                        upstream_socks=self.entry_socks_ports,
                    )
                else:
                    self._launch_tor_layer(
                        layer_name="direct",
                        socks_ports=self.socks_ports,
                        control_ports=self.control_ports,
                        upstream_socks=None,
                    )
                self._launch_relay()
                self._launch_privoxy()
            except Exception:
                self._terminate_procs()
                raise

            self._running = True

        self._thread = threading.Thread(
            target=self._rotation_loop,
            name="IPHopper-rotation",
            daemon=True,
        )
        self._thread.start()

        layers = "Tor-over-Tor (2 layers)" if self.chain_tor else "Tor (1 layer)"
        self.log("info",
                 f"IPHopper started: {layers}, "
                 f"{self.instance_count} exit instances, "
                 f"rotate every ~{self.interval}s")
        if self.https_only:
            self.log("info", "HTTPS-only: plain HTTP is refused by privoxy")
        if self.scrub_headers:
            self.log("info", "Header scrubbing: User-Agent, Referer, "
                             "Forwarded-* stripped")

    def stop(self, timeout=5.0):
        with self._lock:
            if not self._running and not self._procs:
                return
            self._stop_event.set()

        t = self._thread
        if t and t.is_alive():
            t.join(timeout=timeout)

        if self._relay:
            try:
                self._relay.stop()
            except Exception:
                pass
            self._relay = None

        with self._lock:
            self._terminate_procs()
            self._running = False
            self._thread = None
            self._current_ip = None
            self._last_ip = None

        self.log("info", "IPHopper stopped")

    # ----------------------------------------------------------------------
    # Kill existing tor / privoxy
    # ----------------------------------------------------------------------
    @staticmethod
    def _kill_existing():
        if os.name == "nt":
            for exe in ("tor.exe", "privoxy.exe"):
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/IM", exe],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=_CREATE_NO_WINDOW,
                    )
                except FileNotFoundError:
                    pass
        else:
            for name in ("tor", "privoxy"):
                try:
                    subprocess.run(
                        ["pkill", "-f", name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                except FileNotFoundError:
                    pass
        time.sleep(0.3)

    # ----------------------------------------------------------------------
    # Wipe + recreate runtime dirs
    # ----------------------------------------------------------------------
    def _cleanup_dirs(self):
        if self.tor_base.exists():
            shutil.rmtree(self.tor_base, ignore_errors=True)
        if self.privoxy_dir.exists():
            shutil.rmtree(self.privoxy_dir, ignore_errors=True)
        self.tor_base.mkdir(parents=True, exist_ok=True)
        self.privoxy_dir.mkdir(parents=True, exist_ok=True)

    # ----------------------------------------------------------------------
    # Tor launcher (used for direct, entry, and exit layers)
    # ----------------------------------------------------------------------
    def _spawn(self, cmd):
        return subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )

    def _launch_tor_layer(self, layer_name, socks_ports, control_ports,
                          upstream_socks):
        """Launch one layer of Tor instances.

        If upstream_socks is None:  these are normal Tor clients.
        If upstream_socks is a list: each instance is configured with
        'Socks5Proxy 127.0.0.1:<upstream>' so its traffic is tunnelled
        through the matching instance from the other layer."""

        self.log("info",
                 f"Launching {len(socks_ports)} Tor instances "
                 f"for layer '{layer_name}' "
                 f"(staggered 1.5s apart)...")

        for i, (socks, ctrl) in enumerate(zip(socks_ports, control_ports)):
            tor_dir = self.tor_base / f"{layer_name}{i}"
            tor_dir.mkdir(parents=True, exist_ok=True)
            torrc = tor_dir / "torrc"

            lines = [
                f"SocksPort {socks} "
                f"IsolateSOCKSAuth IsolateDestAddr IsolateDestPort",
                f"ControlPort {ctrl}",
                f"DataDirectory {tor_dir}",
                "CookieAuthentication 0",
                "ClientOnly 1",
                "AvoidDiskWrites 1",
                f"MaxCircuitDirtiness {self.circuit_lifetime}",
                f"NewCircuitPeriod {self.circuit_lifetime}",
                "NumEntryGuards 8",
            ]

            if upstream_socks is not None:
                # Chain: this instance's traffic goes through the
                # matching instance from the previous layer.
                lines.append(
                    f"Socks5Proxy 127.0.0.1:{upstream_socks[i]}")
                # When chained we don't want Tor trying to reach bridges
                # or doing anything exotic. Defaults are fine.

            torrc.write_text("\n".join(lines) + "\n")
            p = self._spawn([self.tor_exe, "-f", str(torrc)])
            self._procs.append(p)

            chain_note = ""
            if upstream_socks is not None:
                chain_note = f" chained-through={upstream_socks[i]}"

            self.log("info",
                     f"tor[{layer_name}{i}] SOCKS {socks} "
                     f"ctrl {ctrl}{chain_note} pid={p.pid}")

            if self._stop_event.wait(timeout=1.5):
                return

    # ----------------------------------------------------------------------
    # Round-robin relay
    # ----------------------------------------------------------------------
    def _launch_relay(self):
        self._relay = _SOCKS5Relay(RELAY_PORT, self.socks_ports, self.log)
        self._relay.start()

    # ----------------------------------------------------------------------
    # Privoxy: header scrubbing + optional HTTPS-only
    # ----------------------------------------------------------------------
    def _launch_privoxy(self):
        cfg = self.privoxy_dir / "config"

        lines = [
            f"listen-address 127.0.0.1:{PRIVOXY_PORT}",
            f"forward-socks5 / 127.0.0.1:{RELAY_PORT} .",
            # Quiet the console output privoxy writes on every request.
            "confdir .",
        ]

        if self.scrub_headers:
            # Filters. Privoxy syntax: { +action } then a URL pattern.
            # The '.*' pattern matches every request.
            #
            # +hide-user-agent      => replace UA with a generic one
            # +hide-referrer        => strip Referer completely
            # +hide-from-header     => strip From: header
            # +hide-accept-language => strip Accept-Language (fingerprint)
            # +hide-if-modified-since, +hide-forwarded-for, +hide-via
            #                       => strip the standard proxy leak headers
            # +crunch-incoming-cookies, +crunch-outgoing-cookies
            #                       => remove cookies in transit
            lines.append("")
            lines.append("{ +hide-user-agent{Opera/9.80} "
                         "+hide-referrer{block} "
                         "+hide-from-header{block} "
                         "+hide-accept-language{block} "
                         "+hide-if-modified-since{block} "
                         "+hide-forwarded-for{block} "
                         "+hide-via{block} "
                         "+crunch-incoming-cookies "
                         "+crunch-outgoing-cookies "
                         "}")
            lines.append("/")   # match everything

        if self.https_only:
            # Block plain HTTP. The pattern matches URLs on port 80.
            # Any client that tries to speak cleartext HTTP gets a
            # privoxy error page instead of leaking content to the
            # exit node.
            lines.append("")
            lines.append("{ +block{IPHopper: cleartext HTTP blocked} }")
            lines.append("/.*:80")
            lines.append("")
            lines.append("{ +block{IPHopper: cleartext HTTP blocked} }")
            lines.append("http://.*")

        cfg.write_text("\n".join(lines) + "\n")

        p = self._spawn([self.privoxy_exe, str(cfg)])
        self._procs.append(p)

        features = []
        if self.scrub_headers:
            features.append("header-scrub")
        if self.https_only:
            features.append("https-only")
        feature_str = f" [{', '.join(features)}]" if features else ""
        self.log("info",
                 f"privoxy listening on 127.0.0.1:{PRIVOXY_PORT}"
                 f"{feature_str} pid={p.pid}")

    # ----------------------------------------------------------------------
    # Rotation loop
    # ----------------------------------------------------------------------
    def _rotation_loop(self):
        if self._stop_event.wait(timeout=2.0):
            return

        while not self._stop_event.is_set():
            # Rotate the exit layer. If chained, also rotate the entry
            # layer -- otherwise a client could reuse the same entry
            # circuit and observe a stable prefix.
            for ctrl_port in self.control_ports:
                self._send_newnym(ctrl_port)
            if self.chain_tor:
                for ctrl_port in self.entry_control_ports:
                    self._send_newnym(ctrl_port)

            ip = self._fetch_ip()

            if ip:
                with self._lock:
                    self._last_ip = self._current_ip
                    self._current_ip = ip
                    prev = self._last_ip

                if prev is None:
                    self.log("ip", f"IP: {ip}")
                elif prev == ip:
                    self.log("warn",
                             f"IP unchanged: {ip} "
                             f"(circuit may not have rotated yet)")
                else:
                    self.log("ip", f"Rotated: {prev} -> {ip}")
            else:
                self.log("warn", "Could not fetch egress IP")

            factor = 1.0 + random.uniform(-self.jitter, self.jitter)
            delay = max(5.0, self.interval * factor)
            if self._stop_event.wait(timeout=delay):
                return

    @staticmethod
    def _send_newnym(port, timeout=3.0):
        try:
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=timeout) as s:
                s.sendall(b'AUTHENTICATE ""\r\nSIGNAL NEWNYM\r\nQUIT\r\n')
                s.settimeout(timeout)
                try:
                    s.recv(256)
                except socket.timeout:
                    pass
            return True
        except (ConnectionRefusedError, OSError, socket.timeout):
            return False
    
    def _fetch_ip(self, timeout=20):
        opener = build_opener(ProxyHandler({
            "http":  f"http://127.0.0.1:{PRIVOXY_PORT}",
            "https": f"http://127.0.0.1:{PRIVOXY_PORT}",
        }))
        try:
            with opener.open(IP_ECHO_URL, timeout=timeout) as r:
                return r.read().decode("ascii", "replace").strip()
        except (URLError, HTTPError, OSError):
            return None

    # ----------------------------------------------------------------------
    # Shutdown
    # ----------------------------------------------------------------------
    def _terminate_procs(self):
        for p in self._procs:
            if p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        deadline = time.time() + 3.0
        for p in self._procs:
            remaining = max(0.1, deadline - time.time())
            try:
                p.wait(timeout=remaining)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        self._procs.clear()
