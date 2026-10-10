"""
Username enumeration across public sites.

Two data sources:
  1. Sherlock's data.json (recommended, 400+ sites, MIT license).
     Download from:
       https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json
     Save it next to this file or pass its path to UsernameChecker().
  2. Built-in list of ~45 sites with well-known URL patterns.
     Used as fallback when data.json isn't present.

Detection:
  - HTTP 200 + no error markers in the body  => likely exists
  - HTTP 404                                  => does not exist
  - Sherlock's data.json supports errorType:
      "status_code"  => status 200 means exists
      "message"      => status 200 but body contains errorMsg => missing
      "response_url" => the site redirects to a canonical URL on hit

Caveats, stated once and not repeated:
  - Same username does not mean same person. "alex" on GitHub and
    "alex" on Instagram are almost certainly different people.
  - Some sites return 200 for missing users; false positives are
    inherent to username enumeration.
  - Scraping a site can violate its ToS even when the data is public.
  - GDPR: profiling EU persons without a legitimate basis is
    regulated. Use for a lawful purpose with a lawful basis.

Typical use:

    from Intelligence.UsernameCheck import UsernameChecker

    uc = UsernameChecker(log_callback=lambda l,m: print(l,m))
    hits = uc.check("someusername")
    for h in hits:
        print(h["site"], h["url"])
"""

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


DEFAULT_TIMEOUT = 12.0
DEFAULT_WORKERS = 16
DEFAULT_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/120.0 Safari/537.36")

# Sites we hit anyway get a small delay between requests.
PER_HOST_MIN_INTERVAL = 0.5

# ---------------------------------------------------------------------------
# Built-in fallback list.
# url: format string with {username}
# method: "status" means 200 = exists; "message" means 200 + no match
#         of error_regex = exists
# ---------------------------------------------------------------------------
BUILTIN_SITES = [
    {"name": "GitHub",         "url": "https://github.com/{u}",                     "method": "status"},
    {"name": "GitLab",         "url": "https://gitlab.com/{u}",                     "method": "status"},
    {"name": "BitBucket",      "url": "https://bitbucket.org/{u}",                  "method": "status"},
    {"name": "Keybase",        "url": "https://keybase.io/{u}",                     "method": "status"},
    {"name": "HackerNews",     "url": "https://news.ycombinator.com/user?id={u}",   "method": "message",
     "error_regex": r"No such user"},
    {"name": "Lobsters",       "url": "https://lobste.rs/~{u}",                     "method": "status"},
    {"name": "DEV.to",         "url": "https://dev.to/{u}",                         "method": "status"},
    {"name": "Medium",         "url": "https://medium.com/@{u}",                    "method": "status"},
    {"name": "Reddit",         "url": "https://www.reddit.com/user/{u}/about.json", "method": "status"},
    {"name": "Pinterest",      "url": "https://www.pinterest.com/{u}/",             "method": "status"},
    {"name": "Tumblr",         "url": "https://{u}.tumblr.com",                     "method": "status"},
    {"name": "Flickr",         "url": "https://www.flickr.com/people/{u}",          "method": "status"},
    {"name": "Vimeo",          "url": "https://vimeo.com/{u}",                      "method": "status"},
    {"name": "Dribbble",       "url": "https://dribbble.com/{u}",                   "method": "status"},
    {"name": "Behance",        "url": "https://www.behance.net/{u}",                "method": "status"},
    {"name": "DeviantArt",     "url": "https://www.deviantart.com/{u}",             "method": "status"},
    {"name": "ArtStation",     "url": "https://www.artstation.com/{u}",             "method": "status"},
    {"name": "Patreon",        "url": "https://www.patreon.com/{u}",                "method": "status"},
    {"name": "Ko-fi",          "url": "https://ko-fi.com/{u}",                      "method": "status"},
    {"name": "BuyMeACoffee",   "url": "https://www.buymeacoffee.com/{u}",           "method": "status"},
    {"name": "PayPal.me",      "url": "https://www.paypal.me/{u}",                  "method": "status"},
    {"name": "Venmo",          "url": "https://venmo.com/{u}",                      "method": "status"},
    {"name": "SoundCloud",     "url": "https://soundcloud.com/{u}",                 "method": "status"},
    {"name": "Bandcamp",       "url": "https://bandcamp.com/{u}",                   "method": "status"},
    {"name": "Mixcloud",       "url": "https://www.mixcloud.com/{u}/",             "method": "status"},
    {"name": "Last.fm",        "url": "https://www.last.fm/user/{u}",               "method": "status"},
    {"name": "Spotify",        "url": "https://open.spotify.com/user/{u}",          "method": "status"},
    {"name": "Twitch",         "url": "https://www.twitch.tv/{u}",                  "method": "status"},
    {"name": "YouTube",        "url": "https://www.youtube.com/@{u}",               "method": "status"},
    {"name": "TikTok",         "url": "https://www.tiktok.com/@{u}",                "method": "status"},
    {"name": "Instagram",      "url": "https://www.instagram.com/{u}/",             "method": "status"},
    {"name": "Snapchat",       "url": "https://www.snapchat.com/add/{u}",           "method": "status"},
    {"name": "Telegram",       "url": "https://t.me/{u}",                           "method": "status"},
    {"name": "Quora",          "url": "https://www.quora.com/profile/{u}",          "method": "status"},
    {"name": "Disqus",         "url": "https://disqus.com/by/{u}/",                 "method": "status"},
    {"name": "About.me",       "url": "https://about.me/{u}",                       "method": "status"},
    {"name": "Linktree",       "url": "https://linktr.ee/{u}",                      "method": "status"},
    {"name": "Substack",       "url": "https://{u}.substack.com",                   "method": "status"},
    {"name": "Write.as",       "url": "https://write.as/{u}/",                      "method": "status"},
    {"name": "WordPress",      "url": "https://{u}.wordpress.com",                  "method": "status"},
    {"name": "Blogger",        "url": "https://{u}.blogspot.com",                   "method": "status"},
    {"name": "Steam",          "url": "https://steamcommunity.com/id/{u}",          "method": "status"},
    {"name": "Xbox Gamertag",  "url": "https://xboxgamertag.com/search/{u}",        "method": "status"},
    {"name": "Roblox",         "url": "https://www.roblox.com/user.aspx?username={u}", "method": "status"},
]


# ---------------------------------------------------------------------------
# Per-host rate limiter
# ---------------------------------------------------------------------------
class _HostLimiter:
    def __init__(self, interval):
        self.interval = interval
        self._last = {}
        self._lock = threading.Lock()

    def wait(self, host):
        with self._lock:
            now = time.time()
            delta = now - self._last.get(host, 0.0)
            if delta < self.interval:
                time.sleep(self.interval - delta)
            self._last[host] = time.time()


# ===========================================================================
# UsernameChecker
# ===========================================================================
class UsernameChecker:
    def __init__(self, sites=None, sherlock_path=None,
                 log_callback=None, timeout=DEFAULT_TIMEOUT,
                 workers=DEFAULT_WORKERS, user_agent=DEFAULT_USER_AGENT,
                 proxy=None):
        """
        sites         : optional list of site dicts (overrides everything)
        sherlock_path : path to Sherlock data.json. If None, looks for
                        'sherlock_data.json' next to this file.
        proxy         : e.g. "http://127.0.0.1:8118" to route through IPHopper
        """
        self._external_log = log_callback
        self.log = self._dispatch_log
        self.timeout = timeout
        self.workers = max(1, int(workers))
        self.user_agent = user_agent
        self.proxy = proxy
        self._limiter = _HostLimiter(PER_HOST_MIN_INTERVAL)

        if sites is not None:
            self.sites = list(sites)
            self.source = "explicit"
        else:
            self.sites = self._load_sherlock(sherlock_path)
            self.source = "sherlock" if self.sites else "builtin"
            if not self.sites:
                self.sites = [self._normalize_builtin(s)
                              for s in BUILTIN_SITES]

        self.log("info",
                 f"UsernameChecker: {len(self.sites)} sites "
                 f"(source={self.source})")

    # ------------------------------------------------------------------
    def _dispatch_log(self, level, message):
        print(f"[username/{level}] {message}", flush=True)
        if self._external_log is not None:
            try:
                self._external_log(level, message)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Sherlock data.json loader
    # ------------------------------------------------------------------
    def _load_sherlock(self, path):
        if path is None:
            path = Path(__file__).with_name("sherlock_data.json")
        path = Path(path)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except Exception as e:
            self.log("warn", f"could not read {path}: {e}")
            return []

        out = []
        for name, spec in raw.items():
            if not isinstance(spec, dict):
                continue
            url = spec.get("url") or spec.get("urlMain")
            if not url or "{username}" not in url and "{u}" not in url:
                # Some entries don't take a username at all; skip.
                continue
            entry = {
                "name": name,
                "url": url.replace("{username}", "{u}"),
                "method": "message" if spec.get("errorMsg")
                          else "status",
                "error_regex": self._regex_from_error(spec),
                "url_main": spec.get("urlMain"),
                "is_nsfw": bool(spec.get("isNSFW")),
                "regex_check": spec.get("regexCheck"),
                "only_regex": spec.get("onlyRegexCheck"),
            }
            out.append(entry)
        return out

    @staticmethod
    def _regex_from_error(spec):
        """Sherlock's data.json has errorMsg OR errorType. Build a
        regex that matches the error page. Best-effort."""
        err = spec.get("errorMsg")
        if isinstance(err, str):
            return re.escape(err)
        if isinstance(err, list):
            return "|".join(re.escape(e) for e in err if e)
        if isinstance(err, dict):
            # errorType == "message": errorMsg is a per-status map
            vals = [v for v in err.values() if isinstance(v, str)]
            if vals:
                return "|".join(re.escape(v) for v in vals)
        return None

    def _normalize_builtin(self, entry):
        return {
            "name": entry["name"],
            "url": entry["url"].replace("{username}", "{u}"),
            "method": entry.get("method", "status"),
            "error_regex": entry.get("error_regex"),
            "url_main": None,
            "is_nsfw": False,
            "regex_check": None,
            "only_regex": False,
        }

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------
    def _fetch(self, url, host):
        """Return (status, body_text_or_None). body is capped at 64KB
        so we don't download entire pages just to check for a marker."""
        self._limiter.wait(host)

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        if HAS_REQUESTS:
            try:
                proxies = ({"http": self.proxy, "https": self.proxy}
                           if self.proxy else None)
                r = requests.get(url, headers=headers,
                                 timeout=self.timeout,
                                 allow_redirects=True,
                                 proxies=proxies,
                                 stream=True)
                body = r.raw.read(65536, decode_content=True)
                try:
                    text = body.decode("utf-8", "replace")
                except Exception:
                    text = ""
                return r.status_code, text
            except requests.RequestException as e:
                self.log("warn", f"{host}: {e}")
                return None, None
        else:
            handlers = []
            if self.proxy:
                handlers.append(urllib.request.ProxyHandler({
                    "http": self.proxy, "https": self.proxy}))
            else:
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)
            req = urllib.request.Request(url, headers=headers)
            try:
                with opener.open(req, timeout=self.timeout) as r:
                    body = r.read(65536)
                    return r.status, body.decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                body = b""
                try:
                    body = e.read(65536)
                except Exception:
                    pass
                return e.code, body.decode("utf-8", "replace")
            except Exception as e:
                self.log("warn", f"{host}: {e}")
                return None, None

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------
    def _check_site(self, username, site):
        name = site["name"]
        url = site["url"].replace("{u}", username)
        host = url.split("//", 1)[-1].split("/", 1)[0].lower()

        status, body = self._fetch(url, host)
        if status is None:
            return {"site": name, "url": url, "status": None,
                    "exists": None, "reason": "request failed"}

        if site.get("method") == "message":
            marker = site.get("error_regex")
            if status == 200 and marker and body:
                if re.search(marker, body, re.IGNORECASE):
                    return {"site": name, "url": url, "status": status,
                            "exists": False, "reason": "error marker present"}
            if status == 200:
                return {"site": name, "url": url, "status": status,
                        "exists": True, "reason": "200, no error marker"}
            return {"site": name, "url": url, "status": status,
                    "exists": False, "reason": f"status {status}"}

        # status-based
        if status == 200:
            return {"site": name, "url": url, "status": 200,
                    "exists": True, "reason": "HTTP 200"}
        if status in (301, 302, 303, 307, 308):
            return {"site": name, "url": url, "status": status,
                    "exists": True, "reason": f"redirect {status}"}
        return {"site": name, "url": url, "status": status,
                "exists": False, "reason": f"status {status}"}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def check(self, username, sites=None, on_hit=None):
        """Check `username` against all sites. Returns a list of hits
        (only the ones that exist). on_hit(site_dict) is called as soon
        as a hit is found, from a worker thread."""
        username = username.strip()
        if not username:
            return []

        site_list = sites if sites is not None else self.sites
        self.log("info",
                 f"Checking '{username}' across {len(site_list)} sites "
                 f"with {self.workers} workers...")

        started = time.time()
        hits = []
        done = 0

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {
                pool.submit(self._check_site, username, s): s
                for s in site_list
            }
            for fut in as_completed(futures):
                done += 1
                try:
                    result = fut.result()
                except Exception as e:
                    site = futures[fut]
                    self.log("warn", f"{site['name']}: {e}")
                    continue
                if result.get("exists"):
                    hits.append(result)
                    if on_hit is not None:
                        try:
                            on_hit(result)
                        except Exception:
                            pass
                if done % 25 == 0:
                    self.log("info",
                             f"  progress: {done}/{len(site_list)} checked, "
                             f"{len(hits)} hits")

        hits.sort(key=lambda h: h["site"].lower())
        elapsed = round(time.time() - started, 2)
        self.log("info",
                 f"Done: {len(hits)} hits across {len(site_list)} sites "
                 f"in {elapsed}s")
        return hits

    def check_async(self, username, on_complete=None, on_hit=None,
                    sites=None):
        """Run check() in a background thread. on_complete(hits) is
        called from that thread; wrap UI updates in self.after(0, ...)."""
        def worker():
            try:
                hits = self.check(username, sites=sites, on_hit=on_hit)
                if on_complete is not None:
                    on_complete(hits)
            except Exception as e:
                self.log("error", f"async check failed: {e}")
                if on_complete is not None:
                    on_complete({"error": str(e)})

        t = threading.Thread(target=worker, name="UsernameCheck",
                             daemon=True)
        t.start()
        return t

    # ------------------------------------------------------------------
    # Graph integration
    # ------------------------------------------------------------------
    def pivot_username(self, username, graph, on_hit=None):
        """Add a 'username' node and connect each found profile."""
        username = username.strip()
        u_node = graph.add_node("username", username)

        def _hit(result):
            site_node = graph.add_node(
                "profile", result["site"],
                url=result["url"], status=result["status"])
            graph.add_edge(u_node.id, site_node.id, "has-profile")
            if on_hit is not None:
                try:
                    on_hit(result)
                except Exception:
                    pass

        hits = self.check(username, on_hit=_hit)
        u_node.properties["hit_count"] = len(hits)
        return u_node, hits


# ---------------------------------------------------------------------------
# Convenience: fetch Sherlock's data.json to the right place.
# ---------------------------------------------------------------------------
SHERLOCK_URL = ("https://raw.githubusercontent.com/sherlock-project/"
                "sherlock/master/sherlock_project/resources/data.json")


def download_sherlock_data(dest=None, log_callback=None):
    """Download Sherlock's data.json. MIT licensed; attribution is in
    their repo. Call this once and UsernameChecker picks it up
    automatically on next instantiation."""
    dest = Path(dest) if dest else Path(__file__).with_name("sherlock_data.json")
    log = log_callback or (lambda lvl, msg: print(f"[{lvl}] {msg}", flush=True))

    log("info", f"Downloading {SHERLOCK_URL}")
    try:
        req = urllib.request.Request(SHERLOCK_URL, headers={
            "User-Agent": DEFAULT_USER_AGENT,
        })
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read()
        with open(dest, "wb") as f:
            f.write(data)
        log("info", f"Saved {len(data)} bytes to {dest}")
        return str(dest)
    except Exception as e:
        log("error", f"download failed: {e}")
        return None
