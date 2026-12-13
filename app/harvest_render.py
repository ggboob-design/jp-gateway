#!/usr/bin/env python3
"""harvest_render.py -- no-TUN harvester for the Render JP gateway.

Adapted from vpngate-auto-sub scripts/harvest.py (form 2 gateway) for a
free Render web-service container: 512MB, sleeps when idle, only
HTTPS/WebSocket exposed, no TUN / NET_ADMIN, ephemeral filesystem.

Differences from the original harvest.py:
  * Liveness is tested with Mihomo itself, not the openvpn binary.
    Mihomo's OpenVPN outbound runs a userspace IP stack
    (ip-stack.mode: auto -> MIPS; docs: wiki.metacubex.one
    /config/proxies/openvpn/), so neither the production path nor the
    test path needs /dev/net/tun or NET_ADMIN. The original needed TUN
    only because the reference openvpn client builds a kernel tunnel.
    Here all candidates go into ONE throwaway Mihomo instance and each
    is probed via its external-controller delay API
    (GET /proxies/{name}/delay), which forces a real OpenVPN handshake
    plus an HTTPS request through the tunnel. Concurrency is capped
    (default 4) to stay inside 512MB.
  * Entrances are VLESS+WS listeners (Render only exposes HTTPS),
    two of them on loopback ports, distinguished by WS path and UUID;
    app/front.py splices the single public $PORT to them by path.
  * Config swap is a hot reload via the external controller
    (PUT /configs?force=true) after `mihomo -t` validation; the
    listeners keep the same ports/paths/UUIDs, so clients do not
    re-import anything. If reload fails, exit code 2 tells the
    supervisor to restart Mihomo with the new config.
  * Single country (JP) only, to fit the free tier.

Kept from the original, deliberately:
  * Node configs are untrusted input. Dangerous OpenVPN directives
    (script-security/up/plugin/management/...) are stripped before any
    field extraction, exactly as harvest.py did before feeding the
    openvpn binary (--script-security 0 there). Nothing here executes
    node-supplied config; Mihomo only receives the extracted
    server/port/cipher/auth/ca/cert/key fields, each whitelist-checked
    with build_clash.safe_token before entering YAML.
  * List fetched over HTTPS only, no plain-HTTP fallback.
  * Admission: alive AND ip-api hosting=false; proxy=false ranks
    first, then accumulated alive_count, then VPN Gate Score.
  * Pinned entry is fail-closed: fallback group [pin, REJECT]; the
    pin only moves when dead/delisted or failing the production-path
    exit-IP check, and every move is logged as PINNED SWITCH.
  * Empty harvest never overwrites the previous config.

UUIDs come from the environment (VLESS_UUID_AUTO / VLESS_UUID_PIN).
If unset, random ones are generated per boot and printed to the log
(the filesystem is ephemeral, so set them in Render env to keep the
client config stable across sleeps/redeploys).
"""
import argparse
import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import build_clash as bc

DATA_DIR = os.environ.get("DATA_DIR", "/data")
MIHOMO = os.environ.get("MIHOMO_BIN", "/usr/local/bin/mihomo")
COUNTRY = os.environ.get("COUNTRY", "JP")
TOP_N = int(os.environ.get("TOP_N", "8"))
CAND_MAX = int(os.environ.get("CAND_MAX", "24"))
BACKUP_N = int(os.environ.get("BACKUP_N", "4"))
CONCURRENCY = int(os.environ.get("TEST_CONCURRENCY", "4"))
TEST_TIMEOUT_MS = int(os.environ.get("TEST_TIMEOUT_MS", "15000"))
AUTO_PORT = int(os.environ.get("AUTO_PORT", "18081"))
PIN_PORT = int(os.environ.get("PIN_PORT", "18082"))
CONTROLLER_PORT = int(os.environ.get("CONTROLLER_PORT", "19090"))
CONTROLLER_SECRET = os.environ.get("CONTROLLER_SECRET", "")
WS_PATH_AUTO = os.environ.get("WS_PATH_AUTO", "/auto")
WS_PATH_PIN = os.environ.get("WS_PATH_PIN", "/pinned")
PUBLIC_HOST = (os.environ.get("PUBLIC_HOST")
               or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
               or "YOUR_SERVICE.onrender.com")

CONFIG = os.path.join(DATA_DIR, "config.yaml")
NEWCFG = os.path.join(DATA_DIR, "config.new.yaml")
STATE_PATH = os.path.join(DATA_DIR, "harvest_state.json")

_uuid_cache = {}


def log(msg):
    print("[%s] %s" % (time.strftime("%F %T"), msg), flush=True)


def uuid_for(kind):
    env = os.environ.get("VLESS_UUID_" + kind, "").strip()
    if env:
        return env
    if kind not in _uuid_cache:
        _uuid_cache[kind] = secrets.token_hex(16)
        # format as uuid
        h = _uuid_cache[kind]
        _uuid_cache[kind] = "%s-%s-4%s-%s-%s" % (
            h[:8], h[8:12], h[13:16], h[16:20], h[20:32])
        log("WARN: VLESS_UUID_%s not set; generated %s for this boot "
            "only -- set it in Render env for a stable client config"
            % (kind, _uuid_cache[kind]))
    return _uuid_cache[kind]


# ---------------- untrusted-config sanitising (kept from harvest.py) ----

_DANGEROUS_DIRECTIVES = frozenset("""
    script-security up down route-up route-pre-down ipchange learn-address
    plugin management client-connect client-disconnect auth-user-pass-verify
    tls-verify log log-append status writepid daemon user group chroot cd
    config ifconfig-up ifconfig-down route route-gateway redirect-gateway
    dhcp-option register-dns block-outside-dns service setenv setenv-safe
    auth-user-pass askpass ca cert key pkcs12 secret tls-auth tls-crypt
    crl-verify extra-certs dh
""".split())


def sanitize_ovpn_config(cfg_text):
    out, in_block = [], False
    for line in cfg_text.splitlines():
        s = line.strip()
        if in_block:
            out.append(line)
            if s.startswith("</"):
                in_block = False
            continue
        if s.startswith("<") and not s.startswith("</"):
            in_block = True
            out.append(line)
            continue
        if not s or s.startswith(("#", ";")):
            out.append(line)
            continue
        directive = s.split(None, 1)[0].lstrip("-").lower()
        if directive in _DANGEROUS_DIRECTIVES or \
                directive.startswith("management-"):
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def sanitized_b64(row):
    cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode(
        "utf-8", errors="replace")
    return base64.b64encode(
        sanitize_ovpn_config(cfg).encode()).decode()


# ---------------- proxy block / groups (adapted from harvest.py) --------

def proxy_block(name, r):
    try:
        o = bc.parse_ovpn(sanitized_b64(r))
    except Exception:
        return None
    if not o["server"] or not o["ca"]:
        return None
    if not all(bc.safe_token(o[k]) for k in ("server", "cipher", "auth")):
        return None
    p = ['  - name: "%s"' % name,
         "    type: openvpn",
         "    server: %s" % o["server"],
         "    port: %d" % o["port"],
         "    proto: %s" % o["proto"],
         "    udp: %s" % ("true" if o["proto"] == "udp" else "false"),
         '    username: "vpn"',
         '    password: "vpn"',
         "    cipher: %s" % o["cipher"],
         # Only the node's own cipher first (see harvest.py: GCM-first
         # handshakes then blackholes data on CBC nodes).
         "    data-ciphers: [%s]" % o["cipher"],
         "    data-ciphers-fallback: %s" % o["cipher"],
         "    auth: %s" % o["auth"],
         '    comp-lzo: "no"',
         "    ip-stack:",
         "      mode: auto",
         "    ca: |",
         bc.yq(o["ca"], 6)]
    if o["cert"]:
        p += ["    cert: |", bc.yq(o["cert"], 6)]
    if o["key"]:
        p += ["    key: |", bc.yq(o["key"], 6)]
    return "\n".join(p)


def _group(name, gtype, members):
    lines = ['  - name: "%s"' % name,
             "    type: %s" % gtype]
    if gtype in ("url-test", "fallback"):
        lines += ['    url: "https://1.1.1.1/cdn-cgi/trace"',
                  "    expected-status: 200",
                  "    interval: 180",
                  "    lazy: false"]
        if gtype == "url-test":
            lines.append("    tolerance: 80")
    lines.append("    proxies:")
    lines += ['      - "%s"' % m for m in members]
    return "\n".join(lines)


GW_DNS = """dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - https://8.8.8.8/dns-query#自动切换
    - https://1.1.1.1/dns-query#自动切换
  proxy-server-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  default-nameserver:
    - 223.5.5.5
"""


def listeners_yaml():
    return """listeners:
  - name: gw-vless-auto
    type: vless
    listen: 127.0.0.1
    port: %d
    proxy: "自动切换"
    allow-insecure: true
    ws-path: "%s"
    users:
      - username: auto
        uuid: "%s"
  - name: gw-vless-pinned
    type: vless
    listen: 127.0.0.1
    port: %d
    proxy: "钉死"
    allow-insecure: true
    ws-path: "%s"
    users:
      - username: pinned
        uuid: "%s"
""" % (AUTO_PORT, WS_PATH_AUTO, uuid_for("AUTO"),
       PIN_PORT, WS_PATH_PIN, uuid_for("PIN"))


def build_config(pref_blocks, pref_names, backup_blocks, backup_names,
                 pin_name):
    groups = [_group("优选", "url-test", pref_names)]
    if backup_names:
        groups.append(_group("备胎组", "url-test", backup_names))
    auto_members = ["优选"] + (["备胎组"] if backup_names else []) \
        + ["REJECT"]
    groups.append(_group("自动切换", "fallback", auto_members))
    # Fail-closed pin: single node + REJECT tail, never jumps IP.
    groups.append(_group("钉死", "fallback", [pin_name, "REJECT"]))
    groups.append(_group("节点选择", "select",
                         ["自动切换"] + pref_names + backup_names))
    return ("mixed-port: 17890\nbind-address: 127.0.0.1\n"
            "allow-lan: false\nmode: rule\nlog-level: info\n"
            "ipv6: false\n"
            "external-controller: 127.0.0.1:%d\n"
            "secret: \"%s\"\n" % (CONTROLLER_PORT, CONTROLLER_SECRET)
            + GW_DNS
            + "\nproxies:\n" + "\n".join(pref_blocks + backup_blocks)
            + "\n\nproxy-groups:\n" + "\n".join(groups)
            + "\n\nrules:\n  - MATCH,节点选择\n\n"
            + listeners_yaml())


def bootstrap_config():
    """Listeners up immediately (Render port opens, health OK) while the
    first harvest runs; everything REJECTs until a pool lands."""
    groups = [_group("优选", "fallback", ["REJECT"]),
              _group("自动切换", "fallback", ["优选", "REJECT"]),
              _group("钉死", "fallback", ["REJECT"]),
              _group("节点选择", "select", ["自动切换"])]
    return ("mixed-port: 17890\nbind-address: 127.0.0.1\n"
            "allow-lan: false\nmode: rule\nlog-level: info\n"
            "ipv6: false\n"
            "external-controller: 127.0.0.1:%d\n"
            "secret: \"%s\"\n" % (CONTROLLER_PORT, CONTROLLER_SECRET)
            + GW_DNS
            + "\nproxies: []\n\nproxy-groups:\n" + "\n".join(groups)
            + "\n\nrules:\n  - MATCH,节点选择\n\n"
            + listeners_yaml())


# ---------------- no-TUN liveness via a throwaway Mihomo ----------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _controller(port, path, timeout=10, method="GET", body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path), method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + CONTROLLER_SECRET,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def batch_delay_test(items):
    """items: [(name, row)] -> {ip: (alive, reason)}.
    One throwaway Mihomo, delay API per candidate, capped concurrency.
    A positive delay means: OpenVPN handshake OK and an HTTPS request
    through the tunnel returned -- the production path itself."""
    blocks, names = [], []
    for name, r in items:
        b = proxy_block(name, r)
        if b:
            blocks.append(b)
            names.append(name)
    results = {r["IP"]: (False, "unrenderable") for _, r in items}
    if not blocks:
        return results
    ctl, mixed = _free_port(), _free_port()
    d = tempfile.mkdtemp(prefix="gwtest-", dir=DATA_DIR)
    cfg = os.path.join(d, "c.yaml")
    text = ("mixed-port: %d\nbind-address: 127.0.0.1\nallow-lan: false\n"
            "mode: rule\nlog-level: warning\nipv6: false\n"
            "external-controller: 127.0.0.1:%d\nsecret: \"%s\"\n"
            "\nproxies:\n%s\n\nproxy-groups:\n"
            "  - name: g\n    type: select\n    proxies: [%s]\n"
            "rules:\n  - MATCH,g\n"
            % (mixed, ctl, CONTROLLER_SECRET, "\n".join(blocks),
               ", ".join('"%s"' % n for n in names)))
    with open(cfg, "w") as f:
        f.write(text)
    proc = subprocess.Popen([MIHOMO, "-d", d, "-f", cfg],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                _controller(ctl, "/version", timeout=3)
                break
            except Exception:
                if time.monotonic() > deadline or proc.poll() is not None:
                    log("ERROR: test Mihomo did not come up")
                    return results
                time.sleep(0.5)
        name_by_ip = {r["IP"]: name for name, r in items}

        def probe(ip):
            name = name_by_ip[ip]
            q = urllib.parse.urlencode(
                {"timeout": TEST_TIMEOUT_MS,
                 "url": "https://1.1.1.1/cdn-cgi/trace",
                 "expected": "200"})
            try:
                _, body = _controller(
                    ctl, "/proxies/%s/delay?%s"
                    % (urllib.parse.quote(name, safe=""), q),
                    timeout=TEST_TIMEOUT_MS / 1000 + 10)
                delay = json.loads(body).get("delay", 0)
                return ip, (delay > 0,
                            "ok %dms" % delay if delay > 0 else "delay0")
            except Exception as e:
                return ip, (False, type(e).__name__)

        with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
            for ip, verdict in ex.map(probe, list(name_by_ip)):
                results[ip] = verdict
        return results
    finally:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
        shutil.rmtree(d, ignore_errors=True)


def _exit_ok(ip):
    try:
        req = urllib.request.Request(
            "http://ip-api.com/json/%s?fields=status,countryCode,hosting"
            % ip)
        with urllib.request.urlopen(req, timeout=10) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
        return (d.get("status") == "success"
                and d.get("countryCode") == COUNTRY
                and not d.get("hosting"))
    except Exception:
        return False


def pin_exit_test(r):
    """Production-path exit check for a pin candidate (as harvest.py):
    throwaway Mihomo, HTTPS echo through the tunnel, exit must be the
    node's own IP or another non-hosting IP in-country."""
    name = bc.node_name(COUNTRY, r)
    block = proxy_block(name, r)
    if not block:
        return False
    mixed = _free_port()
    d = tempfile.mkdtemp(prefix="gwpin-", dir=DATA_DIR)
    cfg = os.path.join(d, "c.yaml")
    with open(cfg, "w") as f:
        f.write("mixed-port: %d\nbind-address: 127.0.0.1\n"
                "allow-lan: false\nmode: rule\nlog-level: warning\n"
                "ipv6: false\n\nproxies:\n%s\n\nproxy-groups:\n"
                "  - name: g\n    type: select\n    proxies: [\"%s\"]\n"
                "rules:\n  - MATCH,g\n" % (mixed, block, name))
    proc = subprocess.Popen([MIHOMO, "-d", d, "-f", cfg],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": "http://127.0.0.1:%d" % mixed,
             "https": "http://127.0.0.1:%d" % mixed}))
        for _ in range(2):
            try:
                with opener.open("https://api.ipify.org",
                                 timeout=25) as resp:
                    seen = resp.read().decode().strip()
                if seen == r["IP"]:
                    return True
                if seen:
                    return _exit_ok(seen)
            except Exception:
                pass
            time.sleep(2)
        return False
    finally:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
        shutil.rmtree(d, ignore_errors=True)


# ---------------- state / activation ------------------------------------

def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except Exception:
        return {"nodes": {}, "pinned": None}


def save_state(state):
    tmp = "%s.tmp.%d" % (STATE_PATH, os.getpid())
    with open(tmp, "w") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE_PATH)


def client_links():
    def link(kind, path, label):
        return ("vless://%s@%s:443?encryption=none&security=tls"
                "&type=ws&host=%s&path=%s#%s"
                % (uuid_for(kind), PUBLIC_HOST, PUBLIC_HOST,
                   urllib.parse.quote(path, safe=""), label))
    return (link("AUTO", WS_PATH_AUTO, "JP家宽自动池"),
            link("PIN", WS_PATH_PIN, "JP家宽钉死"))


def activate(reload_api=True):
    """Validate, swap, hot-reload. Returns 0 ok, 1 keep-old,
    2 swapped-but-reload-failed (supervisor must restart Mihomo)."""
    r = subprocess.run([MIHOMO, "-t", "-d", DATA_DIR, "-f", NEWCFG],
                       capture_output=True, text=True)
    if r.returncode != 0:
        log("FAIL: mihomo -t rejected new config; keeping old. %s"
            % (r.stdout + r.stderr).strip()[:300])
        return 1
    if os.path.exists(CONFIG):
        shutil.copy2(CONFIG, CONFIG + ".bak")
    os.replace(NEWCFG, CONFIG)
    if not reload_api:
        log("OK: config validated and swapped (reload skipped)")
        return 0
    try:
        _controller(CONTROLLER_PORT, "/configs?force=true", timeout=15,
                    method="PUT", body={"path": CONFIG})
        log("OK: config hot-reloaded via controller")
        return 0
    except Exception as e:
        log("WARN: hot reload failed (%s); supervisor restart needed"
            % type(e).__name__)
        return 2


# ---------------- one harvest round -------------------------------------

def harvest(csv_path=None, reload_api=True):
    log("harvest start (country=%s)" % COUNTRY)
    os.makedirs(DATA_DIR, exist_ok=True)
    state = load_state()
    nodes_state = state.setdefault("nodes", {})
    raw = bc.fetch_csv_text(csv_path)
    rows = bc.parse_rows(raw, COUNTRY)
    cand = [x for x in rows
            if not x[3]["HostName"].startswith("public-vpn")]
    backup_rows = [x for x in rows
                   if x[3]["HostName"].startswith("public-vpn")][:BACKUP_N]
    pinned = state.get("pinned")
    # Candidate net: top by Score, plus the current pin wherever it sits.
    cand = cand[:CAND_MAX]
    cand_ips = {x[3]["IP"] for x in cand}
    if pinned and pinned["ip"] not in cand_ips:
        for x in rows:
            if x[3]["IP"] == pinned["ip"] and \
                    not x[3]["HostName"].startswith("public-vpn"):
                cand.append(x)
                cand_ips.add(pinned["ip"])
                break
    log("candidates: %d %s non-public (of %d total), backup %d"
        % (len(cand), COUNTRY, len(rows), len(backup_rows)))
    if not cand:
        log("ERROR: no candidates; keeping previous config")
        return 1

    verdicts, degraded, _ = bc.ip_check([r["IP"] for (_, _, _, r) in cand])
    if degraded:
        log("WARN: ip_check degraded (some verdicts unknown)")

    items = [(bc.node_name(COUNTRY, r), r) for (_, _, _, r) in cand]
    results = batch_delay_test(items)

    now = time.time()
    alive_ips, dead_reasons = [], {}
    for (_, _, _, r) in cand:
        ip = r["IP"]
        alive, reason = results.get(ip, (False, "untested"))
        ent = nodes_state.setdefault(
            ip, {"hostname": r["HostName"], "first_seen": now,
                 "last_seen": now, "last_alive": None, "alive_count": 0,
                 "last_result": ""})
        ent.update(hostname=r["HostName"], country=COUNTRY,
                   last_seen=now,
                   last_result="alive" if alive else "dead:" + reason)
        if alive:
            ent["last_alive"] = now
            ent["alive_count"] = int(ent.get("alive_count", 0)) + 1
            alive_ips.append(ip)
        else:
            k = reason.split(":")[0].split(" ")[0]
            dead_reasons[k] = dead_reasons.get(k, 0) + 1
    log("tested alive: %d/%d; dead reasons: %s"
        % (len(alive_ips), len(cand),
           json.dumps(dead_reasons, ensure_ascii=False)))

    def admit_key(item):
        v = verdicts.get(item[3]["IP"])
        tier = 0 if (v and not v["proxy"]) else 1
        return (tier,
                -int(nodes_state.get(item[3]["IP"], {})
                     .get("alive_count", 0)),
                -item[0])

    admitted = [x for x in cand
                if results[x[3]["IP"]][0]
                and verdicts.get(x[3]["IP"])
                and not verdicts[x[3]["IP"]]["hosting"]]
    admitted.sort(key=admit_key)
    log("admitted (alive+hosting=false): %d" % len(admitted))
    if not admitted and not alive_ips:
        log("ERROR: zero alive; keeping previous config")
        save_state(state)
        return 1

    # --- pin: move only when dead/delisted/gw-path-failed ---
    switch_reason = None
    if pinned:
        if pinned["ip"] not in cand_ips and \
                pinned["ip"] not in {x[3]["IP"] for x in rows}:
            switch_reason = "delisted"
        elif not results.get(pinned["ip"], (False, ""))[0]:
            switch_reason = results[pinned["ip"]][1]
    else:
        switch_reason = "initial"
    pin_cands, seen = [], set()
    if pinned and switch_reason is None:
        pin_cands += [x for x in cand if x[3]["IP"] == pinned["ip"]]
        seen.add(pinned["ip"])
    for x in admitted + sorted(
            (x for x in cand if results[x[3]["IP"]][0]), key=admit_key):
        if x[3]["IP"] not in seen:
            pin_cands.append(x)
            seen.add(x[3]["IP"])
    chosen = None
    for item in pin_cands[:4]:
        ok = pin_exit_test(item[3])
        log("pin exit test %s (%s): %s"
            % (item[3]["HostName"], item[3]["IP"],
               "PASS" if ok else "FAIL"))
        if ok:
            chosen = item
            break
    if chosen is None:
        chosen = pin_cands[0]
        log("WARN: no pin candidate passed exit test; using first "
            "unverified")
    if pinned and switch_reason is None \
            and chosen[3]["IP"] == pinned["ip"]:
        log("pinned kept: %s (%s)" % (pinned["ip"], pinned["hostname"]))
    else:
        if switch_reason is None:
            switch_reason = "gw-path-failed"
        old = pinned["ip"] if pinned else "none"
        cr = chosen[3]
        pinned = {"ip": cr["IP"], "hostname": cr["HostName"],
                  "name": bc.node_name(COUNTRY, cr), "since": now}
        state["pinned"] = pinned
        log("PINNED SWITCH: %s -> %s, reason: %s"
            % (old, cr["IP"], switch_reason))

    preferred = admitted[:TOP_N]
    if chosen[3]["IP"] not in {x[3]["IP"] for x in preferred}:
        preferred.append(chosen)
    pref_blocks, pref_names = [], []
    for item in preferred:
        name = bc.node_name(COUNTRY, item[3])
        b = proxy_block(name, item[3])
        if b:
            pref_blocks.append(b)
            pref_names.append(name)
    backup_blocks, backup_names = [], []
    for item in backup_rows:
        name = bc.node_name(COUNTRY, item[3]) + "-pub"
        b = proxy_block(name, item[3])
        if b and name not in pref_names:
            backup_blocks.append(b)
            backup_names.append(name)
    if not pref_blocks:
        log("ERROR: preferred pool rendered empty; keeping old config")
        save_state(state)
        return 1

    text = build_config(pref_blocks, pref_names, backup_blocks,
                        backup_names, pinned["name"])
    with open(NEWCFG, "w", encoding="utf-8") as f:
        f.write(text)
    rc = activate(reload_api=reload_api)
    save_state(state)
    auto_link, pin_link = client_links()
    log("client entry (auto): %s" % auto_link)
    log("client entry (pinned): %s" % pin_link)
    log("harvest done: candidates=%d alive=%d admitted=%d pool=%d "
        "backup=%d pinned=%s activated_rc=%d"
        % (len(cand), len(alive_ips), len(admitted), len(pref_names),
           len(backup_names), pinned["ip"], rc))
    return rc


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", default=None,
                    help="local VPN Gate CSV snapshot (offline test)")
    ap.add_argument("--no-reload", action="store_true",
                    help="validate+swap only, no controller reload")
    ap.add_argument("--bootstrap", action="store_true",
                    help="write bootstrap config if none exists, exit")
    args = ap.parse_args()
    os.makedirs(DATA_DIR, exist_ok=True)
    if args.bootstrap:
        if not os.path.exists(CONFIG):
            with open(CONFIG, "w", encoding="utf-8") as f:
                f.write(bootstrap_config())
            log("bootstrap config written")
        return 0
    return harvest(csv_path=args.csv, reload_api=not args.no_reload)


if __name__ == "__main__":
    sys.exit(main())
