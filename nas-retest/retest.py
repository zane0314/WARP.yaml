#!/usr/bin/env python3
"""NAS home-broadband 2-stage WARP end-to-end retest runner (HK / JP / TW / US)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import ipaddress
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API_BASE = os.environ.get("WARP_API_BASE", "https://warp.179.cc.cd").rstrip("/")
TOP_TOKEN = os.environ.get("WARP_TOP_TOKEN", "").strip()
INTERVAL_SEC = int(os.environ.get("RETEST_INTERVAL_SEC", "21600"))
TOP_N = int(os.environ.get("TOP_N", "8"))
STAGE1_LIMIT = int(os.environ.get("STAGE1_LIMIT", "32"))
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "/usr/local/bin/mihomo")
TEST_URL = "https://www.gstatic.com/generate_204"
DATA_DIR = os.environ.get("DATA_DIR", "/data")
WG_SERVER_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
EDGE_SNI = "consumer-masque.cloudflareclient.com"
EDGE_URI = "https://cloudflareaccess.com"


def log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    print(f"[{ts}] {msg}", flush=True)


def api_request(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {TOP_TOKEN}",
        "User-Agent": "nas-warp-retest/1.0",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode("utf-8"))


def expand_candidates(endpoints: dict[str, Any]) -> list[dict[str, Any]]:
    """Expand full WARP/MASQUE CIDRs into concrete candidate endpoints."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()

    def add(proto: str, ip: str, port: int) -> None:
        key = (proto, ip, port)
        if key not in seen:
            seen.add(key)
            out.append({"protocol": proto, "ip": ip, "port": port})

    # 1. AmneziaWG: 2 random hosts per /24 x all ports
    awg = endpoints.get("AmneziaWG") or {}
    awg_ports = [int(p) for p in awg.get("ports", [2408, 500, 1701, 4500])]
    for entry in awg.get("ips", []):
        s = str(entry).strip()
        if not s:
            continue
        if "/" in s:
            try:
                net = ipaddress.IPv4Network(s, strict=False)
                hosts = [str(net.network_address + i) for i in random.sample(range(1, max(2, net.num_addresses - 1)), min(2, max(1, net.num_addresses - 2)))]
            except Exception:
                continue
            for h in hosts:
                for p in awg_ports:
                    add("AmneziaWG", h, p)
        elif ":" in s:
            h, p_str = s.rsplit(":", 1)
            if p_str.isdigit():
                add("AmneziaWG", h, int(p_str))
        else:
            for p in awg_ports[:2]:
                add("AmneziaWG", s, p)

    # 2. MASQUE_H3: fixed IPs x top 3 UDP ports
    m3 = endpoints.get("MASQUE_H3") or endpoints.get("MASQUE") or {}
    m3_ports = [int(p) for p in m3.get("ports", [443, 500, 4500])][:3]
    for entry in m3.get("ips", []):
        s = str(entry).strip()
        if s and "/" not in s and ":" not in s:
            for p in m3_ports:
                add("MASQUE_H3", s, p)

    # 3. MASQUE_H2: 1 random host per /24 x top 2 TCP ports (443, 8443)
    m2 = endpoints.get("MASQUE_H2") or {}
    m2_ports = [443, 8443]
    for entry in m2.get("ips", []):
        s = str(entry).strip()
        if "/" in s:
            try:
                net = ipaddress.IPv4Network(s, strict=False)
                h = str(net.network_address + random.randint(1, max(1, net.num_addresses - 2)))
                for p in m2_ports:
                    add("MASQUE_H2", h, p)
            except Exception:
                continue
        elif ":" in s:
            h, p_str = s.rsplit(":", 1)
            if p_str.isdigit():
                add("MASQUE_H2", h, int(p_str))

    return out


def build_warp_proxy_yaml(name: str, item: dict[str, Any], wg: dict[str, Any], masque: dict[str, Any]) -> str:
    proto = item["protocol"]
    ip = item["ip"]
    port = int(item["port"])
    if proto == "AmneziaWG":
        v4 = str(wg.get("v4") or "172.16.0.2")
        if "/" not in v4:
            v4 = f"{v4}/32"
        v6 = str(wg.get("v6") or "")
        if v6 and "/" not in v6:
            v6 = f"{v6}/128"
        res = wg.get("reserved") or [0, 0, 0]
        seed = hashlib.md5(f"{wg['privateKey']}|{ip}|{port}|awg-obfs".encode()).hexdigest()
        jc = 4 + (int(seed[0:4], 16) % 3)
        jmin = 10 + (int(seed[4:8], 16) % 41)
        jmax = jmin + 20 + (int(seed[8:12], 16) % (81 - jmin))
        lines = [
            f"  - name: {json.dumps(name)}",
            "    type: wireguard",
            f"    server: {json.dumps(ip)}",
            f"    port: {port}",
            f"    ip: {json.dumps(v4)}",
        ]
        if v6:
            lines.append(f"    ipv6: {json.dumps(v6)}")
        lines.extend([
            f"    private-key: {json.dumps(wg['privateKey'])}",
            f"    public-key: {json.dumps(WG_SERVER_PUB)}",
            f"    reserved: {json.dumps(res)}",
            "    mtu: 1280",
            "    udp: true",
            "    remote-dns-resolve: true",
            "    dns: [1.1.1.1, 1.0.0.1]",
            f"    amnezia-wg-option: {{jc: {jc}, jmin: {jmin}, jmax: {jmax}, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4}}",
        ])
        return "\n".join(lines)

    # MASQUE_H2 or MASQUE_H3
    v4 = str(masque.get("v4") or "172.16.0.2")
    if "/" not in v4:
        v4 = f"{v4}/32"
    v6 = str(masque.get("v6") or "")
    if v6 and "/" not in v6:
        v6 = f"{v6}/128"
    lines = [
        f"  - name: {json.dumps(name)}",
        "    type: masque",
        f"    server: {json.dumps(ip)}",
        f"    port: {port}",
        f"    ip: {json.dumps(v4)}",
    ]
    if v6:
        lines.append(f"    ipv6: {json.dumps(v6)}")
    lines.extend([
        f"    private-key: {json.dumps(masque['privateKey'])}",
        f"    public-key: {json.dumps(masque['publicKey'])}",
        f"    sni: {json.dumps(EDGE_SNI)}",
        f"    uri: {json.dumps(EDGE_URI)}",
        "    mtu: 1280",
        "    udp: true",
        "    remote-dns-resolve: true",
        "    dns: [1.1.1.1, 1.0.0.1]",
    ])
    if proto == "MASQUE_H2":
        lines.append("    network: h2")
    return "\n".join(lines)


def build_landing_proxy_yaml(name: str, landing: dict[str, Any], dialer: str) -> str:
    lines = [
        f"  - name: {json.dumps(name)}",
        f"    type: {json.dumps(landing['type'])}",
        f"    server: {json.dumps(landing['server'])}",
        f"    port: {int(landing['port'])}",
    ]
    if landing["type"] == "socks5":
        if landing.get("username"):
            lines.append(f"    username: {json.dumps(landing['username'])}")
        if landing.get("password"):
            lines.append(f"    password: {json.dumps(landing['password'])}")
        lines.append(f"    udp: {'true' if landing.get('udp', True) else 'false'}")
    elif landing["type"] == "vless":
        lines.append(f"    uuid: {json.dumps(landing['uuid'])}")
        if landing.get("network"):
            lines.append(f"    network: {json.dumps(landing['network'])}")
        lines.append("    tls: true")
        lines.append("    udp: true")
        if landing.get("flow"):
            lines.append(f"    flow: {json.dumps(landing['flow'])}")
        if landing.get("servername"):
            lines.append(f"    servername: {json.dumps(landing['servername'])}")
        if landing.get("clientFingerprint"):
            lines.append(f"    client-fingerprint: {json.dumps(landing['clientFingerprint'])}")
        ro = landing.get("realityOpts") or {}
        if ro.get("publicKey"):
            lines.append("    reality-opts:")
            lines.append(f"      public-key: {json.dumps(ro['publicKey'])}")
            if ro.get("shortId"):
                lines.append(f"      short-id: {json.dumps(ro['shortId'])}")
    lines.append(f"    dialer-proxy: {json.dumps(dialer)}")
    return "\n".join(lines)


def run_mihomo_delays(proxies_yaml: str, names: list[str], timeout_ms: int = 3000, workers: int = 24) -> dict[str, int]:
    ctrl_port = random.randint(29100, 29900)
    cfg_text = "\n".join([
        "mode: rule",
        "log-level: silent",
        f"external-controller: 127.0.0.1:{ctrl_port}",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "proxies:",
        proxies_yaml,
        "rules:",
        "  - MATCH,DIRECT",
        "",
    ])
    with tempfile.TemporaryDirectory(prefix="mihomo-warp-") as td:
        cfg_path = os.path.join(td, "config.yaml")
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write(cfg_text)
        proc = subprocess.Popen(
            [MIHOMO_BIN, "-d", td, "-f", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for controller
            ready = False
            for _ in range(40):
                if proc.poll() is not None:
                    err = (proc.stderr.read() or b"").decode(errors="replace") if proc.stderr else ""
                    raise RuntimeError(f"mihomo exited early: {err[:400]}")
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/version", timeout=0.5).read()
                    ready = True
                    break
                except Exception:
                    time.sleep(0.15)
            if not ready:
                raise RuntimeError("mihomo controller did not become ready")

            def probe(n: str) -> tuple[str, int | None]:
                q = urllib.parse.urlencode({"url": TEST_URL, "timeout": str(timeout_ms)})
                u = f"http://127.0.0.1:{ctrl_port}/proxies/{urllib.parse.quote(n, safe='')}/delay?{q}"
                try:
                    with urllib.request.urlopen(u, timeout=(timeout_ms / 1000.0) + 1.5) as r:
                        d = json.loads(r.read().decode())
                        val = int(d.get("delay", 0))
                        return (n, val if val > 0 else None)
                except Exception:
                    return (n, None)

            out: dict[str, int] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for n, d in ex.map(probe, names):
                    if d is not None:
                        out[n] = d
            return out
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def run_once() -> None:
    if not TOP_TOKEN:
        raise RuntimeError("WARP_TOP_TOKEN is required")

    # 0. Verify direct home-broadband egress
    try:
        trace = urllib.request.urlopen("https://www.cloudflare.com/cdn-cgi/trace", timeout=8).read().decode()
        info = dict(line.split("=", 1) for line in trace.splitlines() if "=" in line)
        log(f"Egress check: ip={info.get('ip')} loc={info.get('loc')} warp={info.get('warp')}")
    except Exception as e:
        log(f"Egress check warning: {e}")

    # 1. Fetch candidates & credentials from Worker
    cand_resp = api_request("GET", "/api/warp-candidates")
    wg = cand_resp["wg"]
    masque = cand_resp["masque"]
    endpoints = cand_resp["endpoints"]
    landings = cand_resp["landings"]
    candidates = expand_candidates(endpoints)
    log(f"Loaded {len(candidates)} WARP candidates across {len(landings)} regions: {[l['id'] for l in landings]}")

    # 2. Stage 1: direct WARP 204 pre-filter
    s1_blocks: list[str] = []
    s1_map: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(candidates):
        cname = f"W{idx}"
        s1_map[cname] = item
        s1_blocks.append(build_warp_proxy_yaml(cname, item, wg, masque))

    t0 = time.monotonic()
    s1_delays = run_mihomo_delays("\n".join(s1_blocks), list(s1_map.keys()), timeout_ms=2500, workers=32)
    s1_ranked = sorted(s1_delays.items(), key=lambda kv: kv[1])
    log(f"Stage 1 done in {time.monotonic() - t0:.1f}s: {len(s1_ranked)}/{len(candidates)} alive")

    # Pick diverse top candidates: at most 1 per (protocol, /24 subnet) so all alive subnets & MASQUE enter Stage 2
    def subnet24(ip_str: str) -> str:
        parts = ip_str.split(".")
        return ".".join(parts[:3]) if len(parts) == 4 else ip_str

    shortlist: list[tuple[str, dict[str, Any], int]] = []
    seen_proto_sub: set[tuple[str, str]] = set()
    for cname, ms in s1_ranked:
        item = s1_map[cname]
        key = (item["protocol"], subnet24(item["ip"]))
        if key in seen_proto_sub:
            continue
        seen_proto_sub.add(key)
        shortlist.append((cname, item, ms))
        if len(shortlist) >= STAGE1_LIMIT:
            break

    if not shortlist:
        raise RuntimeError("Stage 1 produced 0 alive WARP candidates")

    # 3. Stage 2: 2-hop end-to-end delay per region (2 rounds median)
    s2_blocks: list[str] = []
    chain_names: list[str] = []
    chain_meta: dict[str, tuple[str, dict[str, Any]]] = {}

    for cname, item, _ in shortlist:
        s2_blocks.append(build_warp_proxy_yaml(cname, item, wg, masque))

    for landing in landings:
        rid = str(landing["id"]).lower()
        for cname, item, _ in shortlist:
            ch_name = f"C_{rid}_{cname}"
            s2_blocks.append(build_landing_proxy_yaml(ch_name, landing, cname))
            chain_names.append(ch_name)
            chain_meta[ch_name] = (rid, item)

    t1 = time.monotonic()
    r1 = run_mihomo_delays("\n".join(s2_blocks), chain_names, timeout_ms=3500, workers=24)
    r2 = run_mihomo_delays("\n".join(s2_blocks), list(r1.keys()), timeout_ms=3500, workers=24)
    log(f"Stage 2 done in {time.monotonic() - t1:.1f}s: round1={len(r1)}/{len(chain_names)}, round2={len(r2)}/{len(r1)}")

    regions_out: dict[str, list[dict[str, Any]]] = {}
    for landing in landings:
        rid = str(landing["id"]).lower()
        scored: list[tuple[int, dict[str, Any]]] = []
        for ch_name, (crid, item) in chain_meta.items():
            if crid != rid:
                continue
            d1 = r1.get(ch_name)
            d2 = r2.get(ch_name)
            if d1 is not None and d2 is not None:
                med = (d1 + d2) // 2
                scored.append((med, item))
            elif d1 is not None:
                scored.append((d1 + 100, item))
        scored.sort(key=lambda x: x[0])

        # Strictly diversify by /24 subnet first so Wi-Fi/5G can always pick an Asia-routed subnet
        picked: list[dict[str, Any]] = []
        used_subnets: set[str] = set()
        for ms, item in scored:
            sub = subnet24(item["ip"])
            if sub in used_subnets:
                continue
            used_subnets.add(sub)
            picked.append({"protocol": item["protocol"], "ip": item["ip"], "port": item["port"], "ms": ms})
            if len(picked) >= TOP_N:
                break
        # Ensure at least 1 alive MASQUE_H3/MASQUE_H2 cross-protocol backup if available
        if picked and not any(p["protocol"] != "AmneziaWG" for p in picked):
            masque_best = next(((ms, it) for ms, it in scored if it["protocol"] != "AmneziaWG"), None)
            if masque_best:
                ms, it = masque_best
                entry = {"protocol": it["protocol"], "ip": it["ip"], "port": it["port"], "ms": ms}
                if len(picked) >= TOP_N:
                    picked[-1] = entry
                else:
                    picked.append(entry)
        # Backfill if fewer than TOP_N distinct subnets survived
        if len(picked) < TOP_N:
            used_eps = {(p["protocol"], p["ip"], p["port"]) for p in picked}
            for ms, item in scored:
                ep = (item["protocol"], item["ip"], item["port"])
                if ep in used_eps:
                    continue
                used_eps.add(ep)
                picked.append({"protocol": item["protocol"], "ip": item["ip"], "port": item["port"], "ms": ms})
                if len(picked) >= TOP_N:
                    break
        if picked:
            regions_out[rid] = picked
            summary = ", ".join(f"{p['protocol']}:{p['ip']}:{p['port']}({p['ms']}ms)" for p in picked)
            log(f"Region [{rid}] Top {len(picked)}: {summary}")
        else:
            log(f"Region [{rid}] WARNING: 0 alive 2-hop chains")

    if not regions_out:
        raise RuntimeError("Stage 2 produced 0 alive regional chains")

    # 4. Push to Worker KV
    push_resp = api_request("POST", "/api/warp-top", {"regions": regions_out})
    log(f"Pushed to Worker KV: {push_resp}")

    # 5. Save run report locally
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(os.path.join(DATA_DIR, "last-run.json"), "w", encoding="utf-8") as f:
        json.dump({"at": int(time.time()), "regions": regions_out, "push": push_resp}, f, ensure_ascii=False, indent=2)


def main() -> None:
    once = "--once" in sys.argv
    while True:
        try:
            run_once()
        except Exception as e:
            log(f"ERROR: {e}")
            if once:
                sys.exit(1)
        if once:
            break
        log(f"Sleeping {INTERVAL_SEC}s until next run...")
        time.sleep(INTERVAL_SEC)


if __name__ == "__main__":
    main()
