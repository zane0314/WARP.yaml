"""NAS home-broadband full-subnet 5-round WARP end-to-end retest runner (HK / JP / TW / US).

Features:
- Full-subnet coverage: tests all /24 WARP/MASQUE subnets directly in 2-hop mode (no Stage 1 truncation).
- Incumbent retention: loads previous Top-N winners from /data/last-run.json into every run.
- 5-round latency sampling (zero download traffic): requires >=4/5 success, ranks by P50 + 0.5*spread.
- 15% hysteresis: keeps previous #1 incumbent at #1 unless challenger beats score by >=15%.
- Strict /24 deduplication + 1 cross-protocol MASQUE backup slot per region.
- Staggered CST (UTC+8) schedule at :10 and :40, skipping nas-homebb-retest windows
  (02:30-03:20, 08:30-09:20, 14:30-15:20, 20:30-21:20 CST).
"""

from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Any

API_BASE = os.environ.get("WARP_API_BASE", "https://warp.179.cc.cd").rstrip("/")
TOP_TOKEN = os.environ.get("WARP_TOP_TOKEN", "").strip()
TOP_N = int(os.environ.get("TOP_N", "8"))
SAMPLE_ROUNDS = int(os.environ.get("SAMPLE_ROUNDS", "5"))
MIN_OK_ROUNDS = int(os.environ.get("MIN_OK_ROUNDS", "4"))
HYSTERESIS_RATIO = float(os.environ.get("HYSTERESIS_RATIO", "0.15"))
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "/usr/local/bin/mihomo")
TEST_URL = "https://www.gstatic.com/generate_204"
DATA_DIR = os.environ.get("DATA_DIR", "/data")
LAST_RUN_FILE = os.path.join(DATA_DIR, "last-run.json")
WG_SERVER_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
EDGE_SNI = "consumer-masque.cloudflareclient.com"
EDGE_URI = "https://cloudflareaccess.com"
CST = datetime.timezone(datetime.timedelta(hours=8))

# nas-homebb-retest runs heavy 25MiB downloads at 02:30, 08:30, 14:30, 20:30 CST (~20-45m).
BLACKOUT_WINDOWS_CST: tuple[tuple[int, int], ...] = (
    (2 * 60 + 30, 3 * 60 + 20),
    (8 * 60 + 30, 9 * 60 + 20),
    (14 * 60 + 30, 15 * 60 + 20),
    (20 * 60 + 30, 21 * 60 + 20),
)


def log(msg: str) -> None:
    ts = datetime.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S CST")
    print(f"[{ts}] {msg}", flush=True)


def subnet24(ip_str: str) -> str:
    parts = ip_str.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip_str


def is_in_blackout(dt_cst: datetime.datetime) -> bool:
    mins = dt_cst.hour * 60 + dt_cst.minute
    return any(start <= mins < end for start, end in BLACKOUT_WINDOWS_CST)


def seconds_until_next_slot() -> tuple[int, datetime.datetime]:
    """Next :10 or :40 CST slot outside nas-homebb-retest blackout windows."""
    now = datetime.datetime.now(CST)
    cand = now.replace(second=0, microsecond=0) + datetime.timedelta(minutes=1)
    while True:
        if cand.minute in (10, 40) and not is_in_blackout(cand):
            return max(1, int((cand - now).total_seconds())), cand
        cand += datetime.timedelta(minutes=1)


def api_request(method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {TOP_TOKEN}",
        "User-Agent": "nas-warp-retest/2.0",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{API_BASE}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode("utf-8"))


def load_last_run() -> dict[str, list[dict[str, Any]]]:
    try:
        with open(LAST_RUN_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        regions = data.get("regions")
        return regions if isinstance(regions, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def build_full_subnet_candidates(
    endpoints: dict[str, Any],
    prev_regions: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Build full-subnet candidate list: all previous incumbents + 1 representative per /24 subnet."""
    out: list[dict[str, Any]] = []
    seen_ep: set[tuple[str, str, int]] = set()
    covered_proto_sub: set[tuple[str, str]] = set()

    def add(proto: str, ip: str, port: int, incumbent: bool = False) -> None:
        ep = (proto, ip, port)
        if ep in seen_ep:
            return
        seen_ep.add(ep)
        covered_proto_sub.add((proto, subnet24(ip)))
        out.append({"protocol": proto, "ip": ip, "port": port, "incumbent": incumbent})

    # 1. Retain previous Top-N winners (incumbents) first so good IPs never vanish
    for items in prev_regions.values():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            proto = str(item.get("protocol") or "AmneziaWG")
            ip = str(item.get("ip") or "").strip()
            port = int(item.get("port") or 0)
            if ip and 1 <= port <= 65535:
                add(proto, ip, port, incumbent=True)

    # 2. AmneziaWG: guarantee every /24 subnet in ips.json is covered
    awg = endpoints.get("AmneziaWG") or {}
    awg_ports = [int(p) for p in (awg.get("ports") or [4500, 500, 2408, 1701])]
    for entry in awg.get("ips", []):
        s = str(entry).strip()
        if not s:
            continue
        if "/" in s:
            try:
                net = ipaddress.IPv4Network(s, strict=False)
                h = str(net.network_address + random.randint(1, max(1, net.num_addresses - 2)))
                sub = subnet24(h)
                # Always test a fresh challenger in every /24 (using 1 rotated port)
                if ("AmneziaWG", sub) not in covered_proto_sub:
                    add("AmneziaWG", h, random.choice(awg_ports))
                else:
                    # Also add 1 fresh challenger for incumbent subnets to discover faster hosts/ports
                    add("AmneziaWG", h, random.choice(awg_ports))
            except ValueError:
                log(f"Skipping invalid subnet: {s}")
        elif ":" in s:
            h, p_str = s.rsplit(":", 1)
            if p_str.isdigit():
                add("AmneziaWG", h, int(p_str))

    # H3 feeds may list several fixed hosts per /24. Sample one new host per pool.
    m3 = endpoints.get("MASQUE_H3") or endpoints.get("MASQUE") or {}
    m3_ports = [int(p) for p in (m3.get("ports") or [443, 500])[:2]]
    h3_nets: set[ipaddress.IPv4Network] = set()
    retained = {r["ip"] for r in out if r["protocol"] == "MASQUE_H3"}
    for entry in m3.get("ips", []):
        try:
            net = ipaddress.IPv4Network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen not in (24, 32):
            continue
        net = net.supernet(new_prefix=24)
        if net in h3_nets:
            continue
        h3_nets.add(net)
        hosts = [str(ip) for ip in net.hosts() if str(ip) not in retained]
        if hosts:
            add("MASQUE_H3", random.choice(hosts), random.choice(m3_ports))

    # 4. MASQUE_H2: cover all /24 subnets (port 443)
    m2 = endpoints.get("MASQUE_H2") or {}
    for entry in m2.get("ips", []):
        s = str(entry).strip()
        if "/" in s:
            try:
                net = ipaddress.IPv4Network(s, strict=False)
                h = str(net.network_address + random.randint(1, max(1, net.num_addresses - 2)))
                if ("MASQUE_H2", subnet24(h)) not in covered_proto_sub:
                    add("MASQUE_H2", h, 443)
            except ValueError:
                log(f"Skipping invalid subnet: {s}")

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


def run_mihomo_multi_round(
    proxies_yaml: str,
    names: list[str],
    rounds: int = 5,
    timeout_ms: int = 3000,
    workers: int = 24,
) -> dict[str, list[int]]:
    """Run multi-round delay probes inside one Mihomo instance; only round-1 survivors continue."""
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
            ready = False
            for _ in range(40):
                if proc.poll() is not None:
                    err = (proc.stderr.read() or b"").decode(errors="replace") if proc.stderr else ""
                    raise RuntimeError(f"mihomo exited early: {err[:400]}")
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/version", timeout=0.5).read()
                    ready = True
                    break
                except (OSError, http.client.HTTPException):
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
                except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError):
                    return (n, None)

            samples: dict[str, list[int]] = {}
            active = list(names)
            for r_idx in range(rounds):
                if not active:
                    break
                round_ok: list[str] = []
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                    for n, d in ex.map(probe, active):
                        if d is not None:
                            samples.setdefault(n, []).append(d)
                            round_ok.append(n)
                if r_idx == 0:
                    active = round_ok
            return samples
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def score_samples(delays: list[int], total_rounds: int) -> tuple[int, int, int, int]:
    """Return (score, p50, spread, ok_count)."""
    ordered = sorted(delays)
    ok_count = len(ordered)
    p50 = ordered[ok_count // 2]
    spread = ordered[-1] - ordered[0]
    fail_penalty = (total_rounds - ok_count) * 150
    score = round(p50 + 0.5 * spread + fail_penalty)
    return score, p50, spread, ok_count


def shared_samples(names: list[str], samples: dict[str, list[int]]) -> list[int]:
    """Landings sharing one Worker region must all qualify. Rank by the worse score."""
    runs = [samples.get(name, []) for name in names]
    if any(len(run) < max(2, MIN_OK_ROUNDS - 1) for run in runs):
        return []
    # A relaxed result on either landing disqualifies the pair from the strict pool.
    return max(runs, key=lambda run: (len(run) < MIN_OK_ROUNDS, score_samples(run, SAMPLE_ROUNDS)[0]))


def run_once() -> None:
    if not TOP_TOKEN:
        raise RuntimeError("WARP_TOP_TOKEN is required")

    try:
        trace = urllib.request.urlopen("https://www.cloudflare.com/cdn-cgi/trace", timeout=8).read().decode()
        info = dict(line.split("=", 1) for line in trace.splitlines() if "=" in line)
        log(f"Egress check: ip={info.get('ip')} loc={info.get('loc')} warp={info.get('warp')}")
    except (OSError, http.client.HTTPException, ValueError) as e:
        log(f"Egress check warning: {e}")

    cand_resp = api_request("GET", "/api/warp-candidates")
    wg = cand_resp["wg"]
    masque = cand_resp["masque"]
    endpoints = cand_resp["endpoints"]
    landings = cand_resp["landings"]
    prev_regions = load_last_run()

    candidates = build_full_subnet_candidates(endpoints, prev_regions)
    fresh_h3 = [c["ip"] for c in candidates if c["protocol"] == "MASQUE_H3" and not c["incumbent"]]
    log(f"H3 random challengers: {', '.join(fresh_h3)}")
    inc_cnt = sum(1 for c in candidates if c.get("incumbent"))
    log(
        f"Full-subnet candidates: {len(candidates)} "
        f"(incumbents={inc_cnt}, subnets={len({subnet24(c['ip']) for c in candidates})}) "
        f"x {len(landings)} regions"
    )

    blocks: list[str] = []
    chain_names: list[str] = []
    region_chains: dict[str, dict[int, list[str]]] = {}

    for idx, item in enumerate(candidates):
        wname = f"W{idx}"
        blocks.append(build_warp_proxy_yaml(wname, item, wg, masque))
        for landing_idx, landing in enumerate(landings):
            rid = str(landing["id"]).lower()
            ch_name = f"C_{rid}_{landing_idx}_{wname}"
            blocks.append(build_landing_proxy_yaml(ch_name, landing, wname))
            chain_names.append(ch_name)
            region_chains.setdefault(rid, {}).setdefault(idx, []).append(ch_name)

    t0 = time.monotonic()
    all_samples = run_mihomo_multi_round(
        "\n".join(blocks),
        chain_names,
        rounds=SAMPLE_ROUNDS,
        timeout_ms=3200,
        workers=24,
    )
    log(f"5-round 2-hop probe done in {time.monotonic() - t0:.1f}s: {len(all_samples)}/{len(chain_names)} chains alive")

    h3_chains = [
        name for chains in region_chains.values() for idx, names in chains.items()
        if candidates[idx]["protocol"] == "MASQUE_H3" and not candidates[idx]["incumbent"]
        for name in names
    ]
    qualified = sum(len(all_samples.get(name, [])) >= MIN_OK_ROUNDS for name in h3_chains)
    log(f"Fresh H3 chains with >= {MIN_OK_ROUNDS} successes: {qualified}/{len(h3_chains)}")

    regions_out: dict[str, list[dict[str, Any]]] = {}
    for rid, chains in region_chains.items():
        prev_list = prev_regions.get(rid) or []
        prev_champ_ep: tuple[str, str, int] | None = None
        if prev_list and isinstance(prev_list[0], dict):
            prev_champ_ep = (
                str(prev_list[0].get("protocol") or "AmneziaWG"),
                str(prev_list[0].get("ip") or ""),
                int(prev_list[0].get("port") or 0),
            )

        strict_rows: list[dict[str, Any]] = []
        relaxed_rows: list[dict[str, Any]] = []
        for idx, names in chains.items():
            item = candidates[idx]
            delays = shared_samples(names, all_samples)
            if not delays:
                continue
            score, p50, spread, ok_count = score_samples(delays, SAMPLE_ROUNDS)
            row = {
                "protocol": item["protocol"],
                "ip": item["ip"],
                "port": int(item["port"]),
                "ms": p50,
                "spread": spread,
                "ok": ok_count,
                "score": score,
            }
            if ok_count >= MIN_OK_ROUNDS:
                strict_rows.append(row)
            elif ok_count >= max(2, MIN_OK_ROUNDS - 1):
                relaxed_rows.append(row)

        strict_rows.sort(key=lambda r: (r["score"], r["ms"]))
        relaxed_rows.sort(key=lambda r: (r["score"], r["ms"]))
        pool = strict_rows + relaxed_rows

        # Strictly deduplicate by /24 subnet
        picked: list[dict[str, Any]] = []
        used_subs: set[str] = set()
        for row in pool:
            sub = subnet24(row["ip"])
            if sub in used_subs:
                continue
            used_subs.add(sub)
            picked.append(row)
            if len(picked) >= TOP_N:
                break

        # Guarantee at least 1 cross-protocol MASQUE backup from an unused /24 subnet if available
        if picked and not any(p["protocol"] != "AmneziaWG" for p in picked):
            masque_cand = next(
                (r for r in pool if r["protocol"] != "AmneziaWG" and subnet24(r["ip"]) not in used_subs),
                None,
            )
            if masque_cand:
                if len(picked) >= TOP_N:
                    used_subs.discard(subnet24(picked[-1]["ip"]))
                    picked[-1] = masque_cand
                else:
                    picked.append(masque_cand)
                used_subs.add(subnet24(masque_cand["ip"]))

        # 15% hysteresis: keep previous #1 incumbent at #1 if still healthy (>=MIN_OK_ROUNDS)
        # and challenger does not beat it by >= HYSTERESIS_RATIO
        if picked and prev_champ_ep:
            inc_row = next(
                (r for r in strict_rows if (r["protocol"], r["ip"], r["port"]) == prev_champ_ep),
                None,
            )
            if inc_row and picked[0]["score"] > inc_row["score"] * (1.0 - HYSTERESIS_RATIO):
                # Remove any existing entry sharing incumbent's /24 and place incumbent at #0
                inc_sub = subnet24(inc_row["ip"])
                picked = [inc_row] + [p for p in picked if subnet24(p["ip"]) != inc_sub]
                picked = picked[:TOP_N]

        # Final /24 uniqueness guard
        final_subs: set[str] = set()
        final_picked: list[dict[str, Any]] = []
        for p in picked:
            s = subnet24(p["ip"])
            if s in final_subs:
                continue
            final_subs.add(s)
            final_picked.append({
                "protocol": p["protocol"],
                "ip": p["ip"],
                "port": p["port"],
                "ms": p["ms"],
                "spread": p["spread"],
                "ok": p["ok"],
                "score": p["score"],
            })

        if final_picked:
            regions_out[rid] = final_picked
            summary = ", ".join(
                f"{p['protocol']}:{p['ip']}:{p['port']}(p50={p['ms']}ms,sp={p['spread']},ok={p['ok']}/{SAMPLE_ROUNDS},sc={p['score']})"
                for p in final_picked[:4]
            )
            log(f"Region [{rid}] Top {len(final_picked)} ({len(final_subs)} /24s): {summary} ...")
        else:
            log(f"Region [{rid}] WARNING: 0 alive chains")

    if not regions_out:
        raise RuntimeError("0 alive regional chains")

    push_resp = api_request("POST", "/api/warp-top", {"regions": regions_out})
    log(f"Pushed to Worker KV: {push_resp}")

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(LAST_RUN_FILE, "w", encoding="utf-8") as f:
        json.dump({"at": int(time.time()), "regions": regions_out, "push": push_resp}, f, ensure_ascii=False, indent=2)


def main() -> None:
    once = "--once" in sys.argv
    if once:
        run_once()
        return

    # Run once on startup unless currently inside nas-homebb-retest blackout window
    now_cst = datetime.datetime.now(CST)
    if not is_in_blackout(now_cst):
        try:
            run_once()
        except Exception as e:  # noqa: BLE001 - keep the scheduler alive after a failed run
            log(f"ERROR on startup run: {e}")
    else:
        log("Startup inside nas-homebb-retest blackout window; waiting for next clear slot.")

    while True:
        wait_sec, next_dt = seconds_until_next_slot()
        log(f"Next staggered run at {next_dt.strftime('%Y-%m-%d %H:%M CST')} (sleeping {wait_sec}s)")
        time.sleep(wait_sec)
        try:
            run_once()
        except Exception as e:  # noqa: BLE001 - keep the scheduler alive after a failed run
            log(f"ERROR: {e}")


if __name__ == "__main__":
    main()
