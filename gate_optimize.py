#!/usr/bin/env python3
"""
Strict zero-bad-node optimizer wrapper for vpngate.py.
- Clean 443-only edge pool (self-managed e1~e5 CNAMEs + fast 443 backups), TLS RTT verified
- Strict 2-round confirmation (no flaky fallback) + latency/jitter caps
- Unlimited passing residential nodes in nodes.txt, excluding restricted regions
- Keeps ovpn_pool.json / data.json / index.html 100% compatible with downstream Aliyun resgw
"""

import os
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import vpngate as vg

MAX_LATENCY_MS = int(os.environ.get("MAX_LATENCY_MS", "5000"))
MAX_JITTER_MS = int(os.environ.get("MAX_JITTER_MS", "1500"))
EDGE_MAX_RTT_MS = int(os.environ.get("EDGE_MAX_RTT_MS", "1200"))
ONLY_RESIDENTIAL_NODES = os.environ.get("ONLY_RESIDENTIAL_NODES", "1") != "0"
EXCLUDED_COUNTRIES = {
    c.strip().upper()
    for c in os.environ.get("EXCLUDED_COUNTRIES", "RU,BY,IR,KP,SY,CU,CN,HK,MO").split(",")
    if c.strip()
}

CLEAN_443_EDGES = [
    h.strip()
    for h in os.environ.get(
        "EDGE_HOSTS",
        "e1.py.xiaoyang1581.cc.cd:443,e2.py.xiaoyang1581.cc.cd:443,e3.py.xiaoyang1581.cc.cd:443,"
        "e4.py.xiaoyang1581.cc.cd:443,e5.py.xiaoyang1581.cc.cd:443,"
        "saas.072159.xyz:443,cf.877774.xyz:443",
    ).split(",")
    if h.strip()
]


def _check_single_edge_rtt(hp, timeout=3.5):
    host, _, port_str = hp.rpartition(":")
    if not host:
        host, port = hp, 443
    else:
        try:
            port = int(port_str)
        except ValueError:
            return None
    sni = "xiaoyang158.cc.cd" if host.endswith(".py.xiaoyang1581.cc.cd") else host
    t0 = time.time()
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni):
                return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def verify_edge_endpoints_fast(endpoints, timeout=3.5):
    if not endpoints:
        return []
    rtts = {}
    with ThreadPoolExecutor(max_workers=min(16, len(endpoints))) as ex:
        futs = {ex.submit(_check_single_edge_rtt, hp, timeout): hp for hp in endpoints}
        for fut in as_completed(futs):
            hp = futs[fut]
            try:
                rtts[hp] = fut.result()
            except Exception:
                rtts[hp] = None
    alive = [hp for hp in endpoints if rtts.get(hp) is not None and rtts[hp] <= EDGE_MAX_RTT_MS]
    dropped = [hp for hp in endpoints if hp not in alive]
    if dropped:
        vg.log("EDGE POOL", f"剔除不可达/高延迟(>{EDGE_MAX_RTT_MS}ms)入口 ({len(dropped)}): {dropped}")
    if not alive:
        alive = [hp for hp in endpoints if rtts.get(hp) is not None]
    alive.sort(key=lambda hp: (0 if ".py.xiaoyang1581.cc.cd" in hp else 1, rtts.get(hp) or 9999))
    return alive


_orig_check_all = vg.check_all


def strict_check_all(nodes, session):
    results = _orig_check_all(nodes, session)
    flaky = slow = high_jitter = 0
    for r in results:
        if not r.get("success"):
            continue
        if (r.get("checks_passed") or 0) < 2:
            r["success"] = False
            r["status"] = "flaky"
            flaky += 1
            continue
        lat = r.get("latency_ms")
        jit = r.get("jitter_ms")
        if MAX_LATENCY_MS > 0 and isinstance(lat, (int, float)) and lat > MAX_LATENCY_MS:
            r["success"] = False
            r["status"] = "slow"
            r["error"] = f"latency {lat}ms > {MAX_LATENCY_MS}ms"
            slow += 1
            continue
        if MAX_JITTER_MS > 0 and isinstance(jit, (int, float)) and jit > MAX_JITTER_MS:
            r["success"] = False
            r["status"] = "high_jitter"
            r["error"] = f"jitter {jit}ms > {MAX_JITTER_MS}ms"
            high_jitter += 1
            continue
    kept = sum(1 for r in results if r.get("success"))
    vg.log(
        "STRICT FILTER",
        f"严格过滤完成: 保留 {kept} | 剔除单轮抖动 {flaky}, 高延迟(>{MAX_LATENCY_MS}ms) {slow}, 高抖动(>{MAX_JITTER_MS}ms) {high_jitter}",
    )
    return results


def clean_build_nodes_text(data, edge_hosts):
    countries = data["countries"]
    edge = edge_hosts if edge_hosts else CLEAN_443_EDGES
    lines = []
    res_idx = 0
    ordered = sorted(
        countries.items(),
        key=lambda kv: (
            vg.COUNTRY_PRIORITY.get(str(kv[1].get("code") or "?").upper(), 99),
            -int(kv[1].get("count") or 0),
            str(kv[1].get("code") or kv[0]),
        ),
    )
    for cname, grp in ordered:
        code = str(grp.get("code") or "?").upper()
        if code in EXCLUDED_COUNTRIES:
            continue
        zh = vg.COUNTRY_ZH.get(code) or (code if code and code != "?" else cname)
        nodes = sorted(
            grp["nodes"],
            key=lambda n: (
                0 if n.get("residential") == "residential" else 1,
                -float(n.get("stability_score") or 0.0),
                n.get("latency_ms") is None,
                n.get("latency_ms") or 0,
                n.get("host") or "",
            ),
        )
        res_nodes = [n for n in nodes if n.get("residential") == "residential"]
        dc_nodes = [] if ONLY_RESIDENTIAL_NODES else [n for n in nodes if n.get("residential") != "residential"]
        for i, n in enumerate(res_nodes, 1):
            entry = edge[res_idx % len(edge)]
            res_idx += 1
            lines.append(f"{entry}#{zh}-住宅-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
        for i, n in enumerate(dc_nodes, 1):
            entry = edge[res_idx % len(edge)]
            res_idx += 1
            lines.append(f"{entry}#{zh}-机房-{i:02d}$sstp://vpn:vpn@{n['host']}:{n['port']}")
    return ("\n".join(lines) + "\n") if lines else ""


def apply_patches():
    vg.EDGE_HOSTS = CLEAN_443_EDGES
    vg.CHECK_TIMEOUT = float(os.environ.get("CHECK_TIMEOUT", "25"))
    vg.verify_edge_endpoints = verify_edge_endpoints_fast
    vg.check_all = strict_check_all
    vg.build_nodes_text = clean_build_nodes_text


if __name__ == "__main__":
    apply_patches()
    vg.main()
