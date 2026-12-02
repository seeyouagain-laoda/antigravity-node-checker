# -*- coding: utf-8 -*-
"""隔离 Mihomo Worker 管理、8 项无账号探测与节点信誉评分引擎。"""

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Sequence, Tuple

from .config import (
    AGY_BLOCKED_REGIONS,
    AGY_SUPPORTED_REGIONS,
    DEFAULT_API_SECRET,
    HIGH_TRUST_ASNS,
    RISK_ASN_HINTS,
)
from .geo import query_multi_geo, query_remote_ip64, query_youtube_country

PRINT_LOCK = threading.Lock()
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止 urllib 自动跟随 302 重定向，用于验证 AI Studio 跳转目标。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _api_req(api_port: int, path: str, secret: str, method: str = "GET", data: Any = None) -> Tuple[int, str]:
    """强制绕过系统代理直接向临时 Mihomo 控制 API 发送请求。"""
    url = f"http://127.0.0.1:{api_port}{path}"
    headers = {"Authorization": f"Bearer {secret}"}
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with _DIRECT_OPENER.open(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def detect_local_mihomo() -> Tuple[str, str]:
    """自动发现本机可用的 Mihomo 二进制及 Geo 数据库目录（优先兼容 Clash Verge）。"""
    if os.name == "nt":
        bin_candidates = [
            r"C:\Program Files\Clash Verge\verge-mihomo.exe",
            r"C:\Program Files\Clash Verge\verge-mihomo-alpha.exe",
            os.path.expandvars(r"%LOCALAPPDATA%\Programs\Clash Verge\verge-mihomo.exe"),
        ]
        geo_candidates = [
            os.path.expandvars(r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev"),
        ]
    else:
        bin_candidates = [
            "/etc/openclash/core/clash_meta",
            "/usr/local/bin/mihomo",
            "/usr/bin/mihomo",
        ]
        geo_candidates = [
            "/etc/openclash",
            "/etc/mihomo",
            os.path.expanduser("~/.config/mihomo"),
        ]

    found_bin = next((p for p in bin_candidates if p and os.path.isfile(p)), "")
    if not found_bin:
        found_bin = shutil.which("mihomo") or shutil.which("verge-mihomo") or "mihomo"
    found_dir = next((d for d in geo_candidates if d and os.path.isdir(d)), "")
    return found_bin, found_dir


def has_active_windows_tun() -> bool:
    """检查 Windows 本机当前是否存在活跃的 Clash/Mihomo/Wintun 虚拟网卡。"""
    if os.name != "nt":
        return False
    try:
        proc = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        for line in proc.stdout.splitlines():
            low = line.lower()
            if ("connected" in low or "已连接" in line) and any(
                k in low for k in ("mihomo", "wintun", "meta tunnel", "clash")
            ):
                return True
    except Exception:
        pass
    return False


def evaluate_tier(res: Dict[str, Any]) -> Dict[str, Any]:
    """
    结合连通性、ASN 类型、三码一致性、IPv6 暴露与测速，对节点进行 AGy 适用性评分。

    返回包含 `tier` (`TIER1`/`TIER2`/`WARN`/`BLOCK`/`DEAD`)、`score` 与 `reasons` 的字典。
    """
    if not res.get("alive"):
        return {"tier": "DEAD", "score": 0, "reasons": ["Google 204 握手失败或超时"]}

    reasons: List[str] = []
    warnings: List[str] = []

    cc = (res.get("cc") or "").upper()
    ii = (res.get("ipinfo_cc") or "").upper()
    yt = (res.get("yt_gl") or "").upper()
    gem_status = res.get("gem_status", "")
    agy_code = res.get("agy_code", 0)
    ip64 = res.get("ip64", "")
    as_text = res.get("as", "") or ""
    asn = as_text.split()[0] if as_text else ""
    mbps = float(res.get("mbps") or 0.0)
    agy_ms = int(res.get("agy_ms") or 9999)

    # 致命拦截判据
    if gem_status == "LOC_BLOCK" or cc in AGY_BLOCKED_REGIONS or yt in AGY_BLOCKED_REGIONS:
        return {
            "tier": "BLOCK",
            "score": 10,
            "reasons": [f"触发地区拦截或命中受限区域 (cc={cc}, yt={yt}, gem={gem_status})"],
        }
    if agy_code == 0 or gem_status.startswith("ERR:"):
        warnings.append(f"Gemini/AGy 接口存在 TLS 中断或超时 (gem={gem_status}, agy={agy_code})")

    # 一致性与泄漏检查
    regions = {x for x in (cc, ii, yt) if x}
    if len(regions) > 1:
        warnings.append(f"多源地区不一致 (ip-api={cc}, ipinfo={ii}, yt={yt})，属跨区广播高危风险")
    if ":" in ip64:
        warnings.append("远程服务端暴露 IPv6 出口，易与 IPv4 地理库发生跨区冲突")

    if asn in RISK_ASN_HINTS:
        warnings.append(f"需留意 ASN 风险：{RISK_ASN_HINTS[asn]}")
    if asn in HIGH_TRUST_ASNS:
        reasons.append(f"高信誉网络 ({HIGH_TRUST_ASNS[asn]})")
    if res.get("hosting") is False and asn != "AS13335":
        reasons.append("非托管机房标识 (hosting=false)")

    # 计分公式
    score = 70
    if gem_status == "ALLOW":
        score += 10
    if agy_code in (404, 401, 200):
        score += 10
    if cc in AGY_SUPPORTED_REGIONS and len(regions) == 1:
        score += 10
    if ":" in ip64:
        score -= 20
    if len(regions) > 1:
        score -= 25
    if asn in HIGH_TRUST_ASNS:
        score += 15
    if asn in RISK_ASN_HINTS:
        score -= 15
    if res.get("hosting") is False and asn != "AS13335":
        score += 8
    if agy_ms <= 600:
        score += 5
    elif agy_ms >= 1500:
        score -= 10
    if mbps >= 5.0:
        score += 5
    elif mbps == 0.0:
        score -= 15
    if agy_code == 0 or gem_status.startswith("ERR:"):
        score -= 35

    score = max(0, min(100, score))

    if score >= 85 and not warnings and ":" not in ip64 and len(regions) == 1:
        tier = "TIER1"
        latency_tag = "低延迟全通" if agy_ms <= 800 else "全通（延迟偏高）"
        reasons.append(f"纯 IPv4 + 三码一致 + {latency_tag}")
    elif score >= 65 and agy_code != 0 and gem_status == "ALLOW":
        tier = "TIER2"
    else:
        tier = "WARN"

    return {"tier": tier, "score": score, "reasons": reasons + warnings}


def probe_single_node(
    api_port: int,
    secret: str,
    opener: urllib.request.OpenerDirector,
    no_redir_opener: urllib.request.OpenerDirector,
    name: str,
) -> Dict[str, Any]:
    """对单个代理节点执行 8 项无账号安全测试并生成评级。"""
    _api_req(api_port, "/proxies/GLOBAL", secret, method="PUT", data={"name": name})
    res: Dict[str, Any] = {"name": name}

    # 1. Google 204 判活
    t_g = time.time()
    try:
        with opener.open("https://www.google.com/generate_204", timeout=5) as resp:
            res["g204_code"] = resp.status
            res["alive"] = True
    except urllib.error.HTTPError as e:
        res["g204_code"] = e.code
        res["alive"] = True
    except Exception as e:
        res["g204_code"] = 0
        res["err"] = str(e)[:60]
        res["alive"] = False
    res["g204_ms"] = int((time.time() - t_g) * 1000)

    if not res["alive"]:
        res.update(evaluate_tier(res))
        return res

    # 2~4. 多源 GeoIP + 远程 IPv6 + YouTube GL
    res.update(query_multi_geo(opener))
    res["ip64"] = query_remote_ip64(opener)
    res["yt_gl"] = query_youtube_country(opener)

    # 5. Gemini API 假 Key 地区门禁探测
    t1 = time.time()
    try:
        with opener.open(
            "https://generativelanguage.googleapis.com/v1beta/models?key=FAKE_KEY_TEST",
            timeout=5,
        ) as resp:
            res["gem_code"] = resp.status
            res["gem_status"] = "OK"
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception as read_err:
            partial = getattr(read_err, "partial", b"")
            body = partial.decode("utf-8", "replace") if partial else str(read_err)
        res["gem_code"] = e.code
        if "API_KEY_INVALID" in body:
            res["gem_status"] = "ALLOW"
        elif "User location is not supported" in body or "FAILED_PRECONDITION" in body:
            res["gem_status"] = "LOC_BLOCK"
        else:
            res["gem_status"] = f"HTTP_{e.code}"
    except Exception as e:
        res["gem_code"] = 0
        res["gem_status"] = f"ERR:{str(e)[:30]}"
    res["gem_ms"] = int((time.time() - t1) * 1000)

    # 6. AI Studio 入口跳转验证
    t2 = time.time()
    try:
        with no_redir_opener.open("https://aistudio.google.com/", timeout=5) as resp:
            res["ais_code"] = resp.status
    except urllib.error.HTTPError as e:
        res["ais_code"] = e.code
        loc = e.headers.get("Location", "")
        if loc:
            res["ais_loc"] = loc[:60]
    except Exception as e:
        res["ais_code"] = 0
        res["ais_err"] = str(e)[:30]
    res["ais_ms"] = int((time.time() - t2) * 1000)

    # 7. AGy 后端域名裸连门（不携带用户 OAuth 凭据）
    t3 = time.time()
    try:
        with opener.open(
            "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
            timeout=5,
        ) as resp:
            res["agy_code"] = resp.status
    except urllib.error.HTTPError as e:
        res["agy_code"] = e.code
    except Exception as e:
        res["agy_code"] = 0
        res["agy_err"] = str(e)[:30]
    res["agy_ms"] = int((time.time() - t3) * 1000)

    # 8. Google CDN 1MB Range 下载测速
    ts = time.time()
    try:
        req = urllib.request.Request(
            "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb",
            headers={"Range": "bytes=0-1048575"},
        )
        with opener.open(req, timeout=6) as resp:
            data = resp.read()
        el = max(0.01, time.time() - ts)
        res["mbps"] = round((len(data) * 8) / el / 1e6, 2)
    except Exception:
        res["mbps"] = 0.0

    res.update(evaluate_tier(res))
    return res


def _run_worker(
    wid: int,
    items: Sequence[Tuple[str, List[str]]],
    mihomo_bin: str,
    mihomo_dir: str,
    routing_mark: int,
    base_port: int,
    quiet: bool = False,
) -> List[Dict[str, Any]]:
    """启动独立隔离的 Mihomo 实例，顺序跑完分配给它的节点切片，结束即销毁。"""
    proxy_port = base_port + wid
    api_port = base_port + 1000 + wid
    dns_port = base_port - 40 + wid
    tmp_dir = tempfile.mkdtemp(prefix=f"agy_probe_w{wid}_")

    # 软链共享 Geo 数据库，避免每个 worker 重复下载
    if mihomo_dir and os.path.isdir(mihomo_dir):
        for fn in ("Country.mmdb", "geoip.dat", "geosite.dat", "geoip.metadb"):
            src = os.path.join(mihomo_dir, fn)
            dst = os.path.join(tmp_dir, fn)
            if os.path.exists(src) and not os.path.exists(dst):
                try:
                    os.symlink(src, dst)
                except OSError:
                    shutil.copy2(src, dst)

    cfg_lines = [
        f"mixed-port: {proxy_port}",
        "allow-lan: false",
        "mode: global",
        "log-level: silent",
        "ipv6: false",
        f"external-controller: 127.0.0.1:{api_port}",
        f"secret: {DEFAULT_API_SECRET}",
    ]
    if routing_mark > 0:
        cfg_lines.append(f"routing-mark: {routing_mark}")
    cfg_lines += [
        "tun:",
        "  enable: false",
        "dns:",
        "  enable: true",
        f"  listen: 127.0.0.1:{dns_port}",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  nameserver: [223.5.5.5, 119.29.29.29]",
        "proxies:",
    ]
    for _, block in items:
        cfg_lines.extend(block)

    cfg_path = os.path.join(tmp_dir, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write("\n".join(cfg_lines) + "\n")

    proc = subprocess.Popen(
        [mihomo_bin, "-d", tmp_dir, "-f", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    out: List[Dict[str, Any]] = []
    try:
        ready = False
        for _ in range(35):
            if proc.poll() is not None:
                break
            try:
                _api_req(api_port, "/version", DEFAULT_API_SECRET)
                ready = True
                break
            except Exception:
                time.sleep(0.25)
        if not ready:
            err = proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"Worker {wid} Mihomo 启动失败: {err}")

        ph = urllib.request.ProxyHandler(
            {"http": f"http://127.0.0.1:{proxy_port}", "https": f"http://127.0.0.1:{proxy_port}"}
        )
        opener = urllib.request.build_opener(ph)
        no_redir_opener = urllib.request.build_opener(ph, NoRedirect())

        for name, _ in items:
            r = probe_single_node(api_port, DEFAULT_API_SECRET, opener, no_redir_opener, name)
            out.append(r)
            if not quiet:
                with PRINT_LOCK:
                    sys.stderr.write(
                        f"[W{wid}] {r['tier']:<5} ({r['score']:>3}分) | {r['name']} | "
                        f"cc={r.get('cc','?')}/ii={r.get('ipinfo_cc','?')}/yt={r.get('yt_gl','?')} | "
                        f"agy={r.get('agy_code','-')}({r.get('agy_ms','-')}ms) | {r.get('mbps','-')}Mbps\n"
                    )
                    sys.stderr.flush()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return out


def run_probe_batch(
    items: Sequence[Tuple[str, List[str]]],
    mihomo_bin: str,
    mihomo_dir: str = "",
    workers: int = 4,
    routing_mark: int = 524288,
    base_port: int = 28891,
    quiet: bool = False,
) -> List[Dict[str, Any]]:
    """使用线程池调度多个独立 Mihomo Worker 并发完成整批节点探测。"""
    if not items:
        return []
    n_workers = max(1, min(workers, len(items)))
    chunks = [list(items[i::n_workers]) for i in range(n_workers)]
    all_results: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = [
            executor.submit(
                _run_worker, wid, chunks[wid], mihomo_bin, mihomo_dir, routing_mark, base_port, quiet
            )
            for wid in range(n_workers)
            if chunks[wid]
        ]
        for future in concurrent.futures.as_completed(futures):
            all_results.extend(future.result())

    order = {name: idx for idx, (name, _) in enumerate(items)}
    all_results.sort(key=lambda r: order.get(r["name"], 99999))
    return all_results
