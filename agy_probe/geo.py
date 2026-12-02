# -*- coding: utf-8 -*-
"""多源出口 IP、远程 IPv6 暴露检测及 YouTube 前端国家码校验模块。"""

import json
import re
import urllib.request
from typing import Any, Dict


def query_multi_geo(opener: urllib.request.OpenerDirector, timeout: int = 5) -> Dict[str, Any]:
    """
    通过多源降级查询真实出口 IP、国家、ASN 与机房属性，避免单源限流。

    顺序：ip-api (HTTP 低开销) -> api.ip.sb -> ipinfo.io 交叉比对 -> Cloudflare trace 兜底。
    """
    result: Dict[str, Any] = {
        "ip": "",
        "cc": "",
        "city": "",
        "as": "",
        "isp": "",
        "proxy_flag": None,
        "hosting": None,
        "ipinfo_cc": "",
        "cf_loc": "",
    }

    # 1. ip-api.com (提供 proxy/hosting 标记，纯 HTTP 减少 TLS 握手)
    try:
        url = "http://ip-api.com/json/?fields=status,countryCode,city,isp,as,proxy,hosting,query"
        with opener.open(url, timeout=timeout) as resp:
            info = json.loads(resp.read().decode("utf-8", "replace"))
            if info.get("status") == "success":
                result.update(
                    {
                        "ip": info.get("query", ""),
                        "cc": info.get("countryCode", ""),
                        "city": info.get("city", ""),
                        "as": info.get("as", ""),
                        "isp": info.get("isp", ""),
                        "proxy_flag": info.get("proxy"),
                        "hosting": info.get("hosting"),
                    }
                )
    except Exception:
        pass

    # 2. 降级备选 api.ip.sb
    if not result["ip"]:
        try:
            with opener.open("https://api.ip.sb/geoip", timeout=timeout) as resp:
                info = json.loads(resp.read().decode("utf-8", "replace"))
                result.update(
                    {
                        "ip": info.get("ip", ""),
                        "cc": info.get("country_code", ""),
                        "city": info.get("city", ""),
                        "as": f"AS{info.get('asn', '')} {info.get('asn_organization', '')}".strip(),
                        "isp": info.get("isp", ""),
                    }
                )
        except Exception:
            pass

    # 3. 交叉比对 ipinfo.io
    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "curl/8.0"})
        with opener.open(req, timeout=timeout) as resp:
            ii = json.loads(resp.read().decode("utf-8", "replace"))
            result["ipinfo_cc"] = ii.get("country", "")
            if not result["ip"]:
                result["ip"] = ii.get("ip", "")
                result["cc"] = ii.get("country", "")
                result["city"] = ii.get("city", "")
                result["as"] = ii.get("org", "")
    except Exception:
        pass

    # 4. Cloudflare Trace（极高配额兜底，可捕获边缘节点落点）
    try:
        with opener.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=4) as resp:
            trace = resp.read().decode("utf-8", "replace")
            m_loc = re.search(r"^loc=([A-Z]{2})", trace, re.MULTILINE)
            if m_loc:
                result["cf_loc"] = m_loc.group(1)
            if not result["ip"]:
                m_ip = re.search(r"^ip=([^\s]+)", trace, re.MULTILINE)
                if m_ip:
                    result["ip"] = m_ip.group(1)
    except Exception:
        pass

    return result


def query_remote_ip64(opener: urllib.request.OpenerDirector, timeout: int = 4) -> str:
    """检测远程代理节点是否会在出口暴露 IPv6 地址。"""
    try:
        with opener.open("https://api64.ipify.org/?format=json", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace")).get("ip", "")
    except Exception:
        return ""


def query_youtube_country(opener: urllib.request.OpenerDirector, timeout: int = 6) -> str:
    """读取 YouTube 网页嵌入配置中的 GL / countryCode，探测 Google Web 端判定国家。"""
    try:
        req = urllib.request.Request("https://www.youtube.com/", headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=timeout) as resp:
            html = resp.read(300000).decode("utf-8", "ignore")
            m_gl = re.search(r'"GL":"([A-Z]{2})"', html)
            if m_gl:
                return m_gl.group(1)
            m_cc = re.search(r'"countryCode":"([A-Z]{2})"', html)
            if m_cc:
                return m_cc.group(1)
    except Exception:
        pass
    return ""
