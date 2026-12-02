# -*- coding: utf-8 -*-
"""默认常量、信息节点过滤规则与 ASN 信誉评估词典。"""

# 订阅内非真实代理节点的常见信息/公告关键词
SKIP_KEYWORDS = (
    "剩余流量",
    "距离下次重置",
    "套餐到期",
    "过期时间",
    "最新网址",
    "目前节点最新修改日期",
    "节点全红",
    "官网",
    "电报群",
    "防失联",
    "重置流量",
)

# 已知高信誉云厂商 / 原生商宽 ASN（在 Google 私有 GeoIP 中通常稳定一致）
HIGH_TRUST_ASNS = {
    "AS16509": "Amazon AWS 原生",
    "AS15169": "Google Cloud 原生",
    "AS8075": "Microsoft Azure 原生",
    "AS3462": "中华电信 HiNet",
    "AS174": "Cogent",
    "AS53767": "iCastCenter",
}

# 容易出现私有 GeoIP 误判（如 IR/RU 漂移）或万人共享高频断连的高风险 ASN / 描述词
RISK_ASN_HINTS = {
    "AS63949": "Akamai/Linode 机房段（部分新广播段如 172.233/235 易被 Google 私有库误判）",
    "AS13335": "Cloudflare 共享 WARP 出口（易频繁触发 TLS 断连与 IPv6 暴露）",
    "AS30058": "FDCservers（常见跨区广播 IP，需重点核对 YouTube GL 是否与命名一致）",
    "AS31898": "Oracle Cloud（部分节点易被跨区标偏）",
}

# Google 通用支持地区（非完整穷举，涵盖常见主力测试区）
AGY_SUPPORTED_REGIONS = {"US", "JP", "TW", "KR", "SG", "GB", "DE", "FR", "NL", "AU", "CA"}

# 明确受限或高频触发 Location Unsupported 的高危区域代码
AGY_BLOCKED_REGIONS = {"CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY"}

DEFAULT_API_SECRET = "agy_probe_secret"
DEFAULT_ROUTING_MARK = 524288  # 0x80000
DEFAULT_SUB_UA = "clash-verge/v1.7.7"
