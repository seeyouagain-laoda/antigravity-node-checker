# -*- coding: utf-8 -*-
"""结果导出模块：脱敏 Markdown 报告、JSON 与 Clash Verge 一键单组脚本生成。"""

import json
import re
from typing import Any, Dict, List


def mask_ip(ip: str) -> str:
    """将出口 IP 后半部分脱敏，避免公开报告暴露详细 IP。"""
    if not ip:
        return "-"
    if ":" in ip:
        head = [p for p in ip.split(":") if p][:2]
        return ":".join(head) + "::****" if head else "::****"
    octets = ip.split(".")
    if len(octets) == 4:
        return f"{octets[0]}.{octets[1]}.*.*"
    return ip


def _rank_key(item: Dict[str, Any]):
    tier_order = {"TIER1": 0, "TIER2": 1, "WARN": 2, "BLOCK": 3, "DEAD": 4}
    return (
        tier_order.get(item.get("tier", "DEAD"), 9),
        -int(item.get("score") or 0),
        int(item.get("agy_ms") or 99999),
    )


def render_markdown_report(results: List[Dict[str, Any]], mask_ips: bool = True) -> str:
    """将探测结果渲染为结构化 Markdown 报告，支持自动 IP 脱敏。"""
    sorted_items = sorted(results, key=_rank_key)
    total = len(sorted_items)
    alive_cnt = sum(1 for r in sorted_items if r.get("alive"))
    t1_cnt = sum(1 for r in sorted_items if r.get("tier") == "TIER1")
    t2_cnt = sum(1 for r in sorted_items if r.get("tier") == "TIER2")
    warn_cnt = sum(1 for r in sorted_items if r.get("tier") == "WARN")

    lines = [
        "# Antigravity (AGy) 节点隔离实测报告",
        "",
        f"- **总计测试节点**：{total} 个（存活 {alive_cnt} / 超时 {total - alive_cnt}）",
        f"- **评级分布**：`TIER1 首选` {t1_cnt} 个 ｜ `TIER2 备选` {t2_cnt} 个 ｜ `WARN 高危提醒` {warn_cnt} 个",
        "",
        "| 评级 | 得分 | 节点名 | 真实地区 (ip-api / ipinfo / YouTube) | 出口 IP | IPv6 暴露 | ASN / 托管标 | AGy 延迟 | 测速 | 判定说明 |",
        "|---|---:|---|---|---|---|---|---:|---:|---|",
    ]

    for r in sorted_items:
        ip_disp = mask_ip(r.get("ip", "")) if mask_ips else (r.get("ip") or "-")
        cc_str = f"{r.get('cc') or '-'} / {r.get('ipinfo_cc') or '-'} / {r.get('yt_gl') or '-'}"
        v6_str = "⚠️ 含 IPv6" if ":" in (r.get("ip64") or "") else ("纯 IPv4" if r.get("alive") else "-")
        as_str = (r.get("as") or "-")[:28]
        host_flag = r.get("hosting")
        host_str = "机房" if host_flag is True else ("非机房" if host_flag is False else "-")
        agy_str = f"{r.get('agy_code', '-')} ({r.get('agy_ms', '-')}ms)" if r.get("alive") else "-"
        mbps_str = f"{r.get('mbps', 0):.2f} Mbps" if r.get("alive") else "-"
        reasons_str = "；".join(r.get("reasons") or [])
        safe_name = re.sub(r"\|", r"\\|", str(r.get("name", "")))
        lines.append(
            f"| `{r.get('tier', 'DEAD')}` | {r.get('score', 0)} | `{safe_name}` | {cc_str} | `{ip_disp}` | {v6_str} | {as_str} ({host_str}) | {agy_str} | {mbps_str} | {reasons_str} |"
        )

    lines += [
        "",
        "> **安全提示**：无账号探测全绿只代表通过了外围门禁、ASN 与多源归属检验；请只挑选 1～2 个 `TIER1` 节点在实际客户端中发一句话验证 `aicode` / `daily-cloudcode-pa` 私有 GeoIP 是否同样放行，严禁带真实账号 Token 循环轮询。",
    ]
    return "\n".join(lines) + "\n"


def generate_verge_override_js(
    results: List[Dict[str, Any]],
    main_group_name: str = "",
    max_nodes: int = 12,
) -> str:
    """
    基于 TIER1/TIER2 实测优胜节点，一键生成 Clash Verge 订阅扩展脚本。

    特性：
    - 白名单仅保留优选节点（按实测评级与延迟排序）
    - 动态过滤剩余流量、套餐到期等虚假占位条目
    - 合并为单一主策略组并重映射所有 rules 目标（避免删组报 target missing）
    - 自动将 Google / Antigravity / Gemini 核心域名置顶强制走代理
    """
    candidates = [r for r in sorted(results, key=_rank_key) if r.get("tier") in ("TIER1", "TIER2")]
    if not candidates:
        candidates = [r for r in sorted(results, key=_rank_key) if r.get("alive")]
    selected_names = [r["name"] for r in candidates[:max_nodes]]
    allow_json = json.dumps(selected_names, ensure_ascii=False, indent=2)
    fixed_group_json = json.dumps(main_group_name, ensure_ascii=False)

    return f"""// 由 agy_probe 自动生成的 Clash Verge 订阅优化脚本
// 功能：1. 白名单筛选实测可用节点并置顶排序  2. 过滤剩余流量占位符  3. 精简为单一策略组防分流漂移  4. 强制 Google/AGy 走代理

function main(config, profileName) {{
  var allowList = {allow_json};
  var preferredGroup = {fixed_group_json};
  var skipRegex = /^(剩余流量|套餐到期|距离下次重置|官网|电报群|防失联|最新网址)/;

  // 1. 提取并按优先级重排保留节点
  var rawProxies = config.proxies || [];
  var proxyMap = {{}};
  var cleanAll = [];
  for (var i = 0; i < rawProxies.length; i++) {{
    var p = rawProxies[i];
    if (!p || !p.name || skipRegex.test(String(p.name))) continue;
    proxyMap[p.name] = p;
    cleanAll.push(p);
  }}

  var keptProxies = [];
  for (var a = 0; a < allowList.length; a++) {{
    if (proxyMap[allowList[a]]) {{
      keptProxies.push(proxyMap[allowList[a]]);
    }}
  }}
  // 防呆：若订阅整体改名导致白名单全未命中，则回落到全量真实节点（已剥离信息项）
  if (keptProxies.length === 0) {{
    keptProxies = cleanAll;
  }}
  if (keptProxies.length === 0) return config;

  config.proxies = keptProxies;
  var nodeNames = [];
  var validTargets = {{ DIRECT: true, REJECT: true, PASS: true }};
  for (var n = 0; n < keptProxies.length; n++) {{
    nodeNames.push(keptProxies[n].name);
    validTargets[keptProxies[n].name] = true;
  }}

  // 2. 确定唯一主策略组名称
  var groups = config['proxy-groups'] || [];
  var mainGroup = preferredGroup || '';
  if (!mainGroup) {{
    var nameHints = ['节点选择', 'Proxy', 'PROXY', '手动选择', '🚀'];
    for (var h = 0; h < nameHints.length && !mainGroup; h++) {{
      for (var g = 0; g < groups.length; g++) {{
        var gName = groups[g] && groups[g].name ? String(groups[g].name) : '';
        if (gName === 'GLOBAL' || gName === 'DIRECT' || gName === 'REJECT') continue;
        if (gName.indexOf(nameHints[h]) !== -1) {{
          mainGroup = gName;
          break;
        }}
      }}
    }}
  }}
  if (!mainGroup) {{
    for (var j = 0; j < groups.length; j++) {{
      if (groups[j] && groups[j].type === 'select' && groups[j].name !== 'GLOBAL') {{
        mainGroup = groups[j].name;
        break;
      }}
    }}
  }}
  if (!mainGroup) mainGroup = 'AGy-Proxy';
  validTargets[mainGroup] = true;

  // 精简为唯一策略组，彻底消除子分组流量分裂
  config['proxy-groups'] = [
    {{
      name: mainGroup,
      type: 'select',
      proxies: nodeNames
    }}
  ];

  // 3. 置顶 Google / Antigravity / Gemini 强制代理规则 + 重映射失效策略组
  var forcedGoogleRules = [
    'DOMAIN-SUFFIX,googleapis.com,' + mainGroup,
    'DOMAIN-SUFFIX,google.com,' + mainGroup,
    'DOMAIN-SUFFIX,google.com.hk,' + mainGroup,
    'DOMAIN-SUFFIX,google.com.tw,' + mainGroup,
    'DOMAIN-SUFFIX,google.co.jp,' + mainGroup,
    'DOMAIN-SUFFIX,googleusercontent.com,' + mainGroup,
    'DOMAIN-SUFFIX,googlevideo.com,' + mainGroup,
    'DOMAIN-SUFFIX,gstatic.com,' + mainGroup,
    'DOMAIN-SUFFIX,gvt1.com,' + mainGroup,
    'DOMAIN-SUFFIX,gvt2.com,' + mainGroup,
    'DOMAIN-SUFFIX,ggpht.com,' + mainGroup,
    'DOMAIN-SUFFIX,youtube.com,' + mainGroup,
    'DOMAIN-SUFFIX,youtu.be,' + mainGroup,
    'DOMAIN-SUFFIX,ytimg.com,' + mainGroup,
    'DOMAIN-SUFFIX,withgoogle.com,' + mainGroup,
    'DOMAIN-SUFFIX,deepmind.com,' + mainGroup,
    'DOMAIN-SUFFIX,deepmind.google,' + mainGroup,
    'DOMAIN-SUFFIX,antigravity.google,' + mainGroup,
    'DOMAIN-SUFFIX,google.dev,' + mainGroup,
    'DOMAIN-SUFFIX,ai.google.dev,' + mainGroup,
    'DOMAIN-SUFFIX,notebooklm.google,' + mainGroup,
    'DOMAIN-KEYWORD,google,' + mainGroup
  ];

  var rules = config.rules || [];
  var rewritten = [];
  for (var k = 0; k < rules.length; k++) {{
    var ruleStr = String(rules[k]);
    if (/google|gstatic|youtube|youtu\\.be|ggpht|gvt[12]|deepmind|antigravity/i.test(ruleStr) && /,DIRECT(,|$)/i.test(ruleStr)) {{
      continue;
    }}
    var parts = ruleStr.split(',');
    if (parts.length >= 2) {{
      var idx = (parts[parts.length - 1] === 'no-resolve' || parts[parts.length - 1] === 'resolve')
        ? parts.length - 2
        : parts.length - 1;
      if (idx >= 1) {{
        var tgt = parts[idx];
        if (/广告|AD|Reject/i.test(tgt)) {{
          parts[idx] = 'REJECT';
        }} else if (!validTargets[tgt]) {{
          parts[idx] = mainGroup;
        }}
      }}
      rewritten.push(parts.join(','));
    }} else {{
      rewritten.push(ruleStr);
    }}
  }}

  config.rules = forcedGoogleRules.concat(rewritten);
  return config;
}}
"""
