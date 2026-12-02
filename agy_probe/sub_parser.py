# -*- coding: utf-8 -*-
"""Clash/Mihomo 订阅拉取与节点提取模块。"""

import re
import urllib.request
from typing import List, Optional, Sequence, Tuple

from .config import DEFAULT_SUB_UA, SKIP_KEYWORDS


def fetch_subscription(
    sub_url: str,
    fallback_proxy: Optional[str] = None,
    timeout: int = 20,
    user_agent: str = DEFAULT_SUB_UA,
) -> str:
    """使用指定 UA 拉取 Clash 订阅原文，必要时回落至指定本地代理。"""
    req = urllib.request.Request(sub_url, headers={"User-Agent": user_agent})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace")
    except Exception:
        if not fallback_proxy:
            raise
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": fallback_proxy, "https": fallback_proxy})
        )
        with opener.open(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace")


def _extract_name_from_line(line: str) -> str:
    """从单行或块首行中提取节点名称。"""
    m = re.search(r"name:\s*(?:'([^']+)'|\"([^\"]+)\"|([^,}]+))", line)
    if not m:
        return ""
    return (m.group(1) or m.group(2) or m.group(3)).strip()


def extract_proxies(
    yaml_text: str,
    target_names: Optional[Sequence[str]] = None,
    sample: int = 0,
    extra_skip: Sequence[str] = (),
) -> List[Tuple[str, List[str]]]:
    """
    从订阅 YAML 的 proxies 段提取真实代理节点，跳过流量/到期公告条目。

    同时兼容单行流式映射（`- { name: ... }`）和多行缩进块格式（`- name: ...`）。
    返回 `[(节点名称, [原始缩进行列表]), ...]`。
    """
    lines = yaml_text.splitlines()
    in_proxies = False
    raw_items: List[Tuple[str, List[str]]] = []
    cur_name = ""
    cur_block: List[str] = []

    skip_words = tuple(SKIP_KEYWORDS) + tuple(extra_skip)
    target_set = set(target_names) if target_names else None

    def flush_current() -> None:
        nonlocal cur_name, cur_block
        if cur_name and cur_block:
            if not any(kw in cur_name for kw in skip_words):
                if not target_set or cur_name in target_set:
                    raw_items.append((cur_name, cur_block))
        cur_name = ""
        cur_block = []

    for line in lines:
        if re.match(r"^proxies\s*:", line):
            in_proxies = True
            continue
        if in_proxies:
            # 遇到下一个顶层 YAML 键时结束 proxies 段
            if re.match(r"^[a-zA-Z0-9_-]+\s*:", line):
                flush_current()
                break

            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if stripped.startswith("- "):
                flush_current()
                cur_name = _extract_name_from_line(stripped)
                cur_block = ["  " + stripped]
            elif cur_block:
                # 延续多行节点属性，保持统一两空格基础缩进
                cur_block.append("    " + stripped)

    flush_current()

    if sample and len(raw_items) > sample:
        step = (len(raw_items) - 1) / float(sample - 1)
        idxs = sorted({int(round(i * step)) for i in range(sample)})
        raw_items = [raw_items[i] for i in idxs]

    return raw_items
