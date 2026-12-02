#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
发布前通用隐私与敏感信息扫描脚本。
在提交 GitHub 之前运行，检查是否误含密钥、私钥、订阅 token 参数或真实个人绝对路径；
亦可通过 `--extra-words word1 word2` 在本地额外指定不可泄露的私人关键词。
"""

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN_PATTERNS = [
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("OpenAI/API Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("PEM 私钥头", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Windows 本机用户路径", re.compile(r"[A-Za-z]:\\Users\\(?!your_user)[A-Za-z0-9._-]+", re.IGNORECASE)),
    ("疑似含 Token 参数订阅链接", re.compile(r"https?://[^\s'\"]+token=[a-zA-Z0-9]{12,}")),
    ("疑似高危 UUID 节点凭据", re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)),
]

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}
# 测试或示例文件中允许出现占位符模式
ALLOW_LIST_FILES = {"tests/test_core.py", "tests\\test_core.py"}


def scan_repo(extra_words=()) -> int:
    """遍历仓库文本文件执行隐私检查。"""
    hits = []
    extra_compiled = [(f"自定义敏感词:{w}", re.compile(re.escape(w), re.IGNORECASE)) for w in extra_words if w]

    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full_path = os.path.join(dirpath, fn)
            rel_path = os.path.relpath(full_path, ROOT)
            if rel_path in ALLOW_LIST_FILES:
                continue
            try:
                with open(full_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
            except (UnicodeDecodeError, OSError):
                continue

            for idx, line in enumerate(lines, start=1):
                for label, pattern in FORBIDDEN_PATTERNS + extra_compiled:
                    if pattern.search(line):
                        hits.append((rel_path, idx, label, line.strip()[:100]))

    if hits:
        print(f"[FAIL] 检测到 {len(hits)} 处潜在敏感信息，禁止推送：")
        for rel, line_no, label, snippet in hits:
            print(f"  - {rel}:{line_no} [{label}] -> {snippet}")
        return 1

    print("[PASS] 全库隐私脱敏自检通过：未发现任何密钥、订阅凭据或私人路径。")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="发布前仓库脱敏检查工具")
    parser.add_argument("--extra-words", nargs="*", default=[], help="本地临时追加检测的敏感词")
    args = parser.parse_args()
    return scan_repo(args.extra_words)


if __name__ == "__main__":
    sys.exit(main())
