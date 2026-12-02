#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""基于 NAS 的 Antigravity (AGy) 节点可用性测试工具顶层入口。"""

import sys
from agy_probe.cli import main

if __name__ == "__main__":
    sys.exit(main())
