# -*- coding: utf-8 -*-
"""核心逻辑单元测试（纯标准库 unittest）。"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from agy_probe.exporter import generate_verge_override_js, mask_ip, render_markdown_report
from agy_probe.prober import detect_local_mihomo, evaluate_tier
from agy_probe.sub_parser import extract_proxies


SAMPLE_YAML = """
mixed-port: 7890
proxies:
  - { name: '剩余流量：926.85 GB', type: ss, server: 127.0.0.1, port: 80 }
  - { name: 套餐到期：长期有效, type: ss, server: 127.0.0.1, port: 80 }
  - { name: '🇯🇵AWS日本04 | 推荐', type: vless, server: jp4.example.com, port: 443 }
  - { name: 美国10, type: hysteria2, server: us10.example.com, port: 8443 }
  - name: 多行节点示例
    type: vless
    server: tw1.example.com
    port: 443
proxy-groups:
  - { name: 节点选择, type: select, proxies: [美国10] }
"""


class TestAgyProbeCore(unittest.TestCase):
    """覆盖订阅解析、节点分级、脱敏导出及脚本生成。"""

    def test_extract_proxies_and_sampling(self):
        items = extract_proxies(SAMPLE_YAML)
        names = [n for n, _ in items]
        self.assertEqual(names, ["🇯🇵AWS日本04 | 推荐", "美国10", "多行节点示例"])
        self.assertEqual(len(items[2][1]), 4)

        sampled = extract_proxies(SAMPLE_YAML, sample=2)
        self.assertEqual([n for n, _ in sampled], ["🇯🇵AWS日本04 | 推荐", "多行节点示例"])

    def test_evaluate_tier(self):
        t1 = evaluate_tier(
            {
                "alive": True,
                "cc": "JP",
                "ipinfo_cc": "JP",
                "yt_gl": "JP",
                "gem_status": "ALLOW",
                "agy_code": 404,
                "agy_ms": 420,
                "ip64": "52.193.1.2",
                "as": "AS16509 Amazon.com, Inc.",
                "hosting": True,
                "mbps": 8.5,
            }
        )
        self.assertEqual(t1["tier"], "TIER1")
        self.assertGreaterEqual(t1["score"], 85)
        self.assertTrue(any("低延迟全通" in r for r in t1["reasons"]))

        t1_slow = evaluate_tier(
            {
                "alive": True,
                "cc": "US",
                "ipinfo_cc": "US",
                "yt_gl": "US",
                "gem_status": "ALLOW",
                "agy_code": 404,
                "agy_ms": 2100,
                "ip64": "162.251.1.2",
                "as": "AS53767 iCastCenter",
                "hosting": False,
                "mbps": 2.0,
            }
        )
        self.assertEqual(t1_slow["tier"], "TIER1")
        self.assertTrue(any("延迟偏高" in r for r in t1_slow["reasons"]))

        b_bin, _ = detect_local_mihomo()
        self.assertTrue(bool(b_bin))

        warn_cross = evaluate_tier(
            {
                "alive": True,
                "cc": "SG",
                "ipinfo_cc": "SG",
                "yt_gl": "US",
                "gem_status": "ALLOW",
                "agy_code": 404,
                "agy_ms": 650,
                "ip64": "67.159.1.1",
                "as": "AS30058 FDCservers.net",
                "hosting": True,
                "mbps": 5.0,
            }
        )
        self.assertEqual(warn_cross["tier"], "WARN")

        blocked = evaluate_tier(
            {
                "alive": True,
                "cc": "IR",
                "ipinfo_cc": "IR",
                "yt_gl": "IR",
                "gem_status": "LOC_BLOCK",
                "agy_code": 403,
                "agy_ms": 500,
                "ip64": "1.2.3.4",
                "as": "AS1234",
                "hosting": True,
                "mbps": 1.0,
            }
        )
        self.assertEqual(blocked["tier"], "BLOCK")

    def test_mask_ip_and_exports(self):
        self.assertEqual(mask_ip("52.193.172.146"), "52.193.*.*")
        self.assertEqual(mask_ip("2a01:7e03::2000:53ff:fe9e:ea90"), "2a01:7e03::****")

        mock_res = [
            {
                "name": "🇯🇵AWS日本04",
                "alive": True,
                "tier": "TIER1",
                "score": 100,
                "cc": "JP",
                "ipinfo_cc": "JP",
                "yt_gl": "JP",
                "ip": "52.193.172.146",
                "ip64": "52.193.172.146",
                "as": "AS16509 Amazon",
                "hosting": True,
                "agy_code": 404,
                "agy_ms": 412,
                "mbps": 7.18,
                "reasons": ["纯 IPv4"],
            }
        ]
        md = render_markdown_report(mock_res, mask_ips=True)
        self.assertIn("52.193.*.*", md)
        self.assertNotIn("172.146", md)

        js = generate_verge_override_js(mock_res)
        self.assertIn("🇯🇵AWS日本04", js)
        self.assertIn("googleapis.com", js)


if __name__ == "__main__":
    unittest.main()
