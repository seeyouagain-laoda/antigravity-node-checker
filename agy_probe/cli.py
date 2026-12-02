# -*- coding: utf-8 -*-
"""统一命令行入口：支持本机运行及一键 SSH 远程打包调度 NAS 执行。"""

import argparse
import base64
import io
import json
import os
import shlex
import subprocess
import sys
import zipfile
from typing import List

from .config import DEFAULT_ROUTING_MARK
from .exporter import generate_verge_override_js, render_markdown_report
from .prober import detect_local_mihomo, has_active_windows_tun, run_probe_batch
from .sub_parser import extract_proxies, fetch_subscription


def _run_remote_nas(args: argparse.Namespace) -> int:
    """将本工具包安全打包上传到 NAS /tmp 执行测试并自动销毁临时痕迹。"""
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fn in os.listdir(pkg_dir):
            if fn.endswith(".py"):
                zf.write(os.path.join(pkg_dir, fn), arcname=os.path.join("agy_probe", fn))
    zip_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    sub_b64 = ""
    if args.file:
        with open(args.file, "rb") as f:
            sub_b64 = base64.b64encode(f.read()).decode("ascii")

    remote_mark = args.mark if args.mark is not None else int(os.environ.get("AGY_ROUTING_MARK", DEFAULT_ROUTING_MARK))
    remote_bin = args.mihomo_bin or "mihomo"
    inner_args: List[str] = [
        "PYTHONPATH=/tmp/agy_pkg",
        "python3",
        "-m",
        "agy_probe.cli",
        "--mihomo-bin",
        shlex.quote(remote_bin),
        "--mihomo-dir",
        shlex.quote(args.mihomo_dir),
        "--workers",
        str(args.workers),
        "--mark",
        str(remote_mark),
        "--sample",
        str(args.sample),
    ]
    if args.url:
        inner_args += ["--url", shlex.quote(args.url)]
    if sub_b64:
        inner_args += ["--file", "/tmp/agy_sub.yaml"]
    if args.nodes:
        inner_args += ["--nodes"] + [shlex.quote(n) for n in args.nodes]
    if args.fallback_proxy:
        inner_args += ["--fallback-proxy", shlex.quote(args.fallback_proxy)]

    remote_script = f"""
set -e
rm -rf /tmp/agy_pkg /tmp/agy_sub.yaml /tmp/agy_pkg.zip
echo '{zip_b64}' | base64 -d > /tmp/agy_pkg.zip
python3 -m zipfile -e /tmp/agy_pkg.zip /tmp/agy_pkg
{"echo '" + sub_b64 + "' | base64 -d > /tmp/agy_sub.yaml" if sub_b64 else ""}
cleanup() {{
  rm -rf /tmp/agy_pkg /tmp/agy_pkg.zip /tmp/agy_sub.yaml /tmp/agy_probe_w*
}}
trap cleanup EXIT
{"sudo " if args.sudo else ""}{" ".join(inner_args)}
""".strip()

    ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if args.ssh_key:
        ssh_cmd += ["-i", os.path.expanduser(args.ssh_key)]
    target = f"{args.nas_user}@{args.nas_host}" if args.nas_user else args.nas_host
    ssh_cmd += [target, "bash -s"]

    proc = subprocess.run(
        ssh_cmd,
        input=remote_script.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=None,
    )
    if proc.returncode != 0:
        return proc.returncode

    raw_json = proc.stdout.decode("utf-8", "replace").strip()
    results = json.loads(raw_json) if raw_json else []
    _emit_outputs(results, args)
    return 0


def _emit_outputs(results, args: argparse.Namespace) -> None:
    """按参数输出 JSON、Markdown 报告及 Clash Verge 脚本。"""
    if args.export_json:
        with open(args.export_json, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
    if args.export_md:
        md = render_markdown_report(results, mask_ips=not args.no_mask_ip)
        with open(args.export_md, "w", encoding="utf-8") as f:
            f.write(md)
    if args.export_verge:
        js = generate_verge_override_js(
            results,
            main_group_name=args.verge_group,
            max_nodes=args.max_verge_nodes,
        )
        with open(args.export_verge, "w", encoding="utf-8") as f:
            f.write(js)

    if not any((args.export_json, args.export_md, args.export_verge)):
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(render_markdown_report(results, mask_ips=not args.no_mask_ip))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="基于 NAS / 本机隔离沙盒的 Antigravity (AGy) 节点可用性评测工具"
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="Clash / Mihomo 订阅 URL（也可通过环境变量 AGY_SUB_URL 提供）")
    src.add_argument("--file", help="本地 Clash 订阅 YAML 文件路径")

    parser.add_argument("--nodes", nargs="*", help="仅测指定节点名称（默认全测）")
    parser.add_argument("--sample", type=int, default=0, help="超多节点时等距抽样数（0=全量）")
    parser.add_argument("--workers", type=int, default=4, help="并发临时 Mihomo 数量，默认 4")
    parser.add_argument("--mihomo-bin", default=os.environ.get("AGY_MIHOMO_BIN", ""), help="Mihomo 二进制路径（本机模式留空时自动检测 Clash Verge 内核）")
    parser.add_argument("--mihomo-dir", default=os.environ.get("AGY_MIHOMO_DIR", ""), help="Geo 数据库所在目录（本机模式留空时自动检测）")
    parser.add_argument("--mark", type=int, default=None, help="绕过 TUN 的 routing-mark 值（Linux 默认 524288，Windows 本机默认 0）")
    parser.add_argument("--skip-tun-check", action="store_true", help="跳过 Windows 活跃 TUN 虚拟网卡提示")
    parser.add_argument("--fallback-proxy", default="", help="订阅拉取直连失败时的备选代理地址")
    parser.add_argument("--quiet", action="store_true", help="关闭逐节点实时进度打印")

    # 远程 NAS SSH 调度模式
    parser.add_argument("--nas-host", default=os.environ.get("AGY_NAS_HOST", ""), help="填写后自动通过 SSH 远程打包到该 NAS 执行")
    parser.add_argument("--nas-user", default=os.environ.get("AGY_NAS_USER", ""), help="NAS SSH 用户名")
    parser.add_argument("--ssh-key", default=os.environ.get("AGY_SSH_KEY", ""), help="SSH 私钥路径")
    parser.add_argument("--sudo", action="store_true", help="远程 NAS 是否通过免密 sudo 启动带 routing-mark 的内核")

    # 导出产物
    parser.add_argument("--export-json", default="", help="导出完整 JSON 结果路径")
    parser.add_argument("--export-md", default="", help="导出 Markdown 实测报告路径")
    parser.add_argument("--export-verge", default="", help="自动生成 Clash Verge 单组白名单脚本路径")
    parser.add_argument("--verge-group", default="", help="指定 Clash Verge 唯一保留主策略组名称（空则自动匹配）")
    parser.add_argument("--max-verge-nodes", type=int, default=12, help="导出 Clash Verge 白名单最大节点数")
    parser.add_argument("--no-mask-ip", action="store_true", help="报告中不打码出口 IP（默认自动打码后两段便于分享）")
    return parser


def main(argv=None) -> int:
    # 若未显式传 --url/--file 且环境变量设置了 AGY_SUB_URL，则补充参数
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if "--url" not in raw_argv and "--file" not in raw_argv and os.environ.get("AGY_SUB_URL"):
        raw_argv = ["--url", os.environ["AGY_SUB_URL"]] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.nas_host:
        return _run_remote_nas(args)

    # 本地运行时自动发现 Clash Verge / Mihomo 路径及平台默认 routing-mark
    auto_bin, auto_dir = detect_local_mihomo()
    mihomo_bin = args.mihomo_bin or auto_bin
    mihomo_dir = args.mihomo_dir or auto_dir
    if args.mark is not None:
        routing_mark = args.mark
    elif os.name == "nt":
        routing_mark = 0
    else:
        routing_mark = int(os.environ.get("AGY_ROUTING_MARK", DEFAULT_ROUTING_MARK))

    # Windows 下开着 TUN 严格路由时会拦截独立端口出站，提前给出安全提示
    if os.name == "nt" and not args.skip_tun_check and has_active_windows_tun():
        sys.stderr.write(
            "[提示] 检测到当前 Windows 正在开启 TUN 虚拟网卡模式，严格路由会拦截独立沙盒出站或引起套娃！\n"
            "       建议操作：在 Clash Verge 保持「系统代理」开启、先临时关闭「虚拟网卡模式 (TUN)」开关，测试期间暂不操作 AGy。\n"
        )
        if sys.stdin.isatty():
            input("       关闭 TUN 后请按回车继续检测（按 Ctrl+C 取消）...")

    if args.file:
        with open(args.file, "r", encoding="utf-8", errors="replace") as f:
            sub_text = f.read()
    else:
        sub_text = fetch_subscription(args.url, fallback_proxy=args.fallback_proxy or None)

    items = extract_proxies(sub_text, target_names=args.nodes, sample=args.sample)
    if not items:
        sys.stderr.write("未从订阅中匹配到任何有效代理节点。\n")
        return 1

    results = run_probe_batch(
        items=items,
        mihomo_bin=mihomo_bin,
        mihomo_dir=mihomo_dir,
        workers=args.workers,
        routing_mark=routing_mark,
        quiet=args.quiet,
    )
    _emit_outputs(results, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
