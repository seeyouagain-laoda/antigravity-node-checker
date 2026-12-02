# 基于 NAS 的 Antigravity (AGy) 可用节点测试教程

> 专为解决 **Google Antigravity / Gemini / AI Studio** 频发 `HTTP 400: User location is not supported for the API use` 与节点“挂羊头卖狗肉”而设计的 **NAS 隔离测速、信誉分级与 Clash Verge 一键精简落地工具集**。

---

## 一、为什么要在 NAS 上测试？（核心原理与防“套娃”架构）

直接在日常使用的 Windows / macOS 电脑上逐个切节点测速，有三个硬伤：
1. **打断正在进行的对话与网络**：每次切换都会强制断连现有长连接。
2. **本机 TUN 虚拟网卡“套娃失真”**：只要本机开着 Clash/Mihomo 的 TUN 模式，普通测试进程发出的出站包会被虚拟网卡二次截获，结果测出来的全都是“当前主节点”，数据完全作假。
3. **带账号轮询触发风控封号（红线）**：绝对禁止用脚本携带真实的 Google OAuth Token 在几十个节点间循环探测——短时间横跨多国多 IP 高频请求极易触发风控。

因此，本教程采用 **NAS 独立沙盒隔离测试架构**：

```mermaid
flowchart LR
    PC["控制端 (Windows / macOS) 或 NAS 本机"] -->|"SSH 打包调度 (用后即焚)"| NAS["Linux NAS / 旁路由"]
    NAS -->|"root 提权启动多路临时 Mihomo"| W["Worker 0..N (tun: false / ipv6: false)"]
    W -->|"SO_MARK = 524288 (0x80000)"| IPRule["Linux ip rule: fwmark 0x80000 -> main"]
    IPRule -->|"彻底绕过现网 Meta/OpenClash TUN"| WAN["宽带主路由直连被测节点"]
    WAN -->|"8 项无账号安全探针"| Check["Geo三码 + IPv6暴露 + Gemini + AI Studio + AGy门 + CDN带宽"]
```

### 🔑 NAS 环境最关键的底层踩坑：`routing-mark` 必须配合 `root` 权限

如果 NAS 上现网已经在跑 OpenClash / Meta TUN（通常有一条高优先级的策略路由 `ip rule`：`from all fwmark 0x80000/0xff0000 lookup main`）：
- **普通用户权限启动**的临时 Mihomo 无权设置 `SO_MARK`，`routing-mark` 会静默失效，测试流量**会被现网 TUN 截走套娃**；
- **必须以 `root`（`sudo`）提权启动并显式配置 `routing-mark: 524288`**，临时内核才会真正绕开现网 TUN 从物理宽带直连出网。

你可以先在 NAS 上用一条命令确认自己的绕行标记值：
```bash
ip rule show | grep -i fwmark
# 常见输出示例：5210: from all fwmark 0x80000/0xff0000 lookup main
# 其中十六进制 0x80000 对应的十进制就是 524288（作为 --mark 参数）
```

---

## 二、8 项无账号安检原理（零风险筛选真干净节点）

整个探测过程**不携带任何 Google 账号凭据**，对每个存活节点完成以下 8 项检查并自动评定 `TIER1` / `TIER2` / `WARN` / `BLOCK` / `DEAD`：

| 顺序 | 探测项目 | 请求目标与技术手段 | 判定逻辑与抓坑能力 |
|---|---|---|---|
| 1 | **Google 204 判活** | `GET https://www.google.com/generate_204` | 先测 Google 原生 TLS 握手是否存活，避免第三方测速接口限流造成假死误判 |
| 2 | **多源出口 IP & ASN** | `ip-api` → `api.ip.sb` → `ipinfo` → `cloudflare trace` | 抓出“写着日本实为法国/荷兰”的假节点，识别 `hosting` 机房标与高信誉大厂 ASN（如 `AS16509 AWS`） |
| 3 | **远程 IPv6 暴露** | `GET https://api64.ipify.org/?format=json` | 即使本地关了 IPv6，若节点服务器优先出 IPv6 会吐出 `2400:/2600:`，专抓“V4 在洛杉矶、V6 在欧洲”的双栈错位隐患 |
| 4 | **YouTube 前端国家码** | 抓取 `youtube.com` 源码中的 `"GL"` / `"countryCode"` | 探测 **Google Web 端**到底把该 IP 认作哪国，专抓“IP 库写 SG 但 YouTube 认成 US”的跨区广播 IP |
| 5 | **Gemini API 假 Key 门禁** | `generativelanguage.googleapis.com/v1beta/models?key=FAKE_KEY_TEST` | 返回 HTTP 400 且提示 `API_KEY_INVALID` 说明**通过地区安检（`ALLOW`）**；提示 `User location is not supported` 则直接判 **拦截（`LOC_BLOCK`）** |
| 6 | **AI Studio 可达性** | 禁用重定向请求 `https://aistudio.google.com/` | 支持地区返回 `302 -> /welcome` |
| 7 | **AGy 后端域名裸连门** | 无 Token 请求 `https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` | 验证核心域名端口与 TLS 是否顺畅（无凭据正常返 `404` 并记录延迟；若握手重置/超时归零） |
| 8 | **Google CDN 真实带宽** | `dl.google.com` Chrome 安装包 `Range: bytes=0-1048575` | 只耗 1MB 流量即可算出对 Google 服务器的真实单线程吞吐（`Mbps`），避开 Cloudflare 403 拦截 |

---

## 三、快速上手（零第三方 Python 依赖，标准库直跑）

本工具仅依赖 Python 3 标准库 + NAS/本机上的 `mihomo` 二进制。

### 方式 A：在 NAS 上本机直接测试
```bash
git clone https://github.com/seeyouagain-laoda/nas-antigravity-node-tester.git
cd nas-antigravity-node-tester

# 以 root 提权并发实测整条订阅，导出 JSON、脱敏 Markdown 报告以及一键 Clash Verge 脚本
sudo python3 probe_agy.py \
  --url "https://你的订阅链接" \
  --mihomo-bin /etc/openclash/core/clash_meta \
  --mihomo-dir /etc/openclash \
  --mark 524288 \
  --workers 6 \
  --export-json result.json \
  --export-md report.md \
  --export-verge verge-override.js
```

### 方式 B：从 Windows / macOS 电脑一键远程调度 NAS 执行（推荐）
无需手动往 NAS 拷文件，程序会自动打包核心代码到 NAS `/tmp`，跑完自动回传结果并清理所有临时痕迹：
```bash
python3 probe_agy.py \
  --nas-host 192.168.1.100 \
  --nas-user your_user \
  --ssh-key ~/.ssh/id_ed25519 \
  --sudo \
  --mihomo-bin /home/your_user/mihomo/mihomo \
  --mihomo-dir /home/your_user/mihomo \
  --mark 524288 \
  --workers 6 \
  --url "https://你的订阅链接" \
  --export-md report.md \
  --export-verge verge-override.js
```

### 方式 C：针对海量同质化节点（如上百个 CF 优选 IP）抽样测试
```bash
python3 probe_agy.py --nas-host ... --url "https://你的订阅链接" --sample 12 --workers 4
```

### 常见参数说明
- `--file <path>`：直接读取本地导出的 Clash YAML 文件，而不走 URL 拉取。
- `--nodes 节点A 节点B`：只复测指定的少数几个节点。
- `--verge-group <组名>`：自定义生成 Clash Verge 脚本里唯一保留的主策略组名。
- `--no-mask-ip`：导出 Markdown 报告时保留完整出口 IP（默认自动打码后两段如 `52.193.*.*` 方便对外分享）。

---

## 四、实测复盘 & Clash Verge 必做防泄漏黄金配置

光测出好节点还不够，想要长期稳定使用 Antigravity，必须同时满足以下 **3 条客户端硬规则**（模板已内置于 [`templates/`](./templates) 目录）：

1. **只保留唯一 1 个主策略组（消灭分流漂移）**  
   使用 `--export-verge` 生成的脚本（或参考 [`templates/clash-verge-single-group.js`](./templates/clash-verge-single-group.js)），把 `自动选择`、`故障转移`、`AI网站`、`漏网之鱼` 等子组全部收口为单一 `select` 策略组并同步重映射 `rules`，同时正则剔除每天变名字的 `剩余流量：xx GB` 假节点。
2. **Google / AGy 全系域名强制置顶走代理**  
   将 [`templates/clash-verge-google-enforce.js`](./templates/clash-verge-google-enforce.js) 填入 Clash Verge「全局扩展脚本」，强制 `googleapis.com`、`antigravity.google`、`deepmind.google` 等规则置顶并清除冲突的 `DIRECT` 规则。
3. **客户端设置三要素（图省心必照抄）**
   - **关闭 `IPv6`**（Clash 设置关闭 + DNS 关闭 `ipv6: false`），配合纯 IPv4 节点；
   - **开启 `虚拟网卡模式 (TUN)` + `严格路由` + `Mixed` 堆栈 + `DNS 劫持 any:53`**：确保 Antigravity 底层 `language_server` 与命令行工具全部被接管，不漏走直连；
   - **保持右上角在「规则」模式**。

---

## 五、脱敏实战复盘（必读）

想了解“为什么有些节点外围测速全绿，实操却突然报 `Detected location: IR.` / `RU.`”、“怎么识别跨区广播节点和 WARP 断连陷阱”，请阅读脱敏实测长文：
👉 **[docs/NAS实测复盘_为什么节点全绿仍报400.md](./docs/NAS%E5%AE%9E%E6%B5%8B%E5%A4%8D%E7%9B%98_%E4%B8%BA%E4%BB%80%E4%B9%88%E8%8A%82%E7%82%B9%E5%85%A8%E7%BB%BF%E4%BB%8D%E6%8A%A5400.md)**

---

## 六、合规与隐私声明

- 本项目**严禁且不包含**任何自动化带真实账号 Token 循环测节点的逻辑；脚本选出 `TIER1` 节点后，请自行切换客户端发一条测试消息最终拍板即可。
- 发布或分享自己测试生成的报告前，请务必运行仓库内置的脱敏检查工具：
  ```bash
  python3 scripts/check_privacy.py
  ```
