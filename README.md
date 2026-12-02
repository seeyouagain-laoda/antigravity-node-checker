# 如何辨别哪些节点可以正常使用antigravity

> 一套专为 **Google Antigravity (AGy) / Gemini / AI Studio** 打造的**安全无账号节点筛选器与避坑指南** —— 解决明明能上 Google，却频发 `HTTP 400: User location is not supported for the API use`、挂羊头卖狗肉、IPv6 跨洲暴露与策略组流量漂移问题。
>
> **以 Windows PC 本机隔离使用为主，Linux NAS / 旁路由隔离方案作为高阶补充。**

---

## 一、为什么很多“能开网页”的节点用不了 Antigravity？

在实测百余个节点后，我们发现普通测速工具（只看 ping 或测速站）根本辨别不了 AGy 是否可用，常见 4 大隐形杀手包括：

1. **第三方 IP 库与 Google 内部识别“唱反调”**：例如 IP 库显示新加坡（`SG`），但 YouTube 与 Google 前端将其识别为美国（`US`）；或者节点名写着日本，实际出口是法国/印度。
2. **远程服务端暴露 IPv6 跨洲错位**：就算你本机关了 IPv6，只要远端服务器优先走 IPv6，往往出现 **IPv4 在美国、IPv6 前缀在欧洲** 的双栈冲突。
3. **共享小机房 IP 被 Google 私有 GeoIP 误判**：部分高频跨区复用的机房段（如部分 Linode 段），外围 Gemini 网页全绿，但 AGy 后台 `aicode` 探针直接判为 `IR`（伊朗）或 `RU`（俄罗斯）导致 400 封区。
4. **多策略组分裂 & 流量假节点复活**：订阅里的 `🤖AI网站` / `🎬媒体解锁` / `剩余流量：xxx GB` 会把不同请求分流到不同国家节点，引发地区风控。

---

## 二、8 项无账号安检原理（零风险筛选，不碰账号）

> **安全红线**：绝对禁止携带真实的 Google 账号 OAuth Token 用脚本高频切换几十个节点！  
> 本工具全程**不带任何账号凭据**，对每个节点独立运行以下 8 项探测，并综合评出 `TIER1` / `TIER2` / `WARN` / `BLOCK` / `DEAD`：

| 顺序 | 检测项目 | 请求目标与原理 | 怎么辨别好坏 |
|---|---|---|---|
| 1 | **Google 204 判活** | `GET https://www.google.com/generate_204` | 先看 Google TLS 握手是否连通，淘汰假活/超时节点 |
| 2 | **多源出口 IP & ASN** | `ip-api` → `api.ip.sb` → `ipinfo` → `cloudflare trace` | 核对真实国家与 ASN：优选 **`AWS (AS16509)`** / **原生态家宽 (`hosting=false`)**，预警高风险共享段 |
| 3 | **远程 IPv6 暴露** | `GET https://api64.ipify.org/?format=json` | 确认服务器出口是否为 **纯 IPv4**，避免双栈跨洲 |
| 4 | **YouTube 前端国家码** | 提取 `youtube.com` 内嵌 `"GL"` / `"countryCode"` | 戳穿“第三方库写 SG，Google 自己认成 US”的跨区广播节点 |
| 5 | **Gemini 假 Key 门禁** | `generativelanguage.googleapis.com/v1beta/models?key=FAKE_KEY_TEST` | 返 400 且报错 **`API_KEY_INVALID`（`ALLOW`）** = 通过地区安检；报错 `User location is not supported` = 直接拦截 |
| 6 | **AI Studio 入口** | 禁用重定向请求 `https://aistudio.google.com/` | 正常支持区返回 `302 -> /welcome` |
| 7 | **AGy 后端裸连门** | 无 Token 访问 `daily-cloudcode-pa.googleapis.com` | 验证核心接口域名 TLS 与响应耗时（无凭据正常返回 `404`） |
| 8 | **Google CDN 带宽** | `dl.google.com` 拉取 `1MB` Range 分片 | 算出访问 Google 服务器的真实下载带宽（`Mbps`），避开 CF 403 |

---

## 三、Windows 本机一键使用（主力推荐，无需 NAS）

无需安装任何第三方 Python 包（纯标准库），程序会自动查找本机已安装的 **Clash Verge 内核（`verge-mihomo.exe`）与 Geo 数据库**。

### 1. 隔离原理：如何不影响你电脑正常上网？
本工具会拉起独立端口（如 `28891~28894`）的临时迷你内核，**不修改 Windows 系统代理、也不碰主程序端口（如 `7897`）**，因此**不会让你的浏览器或 AGy 跳转到被测节点**。

> ⚠️ **实机实测必看（关于 Windows TUN 模式）**：  
> 如果 Clash Verge 开着 **`虚拟网卡模式 (TUN)` + `严格路由`**，Windows 内核会拦截任何试图绕开虚拟网卡的直连出站请求，导致独立沙盒全部报错 `502`。  
> **正确姿势（只需 1 分钟）**：
> - 如果你平时本来就**只开「系统代理」、未开启 TUN**：**直接运行命令即可**，不用动任何设置；
> - 如果你平时开着 **「虚拟网卡模式 (TUN)」**：在 Clash Verge「设置」里 **保持「系统代理」开启**，先暂关 **「虚拟网卡模式 (TUN)」**（测这 1 分钟暂停操作 AGy，浏览器不断网；并保持 **「IPv6」关闭**），测完按需决定是否开回 TUN。

![Windows 本机测试时 Clash Verge 设置参考（暂关 TUN + 开系统代理 + 关 IPv6）](./docs/assets/01_clash_verge_test_settings.png)

### 2. 一键开跑（PowerShell）

```powershell
git clone https://github.com/seeyouagain-laoda/antigravity-node-checker.git
cd antigravity-node-checker

# 自动使用本机 Clash Verge 内核测全量订阅，生成脱敏报告和 Clash Verge 一键脚本
python probe_agy.py --url "https://你的订阅链接" --workers 4 --export-md report.md --export-verge verge-override.js
```

**常用选项**：
- `--file 你的订阅.yaml`：不填 URL，直接测本地订阅 YAML 文件；
- `--sample 12`：遇到近百个“CF 优选”同质节点时等距抽样 12 个；
- `--nodes 节点A 节点B`：只复测指定的少数几个节点；
- `--export-json result.json`：导出完整原始 JSON；`--no-mask-ip`：报告保留完整 IP（默认打码后两段）。

---

## 四、高阶补充：NAS / 旁路由零感隔离方案

如果你家里有 **Linux NAS（如飞牛 fnOS / OpenWrt 旁路由）**，强烈建议由 NAS 承担测试任务——**电脑上连 TUN 都不用关，AGy 对话 100% 零中断**：

```mermaid
flowchart LR
    PC["Windows / macOS 电脑 (TUN 全开不断网)"] -->|"SSH 打包调度 (用后即焚)"| NAS["Linux NAS"]
    NAS -->|"sudo root 提权 + routing-mark 524288"| Kernel["临时 Mihomo 沙盒 (tun: false)"]
    Kernel -->|"命中 ip rule fwmark 绕过现网 TUN"| WAN["宽带直接出网探测 8 项指标"]
```

- **关键踩坑**：必须使用 **`sudo` root 提权**，否则临时进程无权打 `SO_MARK`，`routing-mark` 会静默失效导致流量被 NAS 现网 `Meta TUN` 套娃。可用 `ip rule show | grep -i fwmark` 查看你的十进制 `routing-mark` 值（如 `0x80000 = 524288`）。

```bash
# 从 Windows 一键远程调度 NAS 测试并自动清理 NAS /tmp 痕迹
python probe_agy.py \
  --nas-host 192.168.1.100 --nas-user your_user --ssh-key ~/.ssh/id_ed25519 --sudo \
  --mihomo-bin /etc/openclash/core/clash_meta --mihomo-dir /etc/openclash \
  --mark 524288 --workers 6 \
  --url "https://你的订阅链接" \
  --export-md report.md --export-verge verge-override.js
```

---

## 五、测出好节点后，Clash Verge 必须这样配（防 400 + 实用技巧）

即使选对了 `TIER1` 节点，客户端搭配以下技巧与配置也能让你少踩 90% 的坑：

### 💡 小技巧：同源「双订阅」分流法（强烈推荐）
把同一个机场的订阅链接**再重新导入一次**，这样 Clash Verge 里就有两份完全独立的订阅配置：
- **原有订阅**（原封不动）：留着日常刷网页、看视频或用 `0.01x` 倍率节点挂机下载；
- **第二份订阅**（如重命名为 `XX机场-谷歌AGy专用`）：专门用来做精简改造（按下方方法删光高危节点、只留 1 个策略组与测出来的 `TIER1` 节点），写代码用 Antigravity 时切到这一份，日常干别的切回原有订阅，**互不冲突、切换零心智负担**。

### 核心 3 步落地配置

1. **一键精简为「唯一主策略组」并白名单置顶**：  
   在 Clash Verge「订阅」页面右键你的 **AGy 专用订阅**，可在 **「扩展脚本」** 中放入 `--export-verge` 生成的 `verge-override.js`（或模板 [`templates/clash-verge-single-group.js`](./templates/clash-verge-single-group.js)），自动剔除 `剩余流量：xx GB` 等占位符并合并为单一 `select` 策略组；若不想写脚本，也可在红框所示的 **「编辑节点」 / 「编辑代理组」** 中手动精简。

   ![Clash Verge 订阅右键编辑入口](./docs/assets/02_clash_verge_edit_menu.png)

   生效后，**「代理」** 页面只会剩下唯一的精选节点组（如优先选择纯 IPv4 的原生大厂节点）：

   ![精简后的 Clash Verge 唯一主策略组效果](./docs/assets/03_clash_verge_single_group_result.png)

2. **强制 Google / AGy 域名置顶走代理**：将 [`templates/clash-verge-google-enforce.js`](./templates/clash-verge-google-enforce.js) 填入全局扩展脚本，清除 `DIRECT` 冲突。
3. **关闭 IPv6，平时「系统代理」够用，不行再开 TUN 兜底**：
   - 在「设置」页确保持续关闭 **`IPv6`**（防止双栈定位冲突），开启 **`统一延迟`**。
   - **日常一般无需开启 TUN**：`Antigravity` 主程序及 `language_server` 本身会自动读取系统代理端口（如 `7897`），**实测仅开「系统代理」、关着 TUN 即可稳定正常使用**（且不用反复切开关就能直接跑本机测试）。
   - **何时才需要开 TUN**：如果你正常配置好仍发现部分终端工具/子组件不走系统代理导致无法使用，再点击启用 **「虚拟网卡模式 (TUN)」** 兜底排查，其小齿轮内的标准推荐参数如下：

   ![虚拟网卡模式 (TUN) 标准备用参数参考](./docs/assets/04_clash_verge_tun_details.png)

---

## 六、真实排查复盘 & 隐私自检

- **实测长文**：查看已脱敏的双端实测踩坑复盘 👉 **[docs/NAS实测复盘_为什么节点全绿仍报400.md](./docs/NAS%E5%AE%9E%E6%B5%8B%E5%A4%8D%E7%9B%98_%E4%B8%BA%E4%BB%80%E4%B9%88%E8%8A%82%E7%82%B9%E5%85%A8%E7%BB%BF%E4%BB%8D%E6%8A%A5400.md)**
- **发布前防泄密**：对外分享任何报告或二次提交前，运行内置隐私扫描：
  ```bash
  python scripts/check_privacy.py
  ```
