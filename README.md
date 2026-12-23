<h1 align="center">Local-AI-Route</h1>

<p align="center">
  <b>简体中文</b> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-black?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Tauri_v2-24C8D8?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/Vue_3-4FC08D?style=flat-square&logo=vue.js&logoColor=white" alt="Vue 3" />
  <img src="https://img.shields.io/badge/Tailwind_CSS-38B2AC?style=flat-square&logo=tailwind-css&logoColor=white" alt="Tailwind CSS" />
  <img src="https://img.shields.io/badge/Windows-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows" />
  <img src="https://img.shields.io/badge/macOS-000000?style=flat-square&logo=apple&logoColor=white" alt="macOS" />
  <img src="https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black" alt="Linux" />
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square" alt="MIT License" />
</p>

**Local-AI-Route** 是一款专为桌面 AI 应用打造的轻量级、免全局 TUN、免改系统代理的**进程级本地代理启动与多账号管理工具**。开箱**原生深度适配**：

- 🤖 **ChatGPT**（兼容 Windows 商店/独立安装包、macOS App Bundle、Linux 桌面客户端）
- 🧠 **Claude**（兼容 Windows MSIX/Squirrel、macOS App Bundle、Linux 桌面端）
- ✨ **Gemini 桌面版**（兼容 Windows Squirrel、macOS App Bundle、Linux 桌面端）
- 🌌 **Antigravity 桌面版**（支持本机兼容性调整，原文件自动备份，可随时还原）
- ⚡ **Antigravity IDE**（精确区分注册表与应用标识，专项保障 LSP 子进程代理继承，并支持同样的本机兼容性调整）
- 🏭 **Factory 桌面版**（兼容 Windows 安装包/Squirrel/CLI `droid`、macOS App Bundle、Linux 桌面端与二进制）
- 🧩 **自定义扩展**：一键添加任意 Chromium / Electron 类桌面 AI 应用（如 Cursor、Windsurf 等）

> [!NOTE]
> - 本工具不提供任何代理节点或网络接入服务，仅将您本机已运行的本地代理（如 Clash / Mihomo / FlClash / v2rayN）按进程级参数与环境变量注入兼容的桌面 AI 应用。
> - **跨平台支持**：深度适配 Windows、macOS (Apple Silicon & Intel) 以及主流 Linux 发行版，提供原生的进程级代理注入、信号管理、四维连接诊断与桌面快捷方式生成。

<p align="center">
  <img src="docs/image.png" alt="Local-AI-Route 软件界面截图" width="850" />
</p>

---

## 核心特性

- 🎯 **免全局 TUN / 免改系统代理**：纯进程级网络接管，只让指定 AI 应用走代理，内网 VPN、局域网访问与日常应用完全不受干扰。
- 🤖 **深度适配主流桌面 AI 应用**：开箱支持 ChatGPT、Claude、Gemini 桌面版、Antigravity 桌面版、Antigravity IDE 与 Factory 桌面版，并支持一键添加任意 Chromium / Electron 应用（如 Cursor、Windsurf）。
- 🔄 **智能状态感知与安全重启**：实时感知运行状态、直连冲突与代理端口变更；优先发送窗口平滑退出信号，保障工作区内容安全。
- 🩺 **四维立体连接诊断**：包含代理隧道可达性、命令行启动参数、LSP 子进程环境继承及内核级 TCP 连接快照，支持一键隐私脱敏导出。
- 👥 **多账号管理与实时配额监控**：原生适配 Antigravity、ChatGPT、Claude Desktop 以及 Factory 桌面版，支持一键免冲突账号切换、进程安全重启、AES-256-GCM / DPAPI 凭据安全解密以及会话令牌有效期与 5 小时/7 天/30 天配额与重置倒计时精准监控。
- 🔓 **Antigravity 本机兼容性调整**：桌面版与 IDE 可处理部分安装环境带来的本地可用性提示（已适配 `v2.40+` / `v2.42+`、Go 1.26+ 与内嵌插件本地代理放行跳板）。调整前自动保留 `.larbak` 原文件备份，可一键还原；应用更新后如提示重现，再执行一次即可。此功能不改变服务端授权，也不影响账号权益。
- 🚀 **极轻驻留与桌面快捷启动**：支持生成带原应用图标的桌面快捷方式，支持关闭至托盘与开机静默驻留，日常内存占用仅约 20MB。
- 📦 **绿色便携与现代双语交互**：自动识别 `data/` 目录便携模式，支持中英双语即时切换与浅色/深色主题。

---

## 为什么不用 TUN 模式或系统代理？（方案横向对比）

许多开发者会问：“既然 Clash / Mihomo / v2rayN 等代理客户端已经提供了「系统代理（System Proxy）」和「TUN 虚拟网卡模式」，为什么还需要 Local-AI-Route？”

在真实的办公与开发场景中，TUN 模式并非万灵药，系统代理亦存在严重的“子进程断流”短板。以下是三种方案的深度技术与场景对比：

| 评估维度 | 传统系统代理 (System Proxy) | TUN 虚拟网卡模式 (TUN Mode) | Local-AI-Route (进程级精准路由) |
| :--- | :--- | :--- | :--- |
| **接管层级** | 应用层（修改系统注册表/WinINet） | 网络层（L3 IP 层虚拟网卡劫持路由） | **进程级应用层精准注入（CLI + Env）** |
| **企业 VPN 兼容性** | 易被企业客户端重置覆盖或死锁 | ❌ **严重冲突**（路由抢占、公司内网/代码库/OA断联、安全告警） | ✅ **完美共存（0 冲突）**，不触碰系统路由表 |
| **权限与驱动依赖** | 无需驱动，普通权限 | ⚠️ **需管理员特权（UAC）**，依赖 Wintun 驱动 | ✅ **纯用户态运行，免安装驱动，零提权** |
| **系统侵入与稳定性** | 客户端异常退出易导致全机断网 | 驱动崩溃或配置异常易致 Winsock 损坏或路由黑洞 | ✅ **绝对零侵入**，不改变任何系统配置与网络设置 |
| **子进程 / LSP 继承** | ❌ **极差**（Node/LSP 扩展大多不读取系统代理） | ✅ 较好（由 L3 网络层统揽） | ✅ **深度穿透**（注入 `HTTP_PROXY` 与 `NODE_USE_ENV_PROXY`） |
| **UDP 旁路与 QUIC 泄露** | 无法拦截 UDP 流量 | 依赖规则拦截 UDP | ✅ **强制注入 `--disable-quic`**，切断 UDP 绕过风险 |
| **规则维护与心智负担** | 规则能力弱，仅支持简单 bypass 规则或 PAC 脚本 | ❌ **心智负担极重**：必须手动编写或订阅第三方规则库（如 `GeoSite`、`PROCESS-NAME`、`IP-CIDR`），AI 平台域名与 CDN 频变，规则一旦滞后出现漏网走直连易遭封号，需频繁更新追踪 | ✅ **零规则维护（Zero Config Rules）**：直接在网络栈层面将目标进程流量 100% 物理绑定到本地代理，无需关心厂商新增了什么域名或 CDN |
| **分流失误风险** | 规则未命中则走直连 | ⚠️ **规则滞后风险**：AI 域名频变，漏网流量走直连易被封号 | ✅ **物理确定性**：目标应用所有网络请求强制绑定代理端口 |
| **流量与状态透明度** | 黑盒，难以定位断流原因 | 黑盒，排查需 Wireshark 抓包 | ✅ **独家四维诊断**：内核 TCP 快照直接核验证据，支持脱敏导出 |
| **日常应用影响** | 国内软件可能被劫持或异地风控 | 整机流量过核心，局域网/打印机易受干扰 | ✅ **仅目标 AI 应用走代理**，微信/钉钉/局域网完全不受影响 |

> [!TIP]
> **什么时候该用 Local-AI-Route？**
> 1. **办公机需要常驻企业内网 VPN**（如 GlobalProtect, Cisco AnyConnect, EasyConnect），开启 TUN 导致内网断线或路由崩溃；
> 2. **厌倦了繁琐的分流规则配置与频繁更新规则库**，只想要“只要启动这个软件，它的所有流量就 100% 物理确定性走代理”的省心体验；
> 3. **不想让国内聊天、游戏、局域网 NAS 流量经过代理内核**，只希望 ChatGPT、Claude、Cursor 等特定 AI 工具走代理；
> 4. **反感安装虚拟网卡驱动与每次弹窗 UAC 提权**，追求绿色轻量、随开随关；
> 5. **AI 客户端频繁报错或白屏**，需要通过内核级 TCP 快照和隧道探测排查究竟是网络阻断还是被 WAF 拦截。

---

## 技术原理与架构实现

Local-AI-Route 采用 **Tauri v2 + Rust** 构建高性能底层核心，无需安装任何虚拟网卡驱动（TUN/TAP），通过**进程级参数注入**、**环境变量穿透**与**内核网络表核验**实现轻量、安全、精准的网络路由。

完整架构图、实现细节（进程级网络隔离、跨平台二进制发现与消歧、分级安全关闭、四维立体连接诊断、多账号切换与配额监控）请参阅：[技术原理与架构实现](docs/architecture.md)。

---

## 快速开始

### 方式一：从 Release 下载（开箱即用）

从 [GitHub Releases](../../releases) 获取对应平台的发布包：
- 💻 **Windows**：下载解压免安装便携包 `Local-AI-Route-<version>-windows-x64-portable.zip` 或安装包 `Local-AI-Route_<version>_x64-setup.exe`。
- 🍎 **macOS**：下载 `Local-AI-Route_<version>_universal.dmg`（通用二进制，原生支持 Apple Silicon M 系列与 Intel 芯片），打开后拖拽至 Applications 目录。
  - 开源发布包未配置付费 Developer ID 证书时使用 ad-hoc 签名（`Identifier=io.localairoute.launcher`），同一版本重启可正常保留“隐私与安全性 → App 管理”等权限；若从 v0.3.5 及更早版本升级且遇到权限开关重置，请先在列表中选中旧条目点击 `–` 移除，或执行 `tccutil reset SystemPolicyAppBundles io.localairoute.launcher` 后重新开启。
  - 官方原生 macOS 版 `Gemini.app`（`com.google.GeminiMacOS`）基于 `URLSession`/`CFNetwork`，会忽略 `--proxy-server`、Chromium `Preferences` 与 `HTTP_PROXY` 环境变量；如需代理该客户端，请在代理软件中开启 TUN/增强模式或 macOS 系统代理（Electron/Chromium 版 Gemini 桌面端仍支持进程级代理注入）。
- 🐧 **Linux**：下载 `.deb` 安装包（`sudo dpkg -i ...`）或 `.AppImage` 独立运行包（赋予执行权限 `chmod +x` 后直接运行）。

运行使用：
1. 确保本地代理客户端（Clash / Mihomo / FlClash / v2rayN 等）已启动。
2. 运行 `Local-AI-Route`，点击 **「扫描本地端口」** 快捷填入代理端口（或手动输入后点击 **「保存配置」**）。
3. 在对应卡片点击 **「启动」**（也可点击 **「桌面快捷方式」**，之后直接通过桌面图标静默带代理启动应用）。

### 方式二：从源码运行与跨平台构建（Rust + Node.js）

#### 环境准备
- **Rust Toolchain**: `stable`
- **Node.js**: v18+ & **pnpm**: v9+
- **Linux 系统依赖（Ubuntu/Debian）**：
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf libxdo-dev libfuse2
  ```

#### 构建命令
```bash
# 1. 安装前端依赖
pnpm install

# 2. 启动开发模式（热重载界面 + Rust 后端）
pnpm tauri dev

# 3. 生产发布包构建
# Windows: 构建独立绿色便携发布包
.\scripts\build_windows.ps1

# macOS / Linux: 构建原生系统安装包
pnpm tauri build
```

---

## 致谢与开源许可

- **设计参考与致谢**：本项目在架构设计、多渠道应用发现、兼容性调整及多账号切换方案上参考并融合了 [oliver804/Local-Route-Launcher](https://github.com/oliver804/Local-Route-Launcher)、[DSDS-CMHL/EasyAntigravity](https://github.com/DSDS-CMHL/EasyAntigravity)、[king-sheol/claude-desktop-windows-proxy-launcher](https://github.com/king-sheol/claude-desktop-windows-proxy-launcher)、[anglee0323/agy-switch](https://github.com/anglee0323/agy-switch)、[liuzhao1225/codex-account-switcher](https://github.com/liuzhao1225/codex-account-switcher)、[SnlperStripes/claude-account-switcher](https://github.com/SnlperStripes/claude-account-switcher) 以及 [dalroot/antigravity-cleaner](https://github.com/dalroot/antigravity-cleaner) 的优秀思路，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- **本地零遥测**：无任何账号体系、无后台数据上报；连接诊断仅在用户主动点击时经本地配置的代理发起无凭据握手。
- **许可证**：[MIT License](LICENSE)
