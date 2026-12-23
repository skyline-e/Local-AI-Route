# 技术原理与架构实现

[← 返回 README](../README.md)

Local-AI-Route 采用 **Tauri v2 + Rust** 构建高性能底层核心，无需安装任何虚拟网卡驱动（TUN/TAP），通过**进程级参数注入**、**环境变量穿透**与**内核网络表核验**实现轻量、安全、精准的网络路由。

```mermaid
flowchart TD
    subgraph UI["前端交互层 (Vue 3 + Tailwind CSS)"]
        Card["应用卡片 / 代理配置"]
        DiagView["四维连接诊断面板"]
    end

    subgraph Core["Rust 核心引擎 (Tauri v2)"]
        Scanner["多渠道应用发现引擎\n(MSIX / Squirrel / Plist / PATH)"]
        Injector["进程启动与参数注入器\n(--proxy-server / 环境变量穿透)"]
        Lifecycle["进程生命周期管理器\n(WM_CLOSE 优雅退出 / PID 进程树追踪)"]
        DiagEngine["四维立体诊断引擎\n(隧道探测 / CLI校验 / 子进程Env / TCP快照)"]
    end

    subgraph Target["目标应用生态"]
        MainProc["AI 应用主进程\n(ChatGPT / Claude / Electron)"]
        LspProc["核心子进程 / 语言服务\n(language_server / Node Extension Host)"]
    end

    subgraph Net["底层网络与本地代理"]
        LocalProxy["本地代理客户端\n(Clash / Mihomo / v2rayN 等)"]
        KernelTCP["内核 TCP 连接表\n(Windows IP Helper / /proc/net)"]
    end

    Card -->|启动应用| Injector
    Scanner -->|提供二进制路径| Injector
    Injector -->|注入 CLI 参数| MainProc
    Injector -->|注入环境变量| MainProc
    MainProc -->|派生子进程并继承 Env| LspProc
    MainProc & LspProc -->|网络流量直达| LocalProxy
    Lifecycle -->|优雅信号 / 树回收| MainProc & LspProc
    DiagEngine -.->|HTTP/TLS 探针| LocalProxy
    DiagEngine -.->|检查命令行 & 环境变量| MainProc & LspProc
    DiagEngine -.->|查询活跃连接快照| KernelTCP
    DiagEngine -->|输出诊断报告| DiagView
```

## 1. 进程级网络隔离与参数注入

传统全局代理或 TUN 虚拟网卡模式往往会强制拦截整机所有流量，容易导致内网穿透中断、企业 VPN 路由冲突、非目标流量被计费以及 UDP 协议阻断等问题。Local-AI-Route 在启动目标应用时从操作系统底层进行精确隔离与注入：

- **Chromium / Electron 网络栈注入**：
  通过命令行直接向目标主进程注入 `--proxy-server=<protocol>://<ip>:<port>` 与 `--proxy-bypass-list=<rules>` 参数，使 Chromium 的内置网络栈（Blink/V8 网络服务）在解析与发起任何网络请求时，强制通过配置的本地代理端口。
- **强制禁用 UDP QUIC（`--disable-quic`）**：
  桌面 AI 应用（如 ChatGPT、Claude）大量依赖 HTTP/2 与长连接流式推送（SSE）。部分代理工具在处理 QUIC（HTTP/3 基于 UDP）握手时可能发生静默丢包或连接超时。注入 `--disable-quic` 可强制让网络栈降级使用稳定的 TCP 隧道连接，彻底解决客户端卡在 Loading 或白屏的问题。
- **多层级环境变量穿透**：
  针对 Antigravity、Cursor 等集成开发环境与桌面助手，其代码补全模型交互、LSP（Language Server Protocol）往往运行于由主进程派生的独立子进程（如 Go/Node/Python 编写的 `language_server`），不走 Chromium 页面网络栈。为此，注入器在进程启动时全量注入 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY`（及其对应小写变量），并附加 `NODE_USE_ENV_PROXY=1`，确保所有派生子进程和侧车服务（Sidecar）百分百继承代理环境变量。

## 2. 跨平台多渠道二进制发现与消歧

为了让用户开箱即用、无需手动满磁盘翻找 `.exe` 或 `.app` 路径，底层实现了深度自适应的定位引擎：

- **Windows 深度注册表扫描与自愈**：
  - **MSIX / 商店版穿透**：针对从 Microsoft Store 安装的 ChatGPT（`OpenAI.ChatGPT`、`OpenAI.Codex`）与 Claude，普通快捷方式仅指向虚拟执行别名（Execution Alias），直接通过别名启动容易导致命令行参数注入丢失或图标损坏。引擎深入遍历注册表 `AppModel\Repository\Packages`，精准定位物理存储在 `WindowsApps` 目录下的真实二进制文件。
  - **Squirrel 动态版本自愈**：Claude 等采用 Squirrel 安装器的应用，其真实执行文件位于带有版本号的动态目录（如 `%LOCALAPPDATA%\AnthropicClaude\app-0.x.x\Claude.exe`）。引擎内置版本号解析与比较逻辑，当应用后台自动热升级后，能自动识别并重定向到最新版本的执行文件。
  - **精确应用消歧（Disambiguation）**：Antigravity 桌面客户端与 Antigravity IDE（基于 VS Code 分支深度定制）在注册表和安装目录中存在相近标识。引擎通过严格的包名、可执行文件签名及注册表键值比对，杜绝两者混淆。
- **macOS App Bundle 递归解析**：
  优先扫描 `/Applications` 与 `~/Applications`，解析 `.app/Contents/Info.plist` 中的 `CFBundleExecutable` 字段获取主可执行文件；支持结合系统 Spotlight（`mdfind`）实现毫秒级自动检索。
- **Linux XDG 规范与 PATH 探测**：
  遵循 XDG 桌面规范，解析 `/usr/share/applications`、`~/.local/share/applications` 以及 Flatpak / Snap 导出的 `.desktop` 文件，并依次遍历系统 `PATH` 与标准 FHS 路径。

## 3. 分级安全关闭与进程树拓扑回收

在修改代理端口或切换「走代理 / 直连」模式时，必须完全重启目标应用才能使新参数生效。为了杜绝数据损坏和进程残留，引擎设计了分级生命周期管理机制：

- **优雅退出优先（Graceful Close）**：
  - Windows 环境下通过 Win32 API（`EnumWindows`）枚举目标 PID 的根窗口与可见窗口，发送 `WM_CLOSE` 消息；Unix 环境下投递 `SIGTERM` 信号。
  - 该机制允许应用触发内置的关闭钩子（如保存未保存的文件、断开 WebSocket 会话、持久化草稿）。
- **进程树拓扑追踪（PID Tree Tracking）**：
  现代 Electron 应用拥有极其庞大的进程树（包含主进程、GPU 渲染进程、Utility 音视频进程、Crashpad 守护进程、Extension Host 等）。许多应用在收到关闭信号后会默认最小化至系统托盘继续运行。
  引擎在发出关闭请求后，周期性轮询并维护一份完整的进程有向无环图（DAG），若检测到根进程已退出但孤儿辅进程仍占用内存，或用户确认强制重启，将递归对整棵拓扑树执行深度清理，避免旧实例争抢端口或导致新参数无法挂载。
- **四态运行时状态机**：
  实时读取系统进程表中的启动命令行参数，与配置中的代理地址进行特征比对，精确划分为：
  `Stopped`（已停止）、`RunningDirect`（直连运行中）、`RunningProxied`（代理运行中）、`RestartNeeded`（检测到参数漂移，需要重启生效）。

## 4. 四维立体连接诊断引擎

当网络遇到阻碍时，传统工具往往只能告知“连接失败”，用户无法排查是本地代理未开启、参数未成功注入、还是目标网站风控。Local-AI-Route 实现了覆盖应用生命周期的四维诊断：

1. **第一维：代理隧道握手探测（Tunnel Probe）**
   经由本地配置的代理地址，使用轻量 HTTP 客户端向目标服务（如 `chatgpt.com` 或 Google 探测点）发起握手。**关键技术点**：明确区分“代理连接超时/上游不可达”与“HTTP 403 阻断”——HTTP 403 状态码说明本地代理到目标服务器的 TCP 与 TLS 隧道已经成功打通，仅因未带登录凭证被目标 WAF 拦截，由此帮助用户明确排除网络层故障。
2. **第二维：主进程启动参数校验（CLI Args Check）**
   实时抓取目标应用当前主进程的命令行（CommandLine），严格校验 `--proxy-server` 与 `--disable-quic` 是否真实加载，并核对端口是否与当前全局配置匹配。
3. **第三维：LSP 关键子进程环境变量核验（Subprocess Env Check）**
   专门针对 IDE 类应用的语言服务与插件宿主进程（如 Antigravity 的 `language_server`）。即使主进程有代理，子进程若未继承环境变量也会导致补全和 Chat 频繁断联。引擎下钻扫描子进程内存中的 `environ` 表，验证 `HTTPS_PROXY` 是否正常渗透。
4. **第四维：内核级活跃 TCP 连接快照（PID-Tree TCP Snapshot）**
   - Windows 平台通过调用底层 Win32 IP Helper API（`GetExtendedTcpTable` 读取 `MIB_TCPTABLE_OWNER_PID`），检索系统完整 IPv4 连接表；Linux/macOS 平台结合系统套接字接口。
   - 过滤出属主 PID 落在当前应用进程树范围内的所有网络连接，精准高亮标注目标端口等于本地代理端口（如 `:7890`）的 `ESTABLISHED` 连接，提供“流量确实正在走本地代理”的最直接物理证据。
- **隐私脱敏机制**：
  诊断输出包含命令行与进程快照，引擎在生成报告时自动对用户家目录路径执行正则脱敏（统一映射为 `%USERPROFILE%`），确保一键复制排障报告至论坛或反馈时，绝不泄露个人系统用户名等隐私信息。

## 5. 多账号平滑切换与实时配额监控体系

针对 AI 开发者高频的多账号管理与防封控轮换需求，Local-AI-Route 原生集成了进程级安全切换与平台原生配额监控方案：

- **Antigravity 凭据管理与 Google Cloud Code 配额**：
  - **凭据双向同步**：通过 Win32 Credential Manager API（`CredReadW`/`CredWriteW`）与通用凭据 `gemini:antigravity` 交互，并同步更新 CLI 凭据缓存 `~/.gemini/antigravity-cli/antigravity-oauth-token`。
  - **自动令牌刷新与配额探测**：集成 Google OAuth 2.0 刷新机制（`oauth2.googleapis.com/token`），直接调用 Google Cloud Code 内部配额接口（`fetchAvailableModels` 与 `loadCodeAssist`），实时解析高频模型（如 `gemini-2.5-pro`、`gemini-2.5-flash`）的剩余可用百分比与配额重置时间。
- **ChatGPT / Codex 配置热切换与 JWT 声明解析**：
  - **原子无损切换**：针对 `~/.codex/auth.json`（或环境变量 `CODEX_HOME`），通过临时文件原子替换避免写入中断损坏。
  - **JWT 身份提取**：纯本地解码 `id_token`，免发网络请求即可离线获取账号邮箱、订阅类型（`chatgpt_plan_type`: Free / Plus / Pro / Team）及订阅有效截止期。
  - **速率限制窗口追踪**：实时查询 `chatgpt.com/backend-api/wham/usage` 获取 5 小时请求上限与 7 天用量百分比。
- **Claude Desktop Chromium v10 凭据解密与会话轮换**：
  - **DPAPI + AES-256-GCM 安全提取**：Claude 桌面端将 OAuth 凭据以 Chromium v10 格式加密保存在 `%APPDATA%\Claude\config.json`（键 `oauth:tokenCacheV2`）。引擎利用 Windows DPAPI（`CryptUnprotectData`）安全解密 `Local State` 中的 AES 主密钥，随后通过 AES-256-GCM 还原明文 OAuth 访问令牌。
  - **Anthropic OAuth 配额与倒计时**：直连 `api.anthropic.com/api/oauth/usage`（携带 `anthropic-beta: oauth-2025-04-20`），精准获取 5 小时消息配额窗口、当前已消耗比例及精确到秒的重置倒计时。
  - **会话持久化与全新登录重置**：切换账号时完整持久化 `Network/Cookies` 数据库；同时提供“准备新登录”功能，一键归档当前活跃会话并重置为干净登录态，方便绑定新账号。
- **Factory Desktop AES-256-GCM 凭证解密与三维滚动配额体系**：
  - **原子无损凭证切换**：基于 `~/.factory` 凭证包（`auth.v2.file`、`auth.v2.key`、`auth.encrypted`），通过 AES-256-GCM 算法安全加解密，并与 Windows 凭据管理器（`Factory CLI/auth-encryption-key`）保持深度同步。
  - **JWT 身份提取与令牌倒计时**：纯本地离线解析 WorkOS/Factory OAuth JWT，提取登录邮箱、用户 ID、订阅套餐（Pro / Plus / Max / Team / Enterprise）及精确的会话令牌过期倒计时与重置时间。
  - **三级滚动速率限制窗口**：原生感知 Factory 5 小时滚动速率窗口、7 天用量限制（超额自动降级至免费 Droid Core 模型池）与 30 天月度计费周期，并支持探测 Factory Analytics API 获取额度详情。
  - **全新会话重置**：提供“临时重置 Factory 会话”功能，一键清理当前客户端会话以绑定新号，登录后即刻一键导入。
- **切换生命周期保护**：
  在执行账号切换前，引擎会自动检测目标应用是否正在运行，触发平滑安全退出；完成凭证和 Cookie 库原子替换后，再以用户配置的代理参数重新拉起应用，确保客户端 100% 以新身份加载。

## 6. Antigravity 本机兼容性调整与安全边界

针对 Antigravity 桌面版与 IDE（含 `v2.40+` / `v2.42.0+`）的本地兼容性调整（`src-tauri/src/core/eligibility/`）遵循**可逆备份、单次解析、失败封闭（fail-closed）与最小改动**原则，不涉及服务端授权或账号权益修改：

- **多架构二进制签名与 `v2.42+` 栈帧适配**：
  保留正则 `(?s-u)` 与可执行节边界校验，在既有 x64 (`disp8`) 与 ARM64 签名之外，新增 `v2.42.0+` 扩容栈帧的 `mov rdx, [rsp+disp32]` 门控签名，以及 `agy` CLI 多门控签名（含 `handleAuthResult`）。
- **Go `.gopclntab` 自适应 `free-tier` 绕过（含 Go 1.26+）**：
  - 在 `pcHeader.textStart == 0` 的新式 Go 二进制中，扫描 `.data` / `.noptrdata` / `.data.rel.ro` 等段定位 `runtime.firstmoduledata.text` 以恢复真实代码偏移。
  - 兼容 1.5.28+ `authclient.checkFreeTierEligibility` 的 `selected-tier` 收敛门回退（x64 `je rel32` 与 ARM64 `cbz`），命中不唯一时严格 fail-closed 拒绝修改。
- **嵌入式插件环回代理放行跳板（`v2.42+`）**：
  对 `amd64` 目标中存在 `sandbox/proxy.safeDialControl` 的二进制，按附加、可降级策略插入 28 字节 x86-64 跳板，放行 `::ffff:127.0.0.1`（任意本地代理端口），其余地址仍链回原始 `isBlockedIP`。代码洞搜索严格限定在目标 `.text` 可执行段且位于 `+0x200` 扩展扫描窗口之后；探测与写入路径统一校验代码洞及 `rel32` 可达性，且复验时校验尾跳目标范围。
- **单次 `.gopclntab` 解析复用**：
  `language_server` 探测与写入通过合并后缀集合（`LANGUAGE_SERVER_FUNC_SUFFIXES`）仅执行一次 `.gopclntab` 扫描并在 `free-tier` 与 `plugin_proxy` 之间复用切片，降低大体积二进制（100–200 MB）的扫描开销。
- **PE 校验和修复与非 EOF 数据保护**：
  修改 Windows PE 文件后，清除 `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`0x0080`) 与失效的 `DataDirectory[4]` 证书表目录项；仅当 Authenticode 证书表位于 EOF 且处于所有 section 之后时截断剥离（保留非 EOF overlay），最后重算标准 PE32/PE32+ CheckSum。
- **目标发现与 wrapper 消歧**：
  - Linux `antigravity-app` 发现候选列表已前置 `"antigravity-app"`。
  - 当安装目录同时存在编译态 `language_server` wrapper 与同目录 `.bin` / `.bin.exe` 本体时，仅在 `.bin` / `.bin.exe` 通过可执行文件魔数校验时跳过 wrapper；同时继续过滤损坏的 `.bin`、`*.bin.corrupt.*` 及多余 `.bin.` 前缀的异常副产物，并支持大小写不敏感 `.exe` 匹配。
- **`app.asar` 等长替换与平台重签名**：
  - 对 `app.asar` 严格坚持等长字节替换，不改变 header JSON 哈希，因此无需额外同步 `ElectronAsarIntegrity`。
  - 所有修改前保留 `.larbak` 原文件备份并支持一键还原；macOS `.app` bundle 在需要时先执行 `codesign --verify --deep --strict`，仅在失效时清除 quarantine 并以 `--force --sign - --preserve-metadata=entitlements` 重签（不盲目 `--deep`），重签失败或复验异常时输出 stderr 日志。
- **默认不引入的副作用**：
  不注入 `business_licensed_enterprise` / `is_google_internal` 等企业默认参数，不注入第三方应用内面板，也不锁定应用自动更新。
