# 上游 Release 跟随更新提示词

> **使用说明**
> - 本文档按应用模块分隔整理各上游项目的 **GitHub Releases** 跟踪提示词（不跟随 `main/master` 提交）。
> - 每次同步完成后，将对应条目中的基准 Tag 更新为本次同步到的 `<新Tag>`。
> - 记录日期：`2026-12-06`

---

## 1. 通用核心（代理注入、进程控制与网络诊断）

### `Local-Route-Launcher`（`oliver804/Local-Route-Launcher`）
- **仓库地址**：https://github.com/oliver804/Local-Route-Launcher
- **当前基准 Release**：`v1.5.2`（发布于 `2026-12-07`，已于 `2026-12-18` 核验推进；注：`v1.5.0`–`v1.5.2` 仅涉及 SSH/GOST 远程代理部署、macOS 主窗口启动恢复及目标应用更新徽标缓存，核心代理注入、隧道探测与路径脱敏无变更，无需同步代码）
- **本仓库关联文件**：`src-tauri/src/core/proxy.rs`、`src-tauri/src/core/controller.rs`、`src-tauri/src/core/diagnostics.rs`

```text
检查 Local-Route-Launcher 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/oliver804/Local-Route-Launcher 从 v1.5.2 到 <新Tag> 的 Release 变更（重点看 Release Notes、Chromium 代理参数注入、无鉴权隧道探测、进程树 TCP 快照与路径脱敏策略），将相关修复和更新同步到本项目的核心代理与诊断模块（src-tauri/src/core/proxy.rs、controller.rs、diagnostics.rs），并运行前后端测试验证。
```

---

## 2. Antigravity（桌面版 / IDE）

### 2.1 多账号与配额：`agy-switch`（`anglee0323/agy-switch`）
- **仓库地址**：https://github.com/anglee0323/agy-switch
- **当前基准 Release**：`v4.10.20`（发布于 `2026-11-30`，已于 `2026-12-16` 同步；注：OAuth PKCE / 回调 URL 校验与错误脱敏、Gemini 4 Neon 已对齐，本项目未启用后台自动刷额机制）
- **本仓库关联文件**：`src-tauri/src/accounts/antigravity.rs`、`src-tauri/src/accounts/oauth.rs`、`src/antigravityQuota.ts`、`src/components/AntigravityQuotaPanel.vue`

```text
检查 agy-switch 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/anglee0323/agy-switch 从 v4.10.20 到 <新Tag> 的 Release 变更（重点看 Release Notes、Google OAuth token 刷新逻辑、Windows Credential Manager 与 CLI token 同步、Cloud Code fetchAvailableModels 配额解析），将相关修复和更新同步到本项目的 Antigravity 账号与配额模块（src-tauri/src/accounts/antigravity.rs、oauth.rs、src/antigravityQuota.ts、src/components/AntigravityQuotaPanel.vue），并运行前后端测试验证。
```

### 2.2 地区限制与运行时稳定性 Patch：`antigravity-cleaner`（`dalroot/antigravity-cleaner`）
- **仓库地址**：https://github.com/dalroot/antigravity-cleaner
- **当前基准 Release**：`v5.7.1`（发布于 `2026-12-21`，已于 `2026-12-23` 同步；注：已同步 `v2.42.0+` `hasValidAuth` `disp32` 签名、Go 1.26+ `runtime.firstmoduledata` (`textStart == 0`) 解析、1.5.28+ `selected-tier` 收敛门回退、`FORCE_INTEGRITY` 清除与 EOF Authenticode 证书剥离（保留非 EOF overlay）、`sandbox/proxy.safeDialControl` 环回代理放行跳板（单次 `.gopclntab` 解析复用、代码洞严格限定在 `.text` 且位于 `+0x200` 扩展扫描窗口之后、探测/写入一致降级并校验尾跳目标）、编译态 wrapper 跳过（含 `.bin`/`.bin.exe` 魔数校验与多余 `.bin.` 副产物拦截）、Linux `antigravity-app` 发现及 macOS bundle 验签优先/保留 entitlements 与失败日志；跳过应用内 `● Cleaner` 面板/多账号注入、SSD 缓解、Remote SSH ASAR、网站/更新器/VT 控制台与 `business_licensed_enterprise` 默认参数（本仓库本未注入）；`app.asar` 仍坚持等长替换故无需 `SyncAsarIntegrity`）
- **本仓库关联文件**：`src-tauri/src/core/eligibility/`、`src-tauri/src/commands.rs`、`src/App.vue`、`scripts/check_eligibility_patch.py`、`THIRD_PARTY_NOTICES.md`

```text
检查 antigravity-cleaner 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/dalroot/antigravity-cleaner 从 v5.7.1 到 <新Tag> 的 Release 变更（重点看 Release Notes、CHANGELOG.md、pkg/patcher/ 以及 docs/rea_matrix/），将相关签名、路径发现与补丁修复同步到本项目的 Antigravity patch 模块（src-tauri/src/core/eligibility/、src-tauri/src/commands.rs、src/App.vue、scripts/check_eligibility_patch.py 及 THIRD_PARTY_NOTICES.md；注意保留 (?s-u) 与可执行段安全校验、app.asar 等长替换原则，默认不要引入锁死自动更新的副作用逻辑），并运行前后端及签名脚本测试验证。
```

### 2.3 双目标发现与进程识别：`EasyAntigravity`（`DSDS-CMHL/EasyAntigravity`）
- **仓库地址**：https://github.com/DSDS-CMHL/EasyAntigravity
- **当前基准 Release**：`v4.0.7-lite`（发布于 `2026-11-29`，对应本仓库 `presets.rs` / `controller.rs` 最近更新 `2026-11-30`；`2026-12-16` 检查时仍为最新稳定 Release）
- **本仓库关联文件**：`src-tauri/src/core/presets.rs`、`src-tauri/src/core/controller.rs`、`src-tauri/src/platforms/windows.rs`、`src-tauri/src/platforms/macos.rs`、`src-tauri/src/platforms/linux.rs`

```text
检查 EasyAntigravity 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/DSDS-CMHL/EasyAntigravity 从 v4.0.7-lite 到 <新Tag> 的 Release 变更（重点看 Release Notes、Antigravity Desktop 与 IDE 的安装发现/注册表消歧、language_server 子进程识别与本地代理探测逻辑），将相关修复和更新同步到本项目的对应模块（src-tauri/src/core/presets.rs、controller.rs、platforms/windows.rs、macos.rs、linux.rs），并运行前后端测试验证。
```

---

## 3. Claude（Claude APP）

### 3.1 账号切换与配额：`claude-account-switcher`（`SnlperStripes/claude-account-switcher`）
- **仓库地址**：https://github.com/SnlperStripes/claude-account-switcher
- **当前基准 Release**：`v0.7.1`（发布于 `2026-12-09`，已于 `2026-12-18` 同步；注：已同步 `/api/oauth/usage` 空 `utilization` 跳过与数字型 `resets_at` 解析、`config.json.journal` 结算与 UTF-8 BOM 剥离、切换原子写与快照回滚、未知 `oauth:tokenCache*` 键前置拦截，以及 `tokenCacheV2` 过期与已退出登录/401 区分；跳过桌面通知、Scoop/winget、自动切换冷却、CLI `-status` 锁与 WSL 命名互斥锁单实例；macOS Bundle ID 识别与温和退出 `#92`/`#93` 暂缓）
- **本仓库关联文件**：`src-tauri/src/accounts/claude.rs`、`src-tauri/src/accounts/crypto.rs`、`src-tauri/src/accounts/mod.rs`

```text
检查 claude-account-switcher 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/SnlperStripes/claude-account-switcher 从 v0.7.1 到 <新Tag> 的 Release 变更（重点看 Release Notes、Claude Desktop 多账号隔离、DPAPI + AES-256-GCM tokenCacheV2 加解密、Network Cookies 备份还原及 /api/oauth/usage 用量查询），将相关修复和更新同步到本项目的 Claude 账号模块（src-tauri/src/accounts/claude.rs、crypto.rs、mod.rs），并运行前后端测试验证。
```

### 3.2 Windows 多渠道发现与单实例启动：`claude-desktop-windows-proxy-launcher`（`king-sheol/claude-desktop-windows-proxy-launcher`）
- **仓库地址**：https://github.com/king-sheol/claude-desktop-windows-proxy-launcher
- **当前基准 Release**：`v0.1.0`（发布于 `2026-06-17`，`2026-12-18` 检查时仍为唯一 Release）
- **本仓库关联文件**：`src-tauri/src/platforms/windows.rs`、`src-tauri/src/core/controller.rs`

```text
检查 claude-desktop-windows-proxy-launcher 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/king-sheol/claude-desktop-windows-proxy-launcher 从 v0.1.0 到 <新Tag> 的 Release 变更（重点看 Release Notes、MSIX/AppX/Squirrel/注册表多渠道 Claude.exe 发现、工作目录对齐、单实例重启与启动参数处理），将相关修复和更新同步到本项目的 Windows 发现与进程控制模块（src-tauri/src/platforms/windows.rs、src-tauri/src/core/controller.rs），并运行前后端测试验证。
```

---

## 4. ChatGPT（ChatGPT APP / Codex）

### `codex-account-switcher`（`liuzhao1225/codex-account-switcher`）
- **仓库地址**：https://github.com/liuzhao1225/codex-account-switcher
- **当前基准 Release**：`v0.2.5`（发布于 `2026-12-09`，已于 `2026-12-16` 同步；注：已同步共享无 Cookie/禁重定向 HTTP 连接池、1 MiB 凭据与响应流式体积上限、Windows `ERROR_SHARING_VIOLATION` 文件替换与删除重试；`v0.2.5` 其余变更为 macOS Universal DMG 打包与官网更新）
- **本仓库关联文件**：`src-tauri/src/accounts/chatgpt.rs`、`src-tauri/src/accounts/oauth.rs`、`src/chatgptQuota.ts`、`src/components/ChatgptQuotaPanel.vue`

```text
检查 codex-account-switcher 是否发布了新版本 <新Tag>，若有，请对比 https://github.com/liuzhao1225/codex-account-switcher 从 v0.2.5 到 <新Tag> 的 Release 变更（重点看 Release Notes、Sources/SwitcherCore 和 windows/CodexAccountSwitcher.Core），将相关修复和更新同步到本项目的 ChatGPT 模块（src-tauri/src/accounts/chatgpt.rs、oauth.rs、src/chatgptQuota.ts、src/components/ChatgptQuotaPanel.vue），并运行前后端测试验证。
```

---

## 5. Factory（Factory 桌面版 / Droid CLI）

### `droid-switcher`（`shariqriazz/droid-switcher`）
- **仓库地址**：https://github.com/shariqriazz/droid-switcher
- **当前基准**：该仓库目前暂未发布任何 GitHub Release / Tag（`main` 最新提交为 `d25a27b`，日期 `2026-09-14`；本仓库 `factory.rs` 最近更新 `2026-11-22`）。后续优先跟随其正式 Releases；一旦发布首个 Release，再将基准替换为对应 Tag。
- **本仓库关联文件**：`src-tauri/src/accounts/factory.rs`、`src-tauri/src/accounts/mod.rs`、`src-tauri/src/core/presets.rs`、`src-tauri/src/platforms/windows.rs`

```text
检查 droid-switcher 是否发布了新版本 <新Tag>（或自 2026-11-22 / 基线 d25a27b 之后是否开始发布正式 Release），若有，请对比 https://github.com/shariqriazz/droid-switcher 到 <新Tag> 的 Release 变更（重点看 Release Notes、docs/interactive-cli-and-quota.md 以及 internal/switcher/ 下的 auth.go、factory_limits.go、quota.go、keyring.go、sessions.go、droid.go、paths.go），将相关认证存储（含 keyring-v2 / macOS Keychain）、速率限制窗口与额度解析修复同步到本项目的 Factory 模块（src-tauri/src/accounts/factory.rs、mod.rs、platforms/windows.rs），若首次引入该仓库实现同步更新 THIRD_PARTY_NOTICES.md，并运行前后端测试验证。
```

---

## 6. Gemini（无独立第三方上游）

- `Gemini`（`src-tauri/src/accounts/gemini.rs`）在 `THIRD_PARTY_NOTICES.md` 中没有对应的第三方上游仓库，后续直接依据官方客户端与接口变化维护即可。
