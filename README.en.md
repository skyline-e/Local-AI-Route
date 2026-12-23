<h1 align="center">Local-AI-Route</h1>

<p align="center">
  <a href="README.md">简体中文</a> · <b>English</b>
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

**Local-AI-Route** is a lightweight, zero-global-TUN, process-scoped proxy launcher and multi-account management tool designed for desktop AI applications. It natively supports:

- 🤖 **ChatGPT** (compatible with Windows Store/standalone, macOS App Bundles, and Linux desktop clients)
- 🧠 **Claude** (compatible with Windows MSIX/Squirrel, macOS App Bundles, and Linux desktop clients)
- ✨ **Gemini Desktop** (compatible with Windows Squirrel, macOS App Bundles, and Linux desktop clients)
- 🌌 **Antigravity Desktop** (supports a reversible local compatibility adjustment, with the original files kept for restore)
- ⚡ **Antigravity IDE** (strict app disambiguation, dedicated LSP proxy inheritance checks, and the same reversible local compatibility adjustment)
- 🏭 **Factory Desktop** (compatible with Windows installer/Squirrel/CLI `droid`, macOS App Bundles, and Linux desktop/binary)
- 🧩 **Custom Extensible**: One-click addition of any Chromium / Electron-based desktop AI app (e.g. Cursor, Windsurf)

> [!NOTE]
> - This tool does not provide any proxy servers or network services. It merely injects your running local proxy (e.g. Clash / Mihomo / FlClash / v2rayN) into compatible desktop AI applications via process arguments and environment variables.
> - **Cross-Platform Support**: Natively adapted for Windows, macOS (Apple Silicon & Intel), and major Linux distributions with process-level proxy injection, signal management, 4D connection diagnostics, and desktop shortcut generation.

<p align="center">
  <img src="docs/image.png" alt="Local-AI-Route Preview" width="850" />
</p>

---

## Key Features

- 🎯 **Zero-Global-TUN / No System Proxy Tampering**: Pure process-level network isolation. Routes only designated AI apps through the proxy, leaving internal VPNs, LAN resources, and regular software untouched.
- 🤖 **Deep Native Adaptation**: Out-of-the-box support for ChatGPT, Claude, Gemini Desktop, Antigravity Desktop, Antigravity IDE, and Factory Desktop, with one-click custom addition for any Chromium / Electron apps (e.g. Cursor, Windsurf).
- 🔄 **Smart State Sensing & Safe Restart**: Real-time detection of running state, direct conflicts, and proxy port drift; sends graceful close signals first to safeguard workspace data.
- 🩺 **Four-Dimensional Diagnostics Engine**: Comprehensive diagnostics spanning upstream tunnel reachability, main CLI arguments, LSP child process env inheritance, and kernel-level TCP snapshots with one-click privacy redaction.
- 👥 **Multi-Account Switching & Live Quota Monitoring**: Native support for Antigravity, ChatGPT, Claude Desktop, and Factory Desktop, featuring atomic credential switching, safe process relaunch, AES-256-GCM / DPAPI credential decryption, session token expiration, and real-time 5-hour/7-day/30-day quota windows with reset countdowns.
- 🔓 **Antigravity local compatibility adjustment**: Desktop and IDE can clear a local availability notice caused by some installation environments (including Antigravity `v2.40+` / `v2.42+`, Go 1.26+, and an additive embedded-plugin loopback proxy allowance). Original `.larbak` files are kept automatically and can be restored in one step; repeat it if an app update brings the notice back. This does not change server authorization or account entitlements.
- 🚀 **Desktop Shortcuts & Lightweight Tray**: Generate standalone desktop shortcuts with original icons, minimize to tray on close, and idle in the background with only ~20MB RAM usage.
- 📦 **Portable & Modern Bilingual UI**: Auto-detects portable `data/` directory and standard installation modes, with instant English / Simplified Chinese switching and Dark / Light theme support.

---

## Why Not TUN Mode or System Proxy? (Comparison & Advantages)

Many developers wonder: *"Since proxy clients like Clash, Mihomo, and v2rayN already provide 'System Proxy' and 'TUN Virtual Interface Mode', why do we need Local-AI-Route?"*

In real-world development and enterprise office environments, TUN mode is not a silver bullet, and system proxies have severe blind spots regarding subprocess propagation. Below is an in-depth architectural and practical comparison:

| Evaluation Dimension | System Proxy | TUN Mode (Virtual NIC) | Local-AI-Route (Process-Level Injection) |
| :--- | :--- | :--- | :--- |
| **Interception Layer** | Application layer (System Registry/WinINet) | Network layer (L3 IP routing table interception) | **Process-level application layer injection (CLI + Env)** |
| **Corporate VPN Compatibility** | Often overwritten or broken by enterprise VPNs | ❌ **Severe Conflicts** (Routing collisions, drops internal repos/OA, security flags) | ✅ **Flawless Coexistence (Zero Conflict)**, leaves system routing table untouched |
| **Privileges & Driver Footprint** | No driver needed, standard user rights | ⚠️ **Requires Administrator (UAC)** & Wintun kernel drivers | ✅ **Pure User-Space Execution**, zero kernel drivers, zero privilege escalation |
| **System Intrusiveness & Stability** | Improper client exit causes total network outages | Driver crashes or leaks risk Winsock corruption or routing blackholes | ✅ **Zero Intrusiveness**, never alters system network configurations |
| **Subprocess / LSP Inheritance** | ❌ **Poor** (Node/LSP extensions frequently ignore system proxy) | ✅ Good (handled comprehensively at L3) | ✅ **Deep Penetration** (injects `HTTP_PROXY` & `NODE_USE_ENV_PROXY`) |
| **UDP Bypasses & QUIC Leaks** | Cannot intercept UDP traffic | Relies on firewall / route rule matching | ✅ **Forced `--disable-quic` injection**, cutting off UDP bypass risks |
| **Rule Maintenance & Mental Overhead** | Very limited; basic bypass lists or PAC scripts only | ❌ **High Mental Overhead**: Requires writing or subscribing to extensive rule sets (GeoSite, Process-Name, CIDR); frequent AI endpoint updates require constant tracking, risking silent leaks and bans if rules lag behind | ✅ **Zero Rule Maintenance (Zero Config Rules)**: Traffic is bound to the proxy at the network stack level; 100% physically deterministic with no need to worry about newly added domains or CDNs |
| **Rule Drift & Accidental Leaks** | Missed rules fall back to direct | ⚠️ **High Risk**: AI endpoints change rapidly; leaked traffic connects directly, triggering bans | ✅ **Physical Determinism**: All target traffic is strictly bound to the configured proxy port |
| **Observability & Diagnostics** | Blackbox, hard to diagnose failures | Blackbox, requires Wireshark packet capture | ✅ **Native 4D Diagnostics**: Real-time kernel TCP snapshot verification with redacted export |
| **Impact on Daily Applications** | Domestic apps risk hijacked traffic or geo-bans | All traffic routes through proxy core; LAN/printers may break | ✅ **Surgically isolated to target AI apps**; Slack, WeChat, games, and LAN stay direct |

> [!TIP]
> **When should you choose Local-AI-Route?**
> 1. **Your work machine must stay connected to a corporate VPN** (e.g. GlobalProtect, Cisco AnyConnect, EasyConnect), where enabling TUN breaks intranet services or corporate routing;
> 2. **You are tired of maintaining complex routing rules and updating geo-databases**, seeking a foolproof "launch and 100% of this app's traffic routes through proxy" experience;
> 3. **You want local communication, games, and LAN NAS traffic untouched**, isolating proxy tunnels strictly to ChatGPT, Claude, Cursor, and other AI tools;
> 4. **You prefer not to install kernel drivers or deal with UAC administrator prompts**, wanting a clean, portable utility;
> 5. **Your AI client frequently spins or shows a blank screen**, and you need kernel-level TCP socket snapshots and tunnel probes to differentiate between network blockage and Cloudflare WAF challenges.

---

## Technical Architecture & Implementation

Local-AI-Route is built with **Tauri v2 + Rust** to deliver high-performance, low-overhead native execution without requiring virtual network interfaces (TUN/TAP). It achieves lightweight, secure, and pinpoint proxy routing via **process-level argument injection**, **environment variable penetration**, and **kernel-level network socket inspection**.

```mermaid
flowchart TD
    subgraph UI["Frontend Interface (Vue 3 + Tailwind CSS)"]
        Card["App Cards / Global Proxy Config"]
        DiagView["4D Diagnostics Panel"]
    end

    subgraph Core["Rust Core Engine (Tauri v2)"]
        Scanner["Multi-Channel App Discovery\n(MSIX / Squirrel / Plist / PATH)"]
        Injector["Process Launcher & Parameter Injector\n(--proxy-server / Env Penetration)"]
        Lifecycle["Process Lifecycle Manager\n(WM_CLOSE Graceful Exit / PID Tree Tracking)"]
        DiagEngine["4D Diagnostics Engine\n(Tunnel Probe / CLI Check / Subprocess Env / TCP Snapshot)"]
    end

    subgraph Target["Target Applications"]
        MainProc["Main Application Process\n(ChatGPT / Claude / Electron)"]
        LspProc["Core Subprocesses / Language Servers\n(language_server / Node Extension Host)"]
    end

    subgraph Net["Underlying Network & Local Proxy"]
        LocalProxy["Local Proxy Client\n(Clash / Mihomo / v2rayN etc.)"]
        KernelTCP["Kernel TCP Connection Table\n(Windows IP Helper / /proc/net)"]
    end

    Card -->|Launch App| Injector
    Scanner -->|Provide Binary Path| Injector
    Injector -->|Inject CLI Arguments| MainProc
    Injector -->|Inject Environment Variables| MainProc
    MainProc -->|Spawn Child & Inherit Env| LspProc
    MainProc & LspProc -->|Network Traffic| LocalProxy
    Lifecycle -->|Graceful Signal / Tree Reclamation| MainProc & LspProc
    DiagEngine -.->|HTTP/TLS Probe| LocalProxy
    DiagEngine -.->|Inspect CLI & Env| MainProc & LspProc
    DiagEngine -.->|Snapshot Active Connections| KernelTCP
    DiagEngine -->|Render Report| DiagView
```

### 1. Process-Level Network Isolation & Parameter Injection

Traditional global proxies or TUN virtual adapters intercept all host traffic indiscriminately, frequently causing corporate VPN conflicts, intranet routing breaks, unintended data meter billing, and UDP blocking. Local-AI-Route isolates traffic cleanly at the operating system level:

- **Chromium / Electron Network Stack Injection**:
  Command-line arguments (`--proxy-server=<protocol>://<ip>:<port>` and `--proxy-bypass-list=<rules>`) are injected directly into the target process during launch. Chromium's embedded network service (Blink/V8) routes all HTTP/HTTPS and WebSocket requests through the specified local proxy port.
- **Forced QUIC Disabling (`--disable-quic`)**:
  Desktop AI apps (such as ChatGPT and Claude) rely heavily on HTTP/2 streams and Server-Sent Events (SSE). Some local proxy clients suffer from packet loss or silent timeouts when handling QUIC (UDP-based HTTP/3) handshakes. Injecting `--disable-quic` forces the network stack to fall back to proven, robust TCP tunnels, eliminating indefinite loading spinners and blank screens.
- **Multi-Tier Environment Variable Penetration**:
  In AI developer environments like Antigravity or Cursor, model completions and LSP services run inside decoupled subprocesses (e.g., `language_server` written in Go, Node.js, or Python) rather than the Chromium web stack. The injector populates `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY` (both upper and lowercase), together with `NODE_USE_ENV_PROXY=1`, ensuring all descendant worker threads and sidecars inherit proxy configurations seamlessly.

### 2. Cross-Platform Multi-Channel Discovery & Disambiguation

To eliminate the need for users to manually hunt down executable paths, the engine provides automatic multi-channel discovery:

- **Windows Registry Deep Scanning & Self-Healing**:
  - **MSIX / Windows Store Penetration**: For ChatGPT (`OpenAI.ChatGPT`, `OpenAI.Codex`) and Claude installed via the Microsoft Store, default shortcuts point to Execution Aliases (`WindowsApps` reparse points), which fail to accept runtime proxy arguments or lose icons. The engine traverses `AppModel\Repository\Packages` in the registry to pinpoint the actual binary residing in the physical `WindowsApps` volume.
  - **Squirrel Dynamic Version Self-Healing**: Applications using Squirrel installers (like Claude Win32) place binaries inside version-named subdirectories (e.g. `%LOCALAPPDATA%\AnthropicClaude\app-0.x.x\Claude.exe`). The engine parses version increments dynamically, automatically retargeting the newest release after background auto-updates.
  - **Strict Disambiguation**: Antigravity Desktop and Antigravity IDE (a specialized VS Code fork) share similar naming conventions. The engine performs strict signature and registry key disambiguation to prevent mismatched launches.
- **macOS App Bundle Recursive Parsing**:
  Scans `/Applications` and `~/Applications`, reading `CFBundleExecutable` from `.app/Contents/Info.plist`; integrates with Spotlight (`mdfind`) for sub-second app location.
- **Linux XDG Specification & PATH Traversal**:
  Parses `.desktop` entries across `/usr/share/applications`, `~/.local/share/applications`, and Flatpak/Snap directories, combined with sequential system `PATH` and FHS directory checks.

### 3. Staged Safe Shutdown & Process Tree Topology Reclamation

Switching proxy ports or toggling between "Proxied" and "Direct" modes requires a full process restart to apply new parameters. To prevent data corruption or orphaned instances, the engine employs a staged lifecycle controller:

- **Graceful Close Priority**:
  - On Windows, the engine iterates root and visible windows via Win32 `EnumWindows` and posts `WM_CLOSE` messages; on Unix platforms, it dispatches `SIGTERM`.
  - This allows applications to execute built-in lifecycle hooks (saving unsaved files, disconnecting active sessions, persisting drafts).
- **Process Tree Topology Tracking (PID Tree DAG)**:
  Modern Electron apps spawn extensive process trees (Renderer, GPU, Utility, Crashpad, Extension Hosts). Many minimize to the system tray on window close.
  The engine tracks the complete process DAG. If helper processes remain active or the user confirms a force restart, the entire process subtree is cleanly dismantled, preventing port conflicts and dual-instance deadlocks.
- **Four-State Runtime Machine**:
  Continuously inspects active system process tables and evaluates command-line arguments against configured proxies, classifying states into:
  `Stopped`, `RunningDirect`, `RunningProxied`, and `RestartNeeded`.

### 4. Four-Dimensional Diagnostics Engine

When connection issues occur, conventional tools report vague "connection failed" errors. Local-AI-Route's 4D engine pinpoints the root cause:

1. **Dimension 1: Upstream Tunnel Probe**:
   Dispatches a lightweight HTTP/TLS handshake through the configured proxy to target services (`chatgpt.com` or Google probes). **Crucial capability**: Differentiates between "proxy unreachable / upstream timeout" and "HTTP 403 Forbidden". An HTTP 403 proves that the local-to-remote TCP/TLS tunnel is fully established and functional, isolating the issue to WAF credentials rather than network routing.
2. **Dimension 2: Main Process CLI Args Check**:
   Fetches active process command lines in real time to verify that `--proxy-server` and `--disable-quic` flags are active and match the currently configured port.
3. **Dimension 3: LSP Subprocess Env Verification**:
   Inspects the memory environment space of critical language servers and sidecars (e.g. Antigravity's `language_server`) to guarantee that `HTTPS_PROXY` is successfully inherited.
4. **Dimension 4: Kernel-Level Active TCP Snapshot**:
   - Queries the system connection table (via Win32 `GetExtendedTcpTable` / `MIB_TCPTABLE_OWNER_PID` on Windows, and socket metrics on Unix).
   - Filters all connections owned by the application's process tree, highlighting active `ESTABLISHED` sockets directed to the local proxy port (e.g. `:7890`), providing definitive physical proof of routed traffic.
- **Privacy Redaction**:
  All exported diagnostic reports automatically regex-redact local user home directories (masking them as `%USERPROFILE%`), ensuring safety when sharing diagnostic logs publicly.

### 5. Multi-Account Switching, Credential Decryption & Live Quota System

To cater to heavy AI developers juggling multiple subscriptions and avoiding rate limits, Local-AI-Route natively integrates secure process-level account switching and live quota inspection:

- **Antigravity Credentials & Google Cloud Code Quotas**:
  - **Bidirectional Token Sync**: Interfaces with the Windows Credential Manager (`gemini:antigravity` generic credential) via Win32 Credential APIs (`CredReadW`/`CredWriteW`), while updating CLI token cache (`~/.gemini/antigravity-cli/antigravity-oauth-token`).
  - **Automatic Token Refresh & Live Models Quota**: Integrates Google OAuth 2.0 refresh flow (`oauth2.googleapis.com/token`) and queries Google Cloud Code internal quota endpoints (`fetchAvailableModels` & `loadCodeAssist`), providing real-time percentage meters and reset countdowns for models like `gemini-2.5-pro` and `gemini-2.5-flash`.
- **ChatGPT / Codex Atomic Switching & JWT Claim Decoding**:
  - **Atomic Safe Switching**: Swaps `~/.codex/auth.json` (or `CODEX_HOME`) through atomic tempfiles to prevent profile corruption.
  - **Offline JWT Identity Extraction**: Locally decodes the `id_token` JWT to instantly extract account email, plan tier (`chatgpt_plan_type`: Free / Plus / Pro / Team), and subscription expiration date without extra network roundtrips.
  - **Rate Limit Window Tracking**: Direct querying of `chatgpt.com/backend-api/wham/usage` to track 5-hour message windows and 7-day usage limits.
- **Claude Desktop Chromium v10 Credential Decryption & Session Management**:
  - **DPAPI + AES-256-GCM Decryption**: Claude Desktop stores OAuth tokens in Chromium's encrypted v10 format in `%APPDATA%\Claude\config.json` (`oauth:tokenCacheV2`). The engine extracts the master key from `Local State` using Windows DPAPI (`CryptUnprotectData`), then decrypts the ciphertext via AES-256-GCM.
  - **Anthropic OAuth Quota & Reset Timers**: Connects to `api.anthropic.com/api/oauth/usage` (with header `anthropic-beta: oauth-2025-04-20`) to display the live 5-hour rate limit utilization and second-precise countdown timers.
  - **Session Persistence & Clean Login Reset**: Completely backs up and restores the `Network/Cookies` database alongside profile switches, and provides a "Prepare Clean Login" action to archive the current session and facilitate adding new accounts.
- **Factory Desktop AES-256-GCM Credential Management & Rolling Quota Monitoring**:
  - **Atomic Safe Switching**: Swaps `~/.factory` credentials (`auth.v2.file`, `auth.v2.key`, `auth.encrypted`) securely with AES-256-GCM encryption/decryption, while keeping the Windows Credential Manager (`Factory CLI/auth-encryption-key`) in sync.
  - **Offline JWT Identity & Expiration**: Decodes the WorkOS/Factory OAuth access token locally without network roundtrips to extract the user's email, subject ID, plan tier (Pro / Plus / Max / Team / Enterprise), and exact session token expiration countdown.
  - **Three-Tier Rolling Rate Limit Windows**: Built-in awareness of Factory's 5-hour rolling rate limits, 7-day limits (with automatic fallback to the free Droid Core open-weight model pool), and 30-day billing periods, with live querying support via the Factory Analytics API.
  - **Clean Session Reset**: Provides a "Reset Factory Session" feature to cleanly reset the active client for new account logins, followed by one-click importing.
- **Switching Lifecycle Protection**:
  Before switching profiles, the engine verifies if the target app is running, initiates a graceful exit, atomically updates credentials and cookie stores, and relaunches the application with proxy flags intact.

### 6. Antigravity Local Compatibility Adjustment & Safety Boundaries

The reversible compatibility module (`src-tauri/src/core/eligibility/`) for Antigravity Desktop and IDE (including `v2.40+` / `v2.42.0+`) follows **backup-first, single-pass, fail-closed, minimal-change** principles without altering server authorization or account entitlements:

- **Multi-Arch Signatures & `v2.42+` Stack Frame**: Keeps `(?s-u)` regex flags and executable-section bounds; adds the `v2.42.0+` `mov rdx, [rsp+disp32]` gate alongside existing x64 (`disp8`), ARM64, and `agy` CLI multi-gate signatures (including `handleAuthResult`).
- **Adaptive Go `.gopclntab` `free-tier` Bypass (incl. Go 1.26+)**: Resolves `runtime.firstmoduledata.text` from data sections when `pcHeader.textStart == 0`, and falls back to the 1.5.28+ `selected-tier` convergence gate (`je rel32` on x64 / `cbz` on ARM64), failing closed on ambiguous matches.
- **Embedded-Plugin Loopback Proxy Trampoline (`v2.42+`)**: Adds an optional, fail-closed 28-byte x86-64 trampoline for `sandbox/proxy.safeDialControl` allowing `::ffff:127.0.0.1` on any local proxy port while chaining all other addresses to `isBlockedIP`. Code-cave search is strictly bounded inside `.text` past the `+0x200` extended scan window, and inspect/patch share identical cave, `rel32`, and tail-jump verification.
- **Single-Pass `.gopclntab` Reuse & PE Fixup**: Scans `.gopclntab` once with combined suffixes (`LANGUAGE_SERVER_FUNC_SUFFIXES`) across `free-tier` and `plugin_proxy` passes. On Windows PE images, clears `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (`0x0080`) and `DataDirectory[4]`, strips invalidated EOF Authenticode cert tables only (preserving non-EOF overlays), and recalculates PE32/PE32+ CheckSum.
- **Discovery, `app.asar` & macOS Re-Signing**: Prioritizes `antigravity-app` on Linux; skips compiled `language_server` wrappers only when their sibling `.bin` / `.bin.exe` passes executable-magic validation (ignoring corrupt `.bin` and extra `.bin.*` sidecars, with case-insensitive `.exe` handling). Keeps exact-length replacement in `app.asar` (no `ElectronAsarIntegrity` header hash change), saves `.larbak` backups for one-step restore, and uses verify-first ad-hoc bundle re-signing (`--preserve-metadata=entitlements`, no blind `--deep`) with stderr logging on macOS.
- **Intentionally Omitted Side Effects**: Does not inject `business_licensed_enterprise` / `is_google_internal`, third-party in-app panels, or auto-update locks.

---

## Quick Start

### Option 1: Download from Releases (Ready-to-Use)

Grab the appropriate package for your system from [GitHub Releases](../../releases):
- 💻 **Windows**: Download and extract the portable ZIP `Local-AI-Route-<version>-windows-x64-portable.zip` or install via `Local-AI-Route_<version>_x64-setup.exe`.
- 🍎 **macOS**: Download `Local-AI-Route_<version>_universal.dmg` (Universal binary with native Apple Silicon M-series & Intel support) and drag to Applications.
  - Open-source releases without a paid Developer ID certificate are ad-hoc signed with `Identifier=io.localairoute.launcher`, so TCC grants such as **Privacy & Security → App Management** persist across restarts within the same version. If upgrading from v0.3.5 or earlier and a permission toggle resets, remove the stale entry via `–` (or run `tccutil reset SystemPolicyAppBundles io.localairoute.launcher`) once before re-enabling it.
  - Google's native macOS `Gemini.app` (`com.google.GeminiMacOS`) uses `URLSession`/`CFNetwork` and ignores `--proxy-server`, Chromium `Preferences`, and `HTTP_PROXY` environment variables; enable TUN/Enhanced mode or macOS System Proxy in your proxy client to route it (Electron/Chromium-based Gemini desktop apps still receive process-scoped proxy injection).
- 🐧 **Linux**: Download the `.deb` package (`sudo dpkg -i ...`) or standalone `.AppImage` (`chmod +x` and run directly).

Usage:
1. Ensure your local proxy client (Clash, Mihomo, FlClash, v2rayN, etc.) is active.
2. Launch `Local-AI-Route` and click **"Scan Local Ports"** to detect your local proxy port (or configure manually and click **"Save Config"**).
3. Click **"Launch"** on the desired application card (or generate a **"Desktop Shortcut"** to start the app with proxy directly from your desktop).

### Option 2: Build from Source (Rust & Node.js)

#### Prerequisites
- **Rust Toolchain**: `stable`
- **Node.js**: v18+ & **pnpm**: v9+
- **Linux Build Dependencies (Ubuntu/Debian)**:
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf libxdo-dev libfuse2
  ```

#### Commands
```bash
# 1. Install frontend dependencies
pnpm install

# 2. Start dev mode (Hot-reload UI + Rust backend)
pnpm tauri dev

# 3. Build production package
# Windows: build standalone portable release package
.\scripts\build_windows.ps1

# macOS / Linux: build native packages (.dmg / .app / .deb / .AppImage)
pnpm tauri build
```

---

## Acknowledgements & License

- **Upstream Inspiration**: Architectural concepts, multi-channel discovery mechanisms, compatibility adjustments, and multi-account switching models are inspired by [oliver804/Local-Route-Launcher](https://github.com/oliver804/Local-Route-Launcher), [DSDS-CMHL/EasyAntigravity](https://github.com/DSDS-CMHL/EasyAntigravity), [king-sheol/claude-desktop-windows-proxy-launcher](https://github.com/king-sheol/claude-desktop-windows-proxy-launcher), [anglee0323/agy-switch](https://github.com/anglee0323/agy-switch), [liuzhao1225/codex-account-switcher](https://github.com/liuzhao1225/codex-account-switcher), [SnlperStripes/claude-account-switcher](https://github.com/SnlperStripes/claude-account-switcher), and [dalroot/antigravity-cleaner](https://github.com/dalroot/antigravity-cleaner). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.
- **Local Zero-Telemetry**: No tracking, no data collection.
- **License**: [MIT License](LICENSE)
