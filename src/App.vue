<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed, watch } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  AppSettings,
  AppRuntimeState,
  DiagReport,
  TargetAppSpec,
  RunStatus,
  AccountProfile,
  AccountQuota,
  AccountSwitchResult,
  ResetLoginResult,
  OAuthStartInfo,
  OAuthPollResponse,
  EligibilityStatus,
  UpdateCheckFrequency,
  UPDATE_FREQUENCY_OPTIONS,
  UpdateCheckResult,
  UpdateInstallResult,
  UpdateProgressEvent,
  UpdateSettings,
} from "./types";
import { t, currentLang, detectSystemLanguage } from "./i18n";
import {
  getAntigravityQuotaView,
  getAntigravityMiniPills,
  isAntigravityAccountNeedsReauth,
  type AntigravityMiniPill,
} from "./antigravityQuota";
import AntigravityQuotaPanel from "./components/AntigravityQuotaPanel.vue";
import {
  getChatgptQuotaView,
  getChatgptMiniPills,
  type ChatgptMiniPill,
  type ChatgptQuotaView,
} from "./chatgptQuota";
import ChatgptQuotaPanel from "./components/ChatgptQuotaPanel.vue";
import UpdateModal from "./components/UpdateModal.vue";
import {
  ShieldCheck,
  ShieldOff,
  Zap,
  Globe,
  Play,
  RotateCw,
  Square,
  OctagonX,
  Activity,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Plus,
  Check,
  Copy,
  Moon,
  Sun,
  Monitor,
  Search,
  X,
  AlertTriangle,
  AlertCircle,
  Info,
  Trash2,
  Network,
  Sliders,
  Folder,
  Cpu,
  Terminal,
  Users,
  UserCheck,
  RefreshCw,
  Clock,
  ArrowRightLeft,
  Key,
  PlusCircle,
  Calendar,
  LogOut,
  Pencil,
  Upload,
  Download,
  ArrowUpCircle,
} from "lucide-vue-next";

const settings = ref<AppSettings>({
  language: "zh-CN",
  theme: "system",
  autostart: false,
  proxy: {
    scheme: "http",
    host: "127.0.0.1",
    port: 7890,
    no_proxy: "localhost,127.0.0.1,::1,[::1],*.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
  },
  targets: {},
  custom_apps: [],
  update: {
    frequency: "daily",
    use_proxy: true,
    last_checked_at: null,
    skipped_version: null,
  },
});

const appVersion = ref<string>("0.3.4");
const updateCheckResult = ref<UpdateCheckResult | null>(null);
const isCheckingUpdate = ref<boolean>(false);
const updateCheckError = ref<string>("");
const updateModalOpen = ref<boolean>(false);
const isDownloadingUpdate = ref<boolean>(false);
const updateProgress = ref<UpdateProgressEvent | null>(null);
const updateDownloadError = ref<string>("");
const updateInstallMessage = ref<string>("");
let unlistenUpdateProgress: UnlistenFn | null = null;
let updateAutoCheckTimer: number | null = null;
let startupUpdateTimer: number | null = null;

const effectiveTargets = ref<TargetAppSpec[]>([]);
const defaultLaunchArgs = ref<Record<string, string>>({});
const launchArgsDraft = ref<string>("");
let pendingLaunchArgsSave: Promise<void> | null = null;
const appStatuses = ref<Record<string, AppRuntimeState>>({});
const launchingIds = ref<Record<string, boolean>>({});
const stoppingIds = ref<Record<string, "stop" | "force" | undefined>>({});
const showNoProxy = ref(false);
const scannedPorts = ref<number[]>([]);
const isScanning = ref(false);
const showPortDropdown = ref(false);
const saveSuccess = ref(false);

// Active navigation item: 'global-proxy' or target app ID
const activeNavId = ref<string>("global-proxy");

const allTargets = computed<TargetAppSpec[]>(() => effectiveTargets.value);

const currentTarget = computed<TargetAppSpec | undefined>(() => {
  return allTargets.value.find((t) => t.id === activeNavId.value);
});

const currentTargetStatus = computed<AppRuntimeState | undefined>(() => {
  const id = currentTarget.value?.id;
  return id ? appStatuses.value[id] : undefined;
});

const isCurrentTargetRunning = computed<boolean>(() => {
  const status = currentTargetStatus.value?.status;
  return Boolean(status && status !== "stopped");
});

const isLaunchArgsCustom = computed<boolean>(() => {
  return currentTarget.value?.launch_args !== null && currentTarget.value?.launch_args !== undefined;
});

const currentEffectiveLaunchArgs = computed<string>(() => {
  const target = currentTarget.value;
  if (!target) return "";
  if (target.launch_args !== null && target.launch_args !== undefined) {
    return target.launch_args;
  }
  return defaultLaunchArgs.value[target.id] ?? "";
});

const hasLaunchArgsDraftChanges = computed<boolean>(() => {
  return launchArgsDraft.value.trim() !== currentEffectiveLaunchArgs.value.trim();
});

function hasUnclosedQuotes(raw: string): boolean {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        let slashes = 1;
        while (i + 1 < raw.length && raw[i + 1] === "\\") {
          i++;
          slashes++;
        }
        if (i + 1 < raw.length && raw[i + 1] === '"' && slashes % 2 === 1) {
          i++;
        }
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    }
  }
  return inSingle || inDouble;
}

const launchArgsHasUnclosedQuote = computed<boolean>(() => {
  return hasUnclosedQuotes(launchArgsDraft.value);
});

watch(
  () => [currentTarget.value?.id, currentEffectiveLaunchArgs.value],
  () => {
    launchArgsDraft.value = currentEffectiveLaunchArgs.value;
  },
  { immediate: true }
);

function selectNav(id: string) {
  activeNavId.value = id;
  try {
    localStorage.setItem("local_ai_route_last_tab", id);
  } catch {}
  if (["chatgpt", "claude", "antigravity-app", "antigravity-ide", "factory"].includes(id)) {
    loadAccountsForCurrent();
  }
}

// Toast Notification System
interface Toast {
  id: number;
  message: string;
  type: "success" | "error" | "warn" | "info";
}
const toasts = ref<Toast[]>([]);
let nextToastId = 1;

function showToast(message: string, type: "success" | "error" | "warn" | "info" = "info", duration = 3500) {
  const id = nextToastId++;
  toasts.value.push({ id, message, type });
  setTimeout(() => {
    toasts.value = toasts.value.filter((t) => t.id !== id);
  }, duration);
}

// Confirm Stop Modal
const confirmStopModal = ref<{
  open: boolean;
  target: TargetAppSpec | null;
  mode: "stop" | "force_stop" | "restart";
}>({
  open: false,
  target: null,
  mode: "stop",
});

// Confirm Remove Custom App Modal
const confirmRemoveModal = ref<{
  open: boolean;
  appId: string;
  appName: string;
  isRunning: boolean;
}>({
  open: false,
  appId: "",
  appName: "",
  isRunning: false,
});

// Diagnostics Modal
const activeDiagReport = ref<DiagReport | null>(null);
const isRunningDiag = ref(false);
const diagModalOpen = ref(false);

// Custom App Modal
const addModalOpen = ref(false);
const customAppForm = ref({
  id: "",
  name: "",
  name_en: "",
  exe_path: "",
  probe_url: "",
  launch_args: "",
  warn_unsaved: false,
});

let statusPollTimer: number | null = null;

function applyTheme(theme: "system" | "light" | "dark") {
  settings.value.theme = theme;
  if (theme === "dark") {
    document.documentElement.classList.add("dark");
  } else if (theme === "light") {
    document.documentElement.classList.remove("dark");
  } else {
    if (window.matchMedia("(prefers-color-scheme: dark)").matches) {
      document.documentElement.classList.add("dark");
    } else {
      document.documentElement.classList.remove("dark");
    }
  }
}

async function refreshTargets() {
  try {
    const [list, defaultsMap] = await Promise.all([
      invoke<TargetAppSpec[]>("get_effective_targets"),
      invoke<Record<string, string>>("get_default_launch_args"),
    ]);
    effectiveTargets.value = list;
    defaultLaunchArgs.value = defaultsMap;
    if (activeNavId.value !== "global-proxy" && !list.some((t) => t.id === activeNavId.value)) {
      if (list.length > 0) {
        selectNav(list[0].id);
      } else {
        selectNav("global-proxy");
      }
    }
  } catch (err) {
    console.error("Failed to load effective targets:", err);
  }
}

async function loadInitialData() {
  try {
    const [res, ver] = await Promise.all([
      invoke<AppSettings>("get_settings"),
      invoke<string>("get_app_version").catch(() => "0.3.4"),
    ]);
    appVersion.value = ver;
    if (!res.update) {
      res.update = {
        frequency: "daily",
        use_proxy: true,
        last_checked_at: null,
        skipped_version: null,
      };
    }
    settings.value = res;
    if (res.language === "en-US" || res.language === "zh-CN") {
      currentLang.value = res.language;
    } else {
      currentLang.value = detectSystemLanguage();
      settings.value.language = currentLang.value;
    }
    applyTheme(res.theme || "system");
    await refreshTargets();
    await refreshStatuses();

    // Restore last active navigation tab
    let savedTab: string | null = null;
    try {
      savedTab = localStorage.getItem("local_ai_route_last_tab");
    } catch {}
    if (savedTab && (savedTab === "global-proxy" || effectiveTargets.value.some((t) => t.id === savedTab))) {
      activeNavId.value = savedTab;
    } else if (effectiveTargets.value.length > 0) {
      activeNavId.value = effectiveTargets.value[0].id;
    } else {
      activeNavId.value = "global-proxy";
    }
  } catch (err) {
    showToast(`Failed to load settings: ${err}`, "error");
  }
}

async function refreshStatuses() {
  try {
    const list = await invoke<AppRuntimeState[]>("get_app_statuses");
    const map: Record<string, AppRuntimeState> = {};
    for (const item of list) {
      map[item.app_id] = item;
    }
    appStatuses.value = map;
  } catch (err) {
    console.error("Failed to refresh statuses:", err);
  }
}

async function saveCurrentSettings(): Promise<boolean> {
  try {
    settings.value.language = currentLang.value;
    await invoke("save_settings", { newSettings: settings.value });
    saveSuccess.value = true;
    setTimeout(() => {
      saveSuccess.value = false;
    }, 2500);
    await refreshTargets();
    await refreshStatuses();
    return true;
  } catch (err) {
    showToast(`Save error: ${err}`, "error");
    return false;
  }
}

async function handleScanPorts() {
  isScanning.value = true;
  try {
    const ports = await invoke<number[]>("scan_proxy_ports");
    scannedPorts.value = ports;
    showPortDropdown.value = true;
  } catch (err) {
    showToast(`Port scan error: ${err}`, "error");
  } finally {
    isScanning.value = false;
  }
}

function selectScannedPort(port: number) {
  settings.value.proxy.port = port;
  showPortDropdown.value = false;
}

async function toggleProxyMode(target: TargetAppSpec) {
  const nextVal = !target.proxy_enabled;
  if (target.builtin) {
    if (!settings.value.targets[target.id]) {
      settings.value.targets[target.id] = {
        exe_path: target.exe_path,
        proxy_enabled: nextVal,
        launch_args: target.launch_args ?? null,
      };
    } else {
      settings.value.targets[target.id].proxy_enabled = nextVal;
    }
  } else {
    target.proxy_enabled = nextVal;
    const custom = settings.value.custom_apps.find((a) => a.id === target.id);
    if (custom) {
      custom.proxy_enabled = nextVal;
    }
  }
  await saveCurrentSettings();
}

async function onTargetExeChange(target: TargetAppSpec) {
  if (target.builtin) {
    if (!settings.value.targets[target.id]) {
      settings.value.targets[target.id] = {
        exe_path: target.exe_path,
        proxy_enabled: target.proxy_enabled,
        launch_args: target.launch_args ?? null,
      };
    } else {
      settings.value.targets[target.id].exe_path = target.exe_path;
    }
  } else {
    const custom = settings.value.custom_apps.find((a) => a.id === target.id);
    if (custom) {
      custom.exe_path = target.exe_path;
    }
  }
  await saveCurrentSettings();
  if (["antigravity-app", "antigravity-ide"].includes(target.id) && activeNavId.value === target.id) {
    await loadEligibilityStatus();
  }
}

async function saveTargetLaunchArgs(target: TargetAppSpec) {
  const trimmedDraft = launchArgsDraft.value.trim();
  const trimmedDefault = (defaultLaunchArgs.value[target.id] ?? "").trim();
  const nextVal: string | null = trimmedDraft === trimmedDefault ? null : trimmedDraft;
  const prevVal: string | null = target.launch_args ?? null;

  if (nextVal === prevVal) {
    launchArgsDraft.value = currentEffectiveLaunchArgs.value;
    return;
  }

  const task = (async () => {
    if (target.builtin) {
      if (!settings.value.targets[target.id]) {
        settings.value.targets[target.id] = {
          exe_path: target.exe_path,
          proxy_enabled: target.proxy_enabled,
          launch_args: nextVal,
        };
      } else {
        settings.value.targets[target.id].launch_args = nextVal;
      }
    } else {
      const custom = settings.value.custom_apps.find((a) => a.id === target.id);
      if (custom) {
        custom.launch_args = nextVal;
      }
    }
    const ok = await saveCurrentSettings();
    if (!ok) return;
    if (nextVal !== null && hasUnclosedQuotes(nextVal)) {
      showToast(t("launch_args_unclosed_quote_warn"), "warn", 4000);
    } else {
      showToast(t("config_saved"), "success", 2000);
    }
  })();

  pendingLaunchArgsSave = task;
  try {
    await task;
  } finally {
    if (pendingLaunchArgsSave === task) {
      pendingLaunchArgsSave = null;
    }
  }
}

async function resetTargetLaunchArgs(target: TargetAppSpec) {
  if (target.launch_args === null || target.launch_args === undefined) return;
  const task = (async () => {
    if (target.builtin) {
      if (settings.value.targets[target.id]) {
        settings.value.targets[target.id].launch_args = null;
      }
    } else {
      const custom = settings.value.custom_apps.find((a) => a.id === target.id);
      if (custom) {
        custom.launch_args = null;
      }
    }
    const ok = await saveCurrentSettings();
    if (!ok) return;
    showToast(t("toast_launch_args_reset"), "success", 2000);
  })();

  pendingLaunchArgsSave = task;
  try {
    await task;
  } finally {
    if (pendingLaunchArgsSave === task) {
      pendingLaunchArgsSave = null;
    }
  }
}

async function handleAutoDetect(appId: string) {
  try {
    const detected = await invoke<string | null>("auto_detect_target", { appId });
    if (detected) {
      if (!settings.value.targets[appId]) {
        settings.value.targets[appId] = { exe_path: detected, proxy_enabled: true, launch_args: null };
      } else {
        settings.value.targets[appId].exe_path = detected;
      }
      await saveCurrentSettings();
      if (["antigravity-app", "antigravity-ide"].includes(appId) && activeNavId.value === appId) {
        await loadEligibilityStatus();
      }
      showToast(t("toast_auto_detect_success"), "success");
    } else {
      showToast(t("toast_auto_detect_failed"), "warn");
    }
  } catch (err) {
    showToast(`Auto-detect error: ${err}`, "error");
  }
}

function handleLaunch(target: TargetAppSpec) {
  if (launchingIds.value[target.id] || stoppingIds.value[target.id]) return;
  const status = appStatuses.value[target.id]?.status;
  const needsRestart = status === "restart_needed" || status === "running_unproxied";
  if (needsRestart && target.warn_unsaved_on_kill) {
    confirmStopModal.value = { open: true, target, mode: "restart" };
  } else {
    executeLaunch(target);
  }
}

async function executeLaunch(target: TargetAppSpec, forceRestart?: boolean) {
  if (launchingIds.value[target.id] || stoppingIds.value[target.id]) return;
  launchingIds.value[target.id] = true;
  try {
    if (pendingLaunchArgsSave) {
      await pendingLaunchArgsSave;
    }
    if (currentTarget.value?.id === target.id && hasLaunchArgsDraftChanges.value) {
      await saveTargetLaunchArgs(target);
    }
    confirmStopModal.value = { open: false, target: null, mode: "stop" };
    await invoke("launch_app", { appId: target.id, forceRestart });
    await refreshTargets();
    await refreshStatuses();
  } catch (err) {
    showToast(`${err}`, "warn", 4500);
    await refreshStatuses();
  } finally {
    launchingIds.value[target.id] = false;
  }
}

function handleStop(target: TargetAppSpec) {
  if (launchingIds.value[target.id] || stoppingIds.value[target.id]) return;
  if (target.warn_unsaved_on_kill) {
    confirmStopModal.value = { open: true, target, mode: "stop" };
  } else {
    executeStop(target, false);
  }
}

function handleForceStop(target: TargetAppSpec) {
  if (launchingIds.value[target.id] || stoppingIds.value[target.id]) return;
  if (target.warn_unsaved_on_kill) {
    confirmStopModal.value = { open: true, target, mode: "force_stop" };
  } else {
    executeStop(target, true);
  }
}

async function executeStop(target: TargetAppSpec, force = false) {
  if (launchingIds.value[target.id] || stoppingIds.value[target.id]) return;
  stoppingIds.value[target.id] = force ? "force" : "stop";
  confirmStopModal.value = { open: false, target: null, mode: "stop" };
  try {
    await invoke("stop_app", { appId: target.id, force });
    await refreshStatuses();
    showToast(force ? t("toast_force_stopped") : t("toast_graceful_stopped"), "info");
  } catch (err) {
    await refreshStatuses();
    const label = force ? t("toast_force_stop_failed") : t("toast_stop_failed");
    showToast(`${label}: ${err}`, "error", 5000);
  } finally {
    stoppingIds.value[target.id] = undefined;
  }
}

async function handleRunDiagnostics(target: TargetAppSpec) {
  isRunningDiag.value = true;
  try {
    const report = await invoke<DiagReport>("run_diagnostics", { appId: target.id });
    activeDiagReport.value = report;
    diagModalOpen.value = true;
  } catch (err) {
    showToast(`Diagnostics error: ${err}`, "error");
  } finally {
    isRunningDiag.value = false;
  }
}

async function handleCreateShortcut(target: TargetAppSpec) {
  try {
    const res = await invoke<string>("create_shortcut", { appId: target.id });
    showToast(`${t("shortcut_created")} (${res})`, "success", 4000);
  } catch (err) {
    showToast(`Shortcut error: ${err}`, "error");
  }
}

function handleAddCustomApp() {
  if (!customAppForm.value.name.trim() || !customAppForm.value.exe_path.trim()) {
    showToast(t("toast_fill_fields"), "warn");
    return;
  }
  const id = "custom-" + Date.now();
  const probeUrl = customAppForm.value.probe_url.trim();
  const probeUrls = probeUrl ? [probeUrl] : ["https://www.gstatic.com/generate_204"];
  const customArgs = customAppForm.value.launch_args.trim();
  const newApp: TargetAppSpec = {
    id,
    name: customAppForm.value.name.trim(),
    name_en: customAppForm.value.name_en.trim() || customAppForm.value.name.trim(),
    builtin: false,
    exe_path: customAppForm.value.exe_path.trim(),
    proxy_enabled: true,
    launch_args: customArgs ? customArgs : null,
    probe_urls: probeUrls,
    child_process_patterns: [],
    sidecar_cmdline_regex: "",
    warn_unsaved_on_kill: customAppForm.value.warn_unsaved,
  };
  settings.value.custom_apps.push(newApp);
  saveCurrentSettings();
  addModalOpen.value = false;
  selectNav(id);
  customAppForm.value = { id: "", name: "", name_en: "", exe_path: "", probe_url: "", launch_args: "", warn_unsaved: false };
}

function handlePromptRemoveCustomApp(target: TargetAppSpec) {
  const isRunning = appStatuses.value[target.id]?.status && appStatuses.value[target.id]?.status !== "stopped";
  confirmRemoveModal.value = {
    open: true,
    appId: target.id,
    appName: currentLang.value === "en-US" && target.name_en ? target.name_en : target.name,
    isRunning: Boolean(isRunning),
  };
}

async function executeRemoveCustomApp() {
  const targetId = confirmRemoveModal.value.appId;
  settings.value.custom_apps = settings.value.custom_apps.filter((a) => a.id !== targetId);
  delete settings.value.targets[targetId];
  await saveCurrentSettings();
  if (activeNavId.value === targetId) {
    const nextTarget = allTargets.value[0]?.id || "global-proxy";
    selectNav(nextTarget);
  }
  confirmRemoveModal.value = { open: false, appId: "", appName: "", isRunning: false };
  showToast(t("toast_app_removed"), "success");
}

function copyReport() {
  if (!activeDiagReport.value) return;
  navigator.clipboard.writeText(activeDiagReport.value.raw_summary);
  showToast(t("diag_copied"), "success");
}

function statusColor(status?: RunStatus): string {
  switch (status) {
    case "running_proxied":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/30";
    case "running_direct":
      return "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30";
    case "running_unproxied":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    case "restart_needed":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/30";
    default:
      return "bg-slate-500/15 text-slate-500 dark:text-slate-400 border-slate-400/30";
  }
}

function statusText(status?: RunStatus): string {
  switch (status) {
    case "running_proxied":
      return t("status_running_proxied");
    case "running_direct":
      return t("status_running_direct");
    case "running_unproxied":
      return t("status_running_unproxied");
    case "restart_needed":
      return t("status_restart_needed");
    default:
      return t("status_stopped");
  }
}

// Account Management State
const accounts = ref<AccountProfile[]>([]);
const isLoadingAccounts = ref(false);
const isSwitchingAccount = ref(false);
const isRefreshingQuota = ref(false);
const isDeletingAccount = ref(false);
const isResettingLogin = ref(false);
const isConsumingResetCredit = ref(false);
const nowMs = ref(Date.now());

const isSupportsAccounts = computed(() => {
  return ["chatgpt", "claude", "antigravity-app", "antigravity-ide", "factory"].includes(currentTarget.value?.id || "");
});

const isSupportsResetLogin = computed(() => {
  return ["chatgpt", "claude", "gemini", "antigravity-app", "antigravity-ide", "factory"].includes(currentTarget.value?.id || "");
});

const isSupportsRegionUnlock = computed(() => {
  return ["antigravity-app", "antigravity-ide"].includes(currentTarget.value?.id || "");
});

const eligibility = ref<EligibilityStatus | null>(null);
const isLoadingEligibility = ref(false);
const isPatchingEligibility = ref(false);
let eligibilityReqSeq = 0;

async function toggleLanguage() {
  currentLang.value = currentLang.value === "zh-CN" ? "en-US" : "zh-CN";
  await saveCurrentSettings();
  if (isSupportsRegionUnlock.value) {
    await loadEligibilityStatus();
  }
}

function regionStatusText(status?: EligibilityStatus["status"]): string {
  switch (status) {
    case "patched":
      return t("region_status_patched");
    case "unpatched":
      return t("region_status_unpatched");
    case "missing":
      return t("region_status_missing");
    case "locked":
      return t("region_status_locked");
    case "unknown":
      return t("region_status_unknown");
    default:
      return t("region_status_checking");
  }
}

async function loadEligibilityStatus() {
  const id = currentTarget.value?.id;
  if (!id || !["antigravity-app", "antigravity-ide"].includes(id)) {
    eligibilityReqSeq++;
    eligibility.value = null;
    isLoadingEligibility.value = false;
    return;
  }
  const reqId = ++eligibilityReqSeq;
  isLoadingEligibility.value = true;
  try {
    const res = await invoke<EligibilityStatus>("get_eligibility_status", { appId: id });
    if (reqId !== eligibilityReqSeq || currentTarget.value?.id !== id) return;
    eligibility.value = res;
  } catch (err) {
    if (reqId !== eligibilityReqSeq || currentTarget.value?.id !== id) return;
    eligibility.value = {
      app_id: id,
      status: "unknown",
      target_path: "",
      backup_path: "",
      message: String(err),
    };
  } finally {
    if (reqId === eligibilityReqSeq) {
      isLoadingEligibility.value = false;
    }
  }
}

async function handleEligibilityPatch() {
  const target = currentTarget.value;
  if (!target) return;
  const status = appStatuses.value[target.id]?.status;
  if (status && status !== "stopped") {
    showToast(t("region_unlock_running_note"), "warn");
    return;
  }
  const targetId = target.id;
  isPatchingEligibility.value = true;
  try {
    const res = await invoke<EligibilityStatus>("apply_eligibility_patch", { appId: targetId });
    if (currentTarget.value?.id === targetId) {
      eligibilityReqSeq++;
      eligibility.value = res;
    }
    showToast(res.message, "success", 5000);
  } catch (err) {
    showToast(String(err), "error", 5000);
    if (currentTarget.value?.id === targetId) {
      await loadEligibilityStatus();
    }
  } finally {
    isPatchingEligibility.value = false;
  }
}

async function handleEligibilityRestore() {
  const target = currentTarget.value;
  if (!target) return;
  const status = appStatuses.value[target.id]?.status;
  if (status && status !== "stopped") {
    showToast(t("region_unlock_running_note"), "warn");
    return;
  }
  const targetId = target.id;
  isPatchingEligibility.value = true;
  try {
    const res = await invoke<EligibilityStatus>("restore_eligibility_patch", { appId: targetId });
    if (currentTarget.value?.id === targetId) {
      eligibilityReqSeq++;
      eligibility.value = res;
    }
    showToast(res.message, "success", 5000);
  } catch (err) {
    showToast(String(err), "error", 5000);
    if (currentTarget.value?.id === targetId) {
      await loadEligibilityStatus();
    }
  } finally {
    isPatchingEligibility.value = false;
  }
}

const activeAccount = computed(() => {
  return accounts.value.find((a) => a.is_active);
});

const activeAntigravityQuotaView = computed(() => {
  const acct = activeAccount.value;
  if (!acct || acct.quota?.provider !== "antigravity") return null;
  return getAntigravityQuotaView(acct, currentLang.value);
});

const activeChatgptQuotaView = computed(() => {
  const acct = activeAccount.value;
  if (!acct || (acct.quota?.provider !== "chatgpt" && acct.provider !== "chatgpt")) return null;
  return getChatgptQuotaView(acct, currentLang.value);
});

const antigravityMiniPillsByAccountId = computed<Record<string, AntigravityMiniPill[]>>(() => {
  const map: Record<string, AntigravityMiniPill[]> = {};
  for (const acct of accounts.value) {
    if (acct.quota?.provider === "antigravity") {
      map[acct.id] = getAntigravityMiniPills(acct, currentLang.value);
    }
  }
  return map;
});

const chatgptMiniPillsByAccountId = computed<Record<string, ChatgptMiniPill[]>>(() => {
  const map: Record<string, ChatgptMiniPill[]> = {};
  for (const acct of accounts.value) {
    if (acct.quota?.provider === "chatgpt" || acct.provider === "chatgpt") {
      map[acct.id] = getChatgptMiniPills(acct, currentLang.value);
    }
  }
  return map;
});

const chatgptViewsByAccountId = computed<Record<string, ChatgptQuotaView>>(() => {
  const map: Record<string, ChatgptQuotaView> = {};
  for (const acct of accounts.value) {
    if (acct.quota?.provider === "chatgpt" || acct.provider === "chatgpt") {
      map[acct.id] = getChatgptQuotaView(acct, currentLang.value);
    }
  }
  return map;
});

async function openValidationUrl(url: string) {
  try {
    await invoke("open_external_url", { url });
  } catch (err) {
    showToast(`${err}`, "error");
  }
}

function copyValidationUrl(url: string) {
  navigator.clipboard.writeText(url);
  showToast(t("quota_validation_url_copied"), "success");
}

async function loadAccountsForCurrent() {
  const currentId = currentTarget.value?.id;
  if (!currentId || !isSupportsAccounts.value) {
    accounts.value = [];
    return;
  }
  isLoadingAccounts.value = true;
  try {
    const list = await invoke<AccountProfile[]>("get_accounts", { appId: currentId });
    accounts.value = list;
  } catch (err) {
    console.warn("load accounts failed:", err);
  } finally {
    isLoadingAccounts.value = false;
  }
}

async function handleImportCurrentAccount() {
  const currentId = currentTarget.value?.id;
  if (!currentId) return;
  isLoadingAccounts.value = true;
  try {
    const imported = await invoke<AccountProfile>("import_current_account", {
      appId: currentId,
      customName: null,
    });
    showToast(`${t("active_account_badge")}: ${imported.name} (${imported.email || "OK"})`, "success");
    await loadAccountsForCurrent();
  } catch (err) {
    showToast(`导入失败: ${err}`, "error");
  } finally {
    isLoadingAccounts.value = false;
  }
}

// Confirm Switch Account Modal
const confirmSwitchModal = ref<{
  open: boolean;
  appId: string;
  accountId: string;
  accountName: string;
}>({
  open: false,
  appId: "",
  accountId: "",
  accountName: "",
});

function requestSwitchAccount(account: AccountProfile) {
  const currentId = currentTarget.value?.id;
  if (!currentId) return;
  confirmSwitchModal.value = {
    open: true,
    appId: currentId,
    accountId: account.id,
    accountName: account.name,
  };
}

async function executeSwitchAccount() {
  const { appId, accountId } = confirmSwitchModal.value;
  confirmSwitchModal.value.open = false;
  isSwitchingAccount.value = true;
  try {
    const res = await invoke<AccountSwitchResult>("switch_account", { appId, accountId });
    showToast(res.message, "success");
    await loadAccountsForCurrent();
    await refreshStatuses();
  } catch (err) {
    showToast(`切换账号失败: ${err}`, "error");
  } finally {
    isSwitchingAccount.value = false;
  }
}

async function handleRefreshQuota(accountId?: string) {
  const currentId = currentTarget.value?.id;
  if (!currentId) return;
  isRefreshingQuota.value = true;
  try {
    if (!accountId && currentId === "chatgpt" && accounts.value.length > 0) {
      const res = await invoke<{
        accounts: AccountProfile[];
        refreshed: number;
        failed: number;
        first_error?: string;
      }>("refresh_all_quotas", { appId: currentId });
      accounts.value = res.accounts;
      if (res.failed === 0) {
        showToast(t("quota_all_updated"), "success");
      } else if (res.refreshed > 0) {
        showToast(
          res.first_error ? `${t("quota_partial_updated")}: ${res.first_error}` : t("quota_partial_updated"),
          "warn",
          5000,
        );
      } else {
        showToast(`刷新配额失败: ${res.first_error || t("quota_cached_refresh_failed")}`, "error", 5000);
      }
      return;
    }

    const q = await invoke<AccountQuota>("refresh_quota", {
      appId: currentId,
      accountId: accountId || null,
    });
    if (q.extra_info?.["quota_summary_stale"] === "true") {
      const errMsg = q.extra_info?.["quota_error_message"] || t("quota_cached_refresh_failed");
      showToast(`${t("quota_cached_refresh_failed")}: ${errMsg}`, "warn", 5000);
    } else {
      showToast("配额数据已更新", "success");
    }
    await loadAccountsForCurrent();
  } catch (err) {
    showToast(`刷新配额失败: ${err}`, "error");
  } finally {
    isRefreshingQuota.value = false;
  }
}

async function handleConsumeResetCredit(creditId: string) {
  const acct = activeAccount.value;
  if (!acct || isConsumingResetCredit.value) return;
  isConsumingResetCredit.value = true;
  try {
    await invoke<AccountQuota>("consume_chatgpt_reset_credit", {
      accountId: acct.id,
      creditId,
    });
    showToast(t("chatgpt_reset_credit_consumed"), "success");
    await loadAccountsForCurrent();
  } catch (err) {
    showToast(`${err}`, "error", 5000);
  } finally {
    isConsumingResetCredit.value = false;
  }
}

// Rename / Account Note Modal
const renameAccountModal = ref<{
  open: boolean;
  appId: string;
  account: AccountProfile | null;
  name: string;
  isSaving: boolean;
}>({
  open: false,
  appId: "",
  account: null,
  name: "",
  isSaving: false,
});

function openRenameAccountModal(acct: AccountProfile) {
  const currentId = currentTarget.value?.id;
  if (!currentId) return;
  renameAccountModal.value = {
    open: true,
    appId: currentId,
    account: acct,
    name: acct.name,
    isSaving: false,
  };
}

async function executeRenameAccount() {
  const { appId, account, name, isSaving } = renameAccountModal.value;
  if (!appId || !account || isSaving) return;
  renameAccountModal.value.isSaving = true;
  try {
    await invoke<AccountProfile>("update_account_name", {
      appId,
      accountId: account.id,
      name,
    });
    renameAccountModal.value.open = false;
    showToast(t("account_name_updated"), "success");
    await loadAccountsForCurrent();
  } catch (err) {
    showToast(`${err}`, "error");
  } finally {
    renameAccountModal.value.isSaving = false;
  }
}

// Confirm Delete Account Modal
const confirmDeleteAccountModal = ref<{
  open: boolean;
  appId: string;
  account: AccountProfile | null;
}>({
  open: false,
  appId: "",
  account: null,
});

function requestDeleteAccount(account: AccountProfile) {
  const currentId = currentTarget.value?.id;
  if (!currentId || isDeletingAccount.value) return;
  confirmDeleteAccountModal.value = {
    open: true,
    appId: currentId,
    account,
  };
}

async function executeDeleteAccount() {
  const { appId, account } = confirmDeleteAccountModal.value;
  if (!appId || !account || isDeletingAccount.value || isResettingLogin.value) return;
  isDeletingAccount.value = true;
  try {
    await invoke("delete_account", { appId, accountId: account.id });
    confirmDeleteAccountModal.value = { open: false, appId: "", account: null };
    showToast(t("account_deleted"), "success");
    await loadAccountsForCurrent();
  } catch (err) {
    showToast(`${t("toast_delete_account_failed")}: ${err}`, "error");
  } finally {
    isDeletingAccount.value = false;
  }
}

// Confirm Reset App Login State Modal
const confirmResetLoginModal = ref<{
  open: boolean;
  target: TargetAppSpec | null;
}>({
  open: false,
  target: null,
});

const confirmResetLoginIsRunning = computed(() => {
  const id = confirmResetLoginModal.value.target?.id;
  if (!id) return false;
  const status = appStatuses.value[id]?.status;
  return Boolean(status && status !== "stopped");
});

const confirmResetSiblingTarget = computed<TargetAppSpec | null>(() => {
  const id = confirmResetLoginModal.value.target?.id;
  const siblingId =
    id === "antigravity-app"
      ? "antigravity-ide"
      : id === "antigravity-ide"
      ? "antigravity-app"
      : null;
  if (!siblingId) return null;
  const status = appStatuses.value[siblingId]?.status;
  if (!status || status === "stopped") return null;
  return allTargets.value.find((item) => item.id === siblingId) || null;
});

function requestResetLogin(target: TargetAppSpec) {
  if (isResettingLogin.value) return;
  confirmResetLoginModal.value = {
    open: true,
    target,
  };
}

async function executeResetLogin() {
  const target = confirmResetLoginModal.value.target;
  if (!target || isResettingLogin.value || confirmResetSiblingTarget.value) return;
  isResettingLogin.value = true;
  try {
    const res = await invoke<ResetLoginResult>("reset_app_login_state", { appId: target.id });
    confirmResetLoginModal.value = { open: false, target: null };
    showToast(res.message, "success", 5000);
    if (isSupportsAccounts.value) {
      await loadAccountsForCurrent();
    }
    await refreshStatuses();
  } catch (err) {
    showToast(`${t("toast_reset_login_failed")}: ${err}`, "error", 5000);
    await refreshStatuses();
  } finally {
    isResettingLogin.value = false;
  }
}

// Add Account Modal (Supports both OAuth Browser Login & Manual Credential Paste)
const addAccountModal = ref<{
  open: boolean;
  tab: "oauth" | "manual";
  name: string;
  content: string;
  manualError: string;
  isSubmitting: boolean;
}>({
  open: false,
  tab: "oauth",
  name: "",
  content: "",
  manualError: "",
  isSubmitting: false,
});
const jsonFileInput = ref<HTMLInputElement | null>(null);

const oauthState = ref<{
  isStarting: boolean;
  isSubmitting: boolean;
  session: OAuthStartInfo | null;
  callbackInput: string;
  error: string;
}>({
  isStarting: false,
  isSubmitting: false,
  session: null,
  callbackInput: "",
  error: "",
});

let oauthPollTimer: number | null = null;

function stopOAuthPolling() {
  if (oauthPollTimer) {
    clearInterval(oauthPollTimer);
    oauthPollTimer = null;
  }
}

async function closeAddAccountModal() {
  stopOAuthPolling();
  const activeSessionId = oauthState.value.session?.session_id;
  oauthState.value = {
    isStarting: false,
    isSubmitting: false,
    session: null,
    callbackInput: "",
    error: "",
  };
  addAccountModal.value.open = false;
  if (activeSessionId) {
    try {
      await invoke("cancel_oauth_login", { sessionId: activeSessionId });
    } catch {}
  }
}

function openAddAccountModal(tab: "oauth" | "manual" = "oauth", autoStartOAuth = false) {
  stopOAuthPolling();
  const prevSessionId = oauthState.value.session?.session_id;
  if (prevSessionId) {
    invoke("cancel_oauth_login", { sessionId: prevSessionId }).catch(() => {});
  }
  addAccountModal.value = {
    open: true,
    tab,
    name: "",
    content: "",
    manualError: "",
    isSubmitting: false,
  };
  oauthState.value = {
    isStarting: false,
    isSubmitting: false,
    session: null,
    callbackInput: "",
    error: "",
  };
  if (tab === "oauth" && autoStartOAuth) {
    handleStartOAuthLogin();
  }
}

async function handleStartOAuthLogin() {
  const currentId = currentTarget.value?.id;
  if (!currentId || oauthState.value.isStarting) return;

  stopOAuthPolling();
  if (oauthState.value.session?.session_id) {
    try {
      await invoke("cancel_oauth_login", { sessionId: oauthState.value.session.session_id });
    } catch {}
  }

  oauthState.value.isStarting = true;
  oauthState.value.error = "";
  oauthState.value.callbackInput = "";

  try {
    const info = await invoke<OAuthStartInfo>("start_oauth_login", {
      appId: currentId,
      customName: addAccountModal.value.name.trim() || null,
      openBrowser: true,
    });
    oauthState.value.session = info;

    if (info.mode !== "code_paste") {
      oauthPollTimer = window.setInterval(async () => {
        if (!oauthState.value.session) {
          stopOAuthPolling();
          return;
        }
        try {
          const res = await invoke<OAuthPollResponse>("poll_oauth_login", {
            sessionId: oauthState.value.session.session_id,
            customName: addAccountModal.value.name.trim() || null,
          });
          if (res.status === "completed") {
            stopOAuthPolling();
            oauthState.value.session = null;
            addAccountModal.value.open = false;
            showToast(
              `${t("oauth_login_success")}: ${res.account?.name || ""}`,
              "success"
            );
            await loadAccountsForCurrent();
          } else if (res.status === "failed") {
            stopOAuthPolling();
            oauthState.value.error = res.error || "OAuth 登录失败";
          } else if (res.status === "cancelled") {
            stopOAuthPolling();
          }
        } catch {}
      }, 1200);
    }
  } catch (err) {
    oauthState.value.error = `${err}`;
    showToast(`发起 OAuth 失败: ${err}`, "error");
  } finally {
    oauthState.value.isStarting = false;
  }
}

async function handleSubmitOAuthCallback() {
  const sess = oauthState.value.session;
  const rawInput = oauthState.value.callbackInput.trim();
  if (!sess || !rawInput || oauthState.value.isSubmitting) return;

  oauthState.value.isSubmitting = true;
  oauthState.value.error = "";
  try {
    const acct = await invoke<AccountProfile>("submit_oauth_callback", {
      sessionId: sess.session_id,
      callbackInput: rawInput,
      customName: addAccountModal.value.name.trim() || null,
    });
    stopOAuthPolling();
    oauthState.value.session = null;
    addAccountModal.value.open = false;
    showToast(`${t("oauth_login_success")}: ${acct.name}`, "success");
    await loadAccountsForCurrent();
  } catch (err) {
    oauthState.value.error = `${err}`;
    showToast(`验证授权码失败: ${err}`, "error");
  } finally {
    oauthState.value.isSubmitting = false;
  }
}

function copyOAuthUrl() {
  if (!oauthState.value.session?.auth_url) return;
  navigator.clipboard.writeText(oauthState.value.session.auth_url);
  showToast(t("oauth_url_copied"), "success");
}

function copyOAuthUserCode() {
  if (!oauthState.value.session?.user_code) return;
  navigator.clipboard.writeText(oauthState.value.session.user_code);
  showToast(t("oauth_code_copied"), "success");
}

async function reopenOAuthBrowser() {
  if (!oauthState.value.session?.auth_url) return;
  try {
    await invoke("open_external_url", { url: oauthState.value.session.auth_url });
  } catch (err) {
    showToast(`${err}`, "error");
  }
}

function triggerJsonFilePicker() {
  jsonFileInput.value?.click();
}

async function handleJsonFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    addAccountModal.value.content = text;
    addAccountModal.value.manualError = "";
    showToast(`${t("account_import_file_loaded")}: ${file.name}`, "success");
  } catch (err) {
    addAccountModal.value.manualError = `${t("account_import_file_failed")}: ${err}`;
  } finally {
    input.value = "";
  }
}

async function handleAddAccountSubmit() {
  const currentId = currentTarget.value?.id;
  if (!currentId || !addAccountModal.value.content.trim()) {
    showToast(t("toast_fill_fields"), "warn");
    return;
  }
  if (addAccountModal.value.isSubmitting) return;
  addAccountModal.value.isSubmitting = true;
  addAccountModal.value.manualError = "";
  const accountLabel =
    currentId === "chatgpt"
      ? addAccountModal.value.name.trim()
      : addAccountModal.value.name.trim() || `${currentTarget.value?.name || "AI"} Account`;
  try {
    await invoke<AccountProfile>("add_manual_account", {
      appId: currentId,
      name: accountLabel,
      rawContent: addAccountModal.value.content.trim(),
    });
    showToast("账号添加成功", "success");
    await closeAddAccountModal();
    await loadAccountsForCurrent();
  } catch (err) {
    addAccountModal.value.manualError = `${err}`;
    showToast(`添加账号失败: ${err}`, "error");
  } finally {
    addAccountModal.value.isSubmitting = false;
  }
}

function formatCountdown(sec?: number): string {
  if (sec === undefined || sec === null || sec <= 0) return "--";
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const minutes = Math.floor((sec % 3600) / 60);
  const seconds = Math.floor(sec % 60);
  if (days > 0) {
    return `${days}d ${hours}h`;
  }
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m`;
  }
  return `${seconds}s`;
}

const currentProxyUrlPreview = computed<string>(() => {
  const p = settings.value.proxy;
  const host = (p.host || "").trim() || "127.0.0.1";
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const port = Number.isInteger(p.port) && p.port >= 1 && p.port <= 65535 ? p.port : "--";
  return `${p.scheme}://${formattedHost}:${port}`;
});

function getValidatedProxyOverride(): typeof settings.value.proxy | null {
  const p = settings.value.proxy;
  const host = (p.host || "").trim();
  const port = Number(p.port);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return {
    scheme: p.scheme || "http",
    host,
    port,
    no_proxy: p.no_proxy || "",
  };
}

function closeUpdateModal() {
  if (isDownloadingUpdate.value) return;
  updateModalOpen.value = false;
  if (updateProgress.value && ["cancelled", "error"].includes(updateProgress.value.stage)) {
    updateProgress.value = null;
  }
}

function ensureUpdateSettings(): UpdateSettings {
  if (!settings.value.update) {
    settings.value.update = {
      frequency: "daily",
      use_proxy: true,
      last_checked_at: null,
      skipped_version: null,
    };
  }
  return settings.value.update;
}

function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatUpdateTimestamp(iso?: string | null): string {
  if (!iso) return t("update_never_checked");
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString();
  } catch {
    return iso;
  }
}

function getUpdateStageLabel(stage?: string): string {
  switch (stage) {
    case "downloading":
      return t("update_stage_downloading");
    case "verifying":
      return t("update_stage_verifying");
    case "extracting":
      return t("update_stage_extracting");
    case "installing":
      return t("update_stage_installing");
    case "restarting":
      return t("update_stage_restarting");
    case "cancelled":
      return t("update_stage_cancelled");
    case "completed_dev":
      return t("update_stage_completed_dev");
    case "manual_ready":
      return t("update_stage_manual_ready");
    default:
      return updateProgress.value?.message || t("update_stage_downloading");
  }
}

async function persistUpdateSettings(showFeedback = true) {
  const update = ensureUpdateSettings();
  try {
    const saved = await invoke<UpdateSettings>("save_update_settings", { update });
    settings.value.update = saved;
    if (showFeedback) {
      showToast(t("update_settings_saved"), "success");
    }
  } catch (err) {
    showToast(`Failed to save update settings: ${err}`, "error");
  }
}

function setUpdateFrequency(freq: UpdateCheckFrequency) {
  const update = ensureUpdateSettings();
  update.frequency = freq;
  persistUpdateSettings(true);
}

function toggleUpdateUseProxy() {
  const update = ensureUpdateSettings();
  update.use_proxy = !update.use_proxy;
  persistUpdateSettings(true);
}

async function handleCheckForUpdates(silent = false) {
  if (isCheckingUpdate.value || isDownloadingUpdate.value) return;
  const updateCfg = ensureUpdateSettings();
  let proxyOverride: typeof settings.value.proxy | null = null;
  if (!silent && updateCfg.use_proxy) {
    proxyOverride = getValidatedProxyOverride();
    if (!proxyOverride) {
      updateCheckError.value = t("update_invalid_proxy");
      showToast(t("update_invalid_proxy"), "error");
      return;
    }
  }
  isCheckingUpdate.value = true;
  updateCheckError.value = "";
  updateDownloadError.value = "";
  updateInstallMessage.value = "";
  updateProgress.value = null;
  try {
    const res = await invoke<UpdateCheckResult>("check_for_updates", {
      useProxy: updateCfg.use_proxy,
      proxyOverride,
    });
    updateCheckResult.value = res;
    updateCfg.last_checked_at = res.checked_at;

    if (res.has_update) {
      const isSkipped = updateCfg.skipped_version === res.latest_version;
      if (!silent) {
        showToast(`${t("update_toast_found")} v${res.latest_version}`, "success");
        updateModalOpen.value = true;
      } else if (!isSkipped) {
        showToast(`${t("update_toast_found")} v${res.latest_version}`, "info");
        updateModalOpen.value = true;
      }
    } else if (!silent) {
      showToast(`${t("update_toast_latest")} (v${res.current_version})`, "success");
    }
  } catch (err) {
    const msg = String(err);
    updateCheckError.value = msg;
    if (!silent) {
      showToast(`${t("update_toast_check_failed")}: ${msg}`, "error");
    }
  } finally {
    isCheckingUpdate.value = false;
  }
}

async function runScheduledUpdateCheck() {
  if (isCheckingUpdate.value || isDownloadingUpdate.value) return;
  try {
    const due = await invoke<boolean>("should_auto_check_updates");
    if (due) {
      await handleCheckForUpdates(true);
    }
  } catch (err) {
    console.warn("Scheduled update check evaluation failed:", err);
  }
}

async function handleDownloadAndUpdate() {
  const res = updateCheckResult.value;
  if (!res || !res.asset || isDownloadingUpdate.value) return;

  const updateCfg = ensureUpdateSettings();
  let proxyOverride: typeof settings.value.proxy | null = null;
  if (updateCfg.use_proxy) {
    proxyOverride = getValidatedProxyOverride();
    if (!proxyOverride) {
      updateDownloadError.value = t("update_invalid_proxy");
      showToast(t("update_invalid_proxy"), "error");
      return;
    }
  }

  isDownloadingUpdate.value = true;
  updateDownloadError.value = "";
  updateInstallMessage.value = "";
  updateProgress.value = {
    stage: "downloading",
    downloaded_bytes: 0,
    total_bytes: res.asset.size || 0,
    percent: 0,
    speed_bytes_per_sec: 0,
    message: t("update_stage_downloading"),
  };

  try {
    const installRes = await invoke<UpdateInstallResult>("download_and_install_update", {
      assetUrl: res.asset.download_url,
      assetName: res.asset.name,
      expectedSize: res.asset.size || null,
      targetVersion: res.latest_version,
      useProxy: updateCfg.use_proxy,
      proxyOverride,
    });
    updateInstallMessage.value = installRes.message;
    if (!installRes.restarted) {
      showToast(installRes.message, "info");
    }
  } catch (err) {
    const msg = String(err);
    if (msg.toLowerCase().includes("cancelled")) {
      updateProgress.value = null;
      showToast(t("update_toast_cancelled"), "info");
    } else {
      updateDownloadError.value = msg;
      showToast(`${t("update_toast_download_failed")}: ${msg}`, "error");
    }
  } finally {
    isDownloadingUpdate.value = false;
  }
}

async function handleCancelUpdateDownload() {
  try {
    await invoke("cancel_update_download");
  } catch (err) {
    console.error("Failed to cancel update download:", err);
  }
}

async function handleSkipUpdateVersion() {
  const ver = updateCheckResult.value?.latest_version;
  if (!ver) return;
  try {
    await invoke("skip_update_version", { version: ver });
    ensureUpdateSettings().skipped_version = ver;
    updateModalOpen.value = false;
    showToast(t("update_toast_skipped"), "info");
  } catch (err) {
    showToast(`Failed to skip version: ${err}`, "error");
  }
}

async function openReleasePage() {
  const url = updateCheckResult.value?.html_url || "https://github.com/skyline-e/Local-AI-Route/releases";
  try {
    await invoke("open_external_url", { url });
  } catch (err) {
    showToast(`Failed to open release page: ${err}`, "error");
  }
}

watch(
  () => activeNavId.value,
  (newId) => {
    if (["chatgpt", "claude", "antigravity-app", "antigravity-ide", "factory"].includes(newId)) {
      loadAccountsForCurrent();
    }
    if (["antigravity-app", "antigravity-ide"].includes(newId)) {
      loadEligibilityStatus();
    } else {
      eligibilityReqSeq++;
      eligibility.value = null;
      isLoadingEligibility.value = false;
    }
  }
);

onMounted(async () => {
  try {
    unlistenUpdateProgress = await listen<UpdateProgressEvent>("update-progress", (event) => {
      updateProgress.value = event.payload;
    });
  } catch (err) {
    console.warn("Failed to attach update-progress listener:", err);
  }

  await loadInitialData();
  if (["chatgpt", "claude", "antigravity-app", "antigravity-ide", "factory"].includes(activeNavId.value)) {
    await loadAccountsForCurrent();
  }

  statusPollTimer = window.setInterval(() => {
    nowMs.value = Date.now();
    refreshStatuses();
  }, 2500);

  startupUpdateTimer = window.setTimeout(() => {
    runScheduledUpdateCheck();
  }, 2500);

  updateAutoCheckTimer = window.setInterval(() => {
    runScheduledUpdateCheck();
  }, 60 * 60 * 1000);
});

onUnmounted(() => {
  if (statusPollTimer) clearInterval(statusPollTimer);
  if (startupUpdateTimer) clearTimeout(startupUpdateTimer);
  if (updateAutoCheckTimer) clearInterval(updateAutoCheckTimer);
  if (unlistenUpdateProgress) unlistenUpdateProgress();
  stopOAuthPolling();
});
</script>

<template>
  <div class="h-screen flex flex-col p-4 max-w-6xl mx-auto space-y-3 overflow-hidden select-none">
    <!-- Toast Notification Container -->
    <div class="fixed top-4 right-4 z-50 flex flex-col gap-2 max-w-sm pointer-events-none">
      <div
        v-for="toast in toasts"
        :key="toast.id"
        :class="[
          'pointer-events-auto px-4 py-2.5 rounded-lg shadow-xl text-xs font-medium flex items-center gap-2 border transition-all duration-200',
          toast.type === 'success' ? 'bg-emerald-600 text-white border-emerald-500 shadow-emerald-600/20' : '',
          toast.type === 'error' ? 'bg-rose-600 text-white border-rose-500 shadow-rose-600/20' : '',
          toast.type === 'warn' ? 'bg-amber-600 text-white border-amber-500 shadow-amber-600/20' : '',
          toast.type === 'info' ? 'bg-slate-800 text-white border-slate-700 shadow-slate-900/30' : '',
        ]"
      >
        <Check v-if="toast.type === 'success'" class="w-4 h-4 shrink-0" />
        <AlertTriangle v-else-if="toast.type === 'warn'" class="w-4 h-4 shrink-0" />
        <AlertCircle v-else-if="toast.type === 'error'" class="w-4 h-4 shrink-0" />
        <Info v-else class="w-4 h-4 shrink-0" />
        <span class="flex-1 leading-normal">{{ toast.message }}</span>
      </div>
    </div>

    <!-- Top Header -->
    <header class="flex items-center justify-between bg-white dark:bg-slate-800 px-4 py-2.5 rounded-xl shadow-sm border border-slate-200/80 dark:border-slate-700/80 shrink-0">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 rounded-xl bg-gradient-to-tr from-sky-500 to-indigo-600 flex items-center justify-center text-white shadow-md shadow-sky-500/20 shrink-0">
          <Zap class="w-5 h-5" />
        </div>
        <div>
          <h1 class="text-base font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2">
            {{ t("app_title") }}
            <button
              @click="updateModalOpen = true"
              class="text-[10px] px-2 py-0.5 rounded-full bg-sky-100 text-sky-700 hover:bg-sky-200 dark:bg-sky-900/50 dark:text-sky-300 dark:hover:bg-sky-900 font-mono transition cursor-pointer"
              :title="t('update_btn_check')"
            >
              v{{ appVersion }}
            </button>
            <button
              v-if="updateCheckResult?.has_update"
              @click="updateModalOpen = true"
              class="text-[10px] px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700 hover:bg-emerald-200 dark:bg-emerald-900/50 dark:text-emerald-300 dark:hover:bg-emerald-900 font-semibold flex items-center gap-1 transition animate-pulse cursor-pointer"
            >
              <ArrowUpCircle class="w-3 h-3" />
              <span>{{ t("update_new_badge") }} v{{ updateCheckResult.latest_version }}</span>
            </button>
          </h1>
          <p class="text-[11px] text-slate-500 dark:text-slate-400 leading-tight">{{ t("app_subtitle") }}</p>
        </div>
      </div>

      <div class="flex items-center gap-2.5">
        <!-- Autostart Toggle -->
        <label class="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 hover:bg-slate-100 dark:hover:bg-slate-700 transition">
          <input
            type="checkbox"
            v-model="settings.autostart"
            @change="saveCurrentSettings"
            class="rounded text-sky-600 focus:ring-sky-500 border-slate-300 dark:border-slate-600 dark:bg-slate-700 w-3.5 h-3.5 cursor-pointer"
          />
          <span>{{ t("autostart_label") }}</span>
        </label>

        <!-- Language Switch -->
        <button
          @click="toggleLanguage()"
          class="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 hover:bg-slate-100 dark:hover:bg-slate-700 transition"
        >
          <Globe class="w-3.5 h-3.5 inline mr-1" />
          {{ currentLang === 'zh-CN' ? 'English' : '简体中文' }}
        </button>

        <!-- Theme Switch -->
        <div class="flex items-center rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 p-0.5">
          <button
            @click="applyTheme('light'); saveCurrentSettings();"
            :class="['p-1 rounded-md text-xs transition', settings.theme === 'light' ? 'bg-white dark:bg-slate-600 shadow-sm text-amber-500' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200']"
            title="Light"
          >
            <Sun class="w-3.5 h-3.5" />
          </button>
          <button
            @click="applyTheme('dark'); saveCurrentSettings();"
            :class="['p-1 rounded-md text-xs transition', settings.theme === 'dark' ? 'bg-white dark:bg-slate-600 shadow-sm text-sky-400' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200']"
            title="Dark"
          >
            <Moon class="w-3.5 h-3.5" />
          </button>
          <button
            @click="applyTheme('system'); saveCurrentSettings();"
            :class="['p-1 rounded-md text-xs transition', settings.theme === 'system' ? 'bg-white dark:bg-slate-600 shadow-sm text-indigo-500' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200']"
            title="System"
          >
            <Monitor class="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </header>

    <!-- Main Body: Split Left Sidebar & Right Detail Area -->
    <div class="flex-1 flex gap-4 overflow-hidden min-h-0">
      <!-- Left Navigation Sidebar -->
      <aside class="w-64 flex flex-col bg-white dark:bg-slate-800 rounded-xl shadow-sm border border-slate-200/80 dark:border-slate-700/80 p-3 overflow-hidden select-none shrink-0">
        <!-- Nav Item: Global Proxy Settings -->
        <div class="mb-3">
          <button
            @click="selectNav('global-proxy')"
            :class="[
              'w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-xs font-semibold transition border text-left',
              activeNavId === 'global-proxy'
                ? 'bg-sky-50 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300 border-sky-300 dark:border-sky-800 shadow-sm'
                : 'border-transparent text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700/60'
            ]"
          >
            <div class="flex items-center gap-2.5">
              <Network class="w-4 h-4 text-sky-500 shrink-0" />
              <span>{{ t("nav_global_proxy") }}</span>
            </div>
            <span class="text-[10px] font-mono font-normal px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-700 text-slate-500 dark:text-slate-400">
              :{{ settings.proxy.port }}
            </span>
          </button>
        </div>

        <!-- Section Title: AI Apps -->
        <div class="flex items-center justify-between px-1 mb-2">
          <span class="text-[11px] font-bold text-slate-400 uppercase tracking-wider">{{ t("nav_apps_group") }}</span>
          <span class="text-[10px] text-slate-400 font-mono">{{ allTargets.length }}</span>
        </div>

        <!-- Apps List Container -->
        <div class="flex-1 overflow-y-auto space-y-1 pr-0.5 min-h-0">
          <div
            v-for="target in allTargets"
            :key="target.id"
            tabindex="0"
            @click="selectNav(target.id)"
            @keydown.enter="selectNav(target.id)"
            :class="[
              'group w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs transition border cursor-pointer select-none outline-none focus:ring-1 focus:ring-sky-500',
              activeNavId === target.id
                ? 'bg-sky-50 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300 border-sky-300 dark:border-sky-800 shadow-sm font-semibold'
                : 'border-transparent text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700/60 font-medium'
            ]"
          >
            <!-- Left: Status dot + App Name -->
            <div class="flex items-center gap-2 min-w-0 pr-1">
              <span
                :class="[
                  'w-2 h-2 rounded-full shrink-0',
                  appStatuses[target.id]?.status === 'running_proxied' ? 'bg-emerald-500 ring-2 ring-emerald-500/20' :
                  appStatuses[target.id]?.status === 'running_direct' ? 'bg-sky-500 ring-2 ring-sky-500/20' :
                  appStatuses[target.id]?.status === 'running_unproxied' ? 'bg-amber-500 ring-2 ring-amber-500/20 animate-pulse' :
                  appStatuses[target.id]?.status === 'restart_needed' ? 'bg-rose-500 ring-2 ring-rose-500/20 animate-pulse' :
                  'bg-slate-300 dark:bg-slate-600'
                ]"
              ></span>
              <span class="truncate">
                {{ currentLang === 'en-US' && target.name_en ? target.name_en : target.name }}
              </span>
            </div>

            <!-- Right: Status Tag (default) OR Quick Action Button (on Hover) -->
            <div class="shrink-0 flex items-center">
              <!-- Default state badge -->
              <span
                :class="[
                  'text-[10px] font-mono px-1.5 py-0.5 rounded border transition',
                  launchingIds[target.id] || stoppingIds[target.id]
                    ? 'hidden'
                    : 'group-hover:hidden group-focus-within:hidden',
                  statusColor(appStatuses[target.id]?.status)
                ]"
              >
                {{ statusText(appStatuses[target.id]?.status) }}
              </span>

              <!-- Hover state quick action button -->
              <div
                :class="[
                  'items-center gap-1',
                  launchingIds[target.id] || stoppingIds[target.id]
                    ? 'flex'
                    : 'hidden group-hover:flex group-focus-within:flex'
                ]"
                @click.stop
              >
                <!-- Stop & Force Kill buttons if running -->
                <template v-if="appStatuses[target.id]?.status && appStatuses[target.id]?.status !== 'stopped'">
                  <button
                    @click.stop="handleStop(target)"
                    :disabled="Boolean(stoppingIds[target.id] || launchingIds[target.id])"
                    class="p-1 rounded bg-slate-100 hover:bg-slate-200 dark:bg-slate-700/70 dark:hover:bg-slate-600 text-slate-600 dark:text-slate-300 transition disabled:opacity-50 disabled:cursor-not-allowed"
                    :title="t('quick_stop')"
                  >
                    <RotateCw v-if="stoppingIds[target.id] === 'stop'" class="w-3 h-3 animate-spin" />
                    <Square v-else class="w-3 h-3 fill-current" />
                  </button>
                  <button
                    @click.stop="handleForceStop(target)"
                    :disabled="Boolean(stoppingIds[target.id] || launchingIds[target.id])"
                    class="p-1 rounded bg-rose-100 hover:bg-rose-200 dark:bg-rose-950/60 dark:hover:bg-rose-900 text-rose-600 dark:text-rose-400 transition disabled:opacity-50 disabled:cursor-not-allowed"
                    :title="t('quick_force_kill')"
                  >
                    <RotateCw v-if="stoppingIds[target.id] === 'force'" class="w-3 h-3 animate-spin" />
                    <OctagonX v-else class="w-3 h-3" />
                  </button>
                </template>

                <!-- Launch / Restart button -->
                <button
                  v-else
                  @click.stop="handleLaunch(target)"
                  :disabled="Boolean(launchingIds[target.id] || stoppingIds[target.id])"
                  class="p-1 rounded bg-emerald-100 hover:bg-emerald-200 dark:bg-emerald-950/60 dark:hover:bg-emerald-900 text-emerald-600 dark:text-emerald-400 transition disabled:opacity-50 disabled:cursor-not-allowed"
                  :title="t('quick_launch')"
                >
                  <RotateCw v-if="launchingIds[target.id]" class="w-3 h-3 animate-spin" />
                  <Play v-else class="w-3 h-3 fill-current" />
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- Bottom Add Custom App Button -->
        <div class="pt-3 border-t border-slate-100 dark:border-slate-700/60 mt-2 shrink-0">
          <button
            @click="addModalOpen = true"
            class="w-full py-2 px-3 text-xs font-medium text-sky-600 dark:text-sky-400 hover:bg-sky-50 dark:hover:bg-sky-950/40 rounded-lg flex items-center justify-center gap-1.5 border border-dashed border-sky-300 dark:border-sky-800 transition"
          >
            <Plus class="w-3.5 h-3.5" />
            <span>{{ t("add_custom_app") }}</span>
          </button>
        </div>
      </aside>

      <!-- Right Main Content Panel -->
      <main class="flex-1 bg-white dark:bg-slate-800 rounded-xl shadow-sm border border-slate-200/80 dark:border-slate-700/80 p-5 overflow-y-auto flex flex-col min-h-0 space-y-4">
        
        <!-- VIEW 1: Global Proxy Settings -->
        <template v-if="activeNavId === 'global-proxy'">
          <!-- Header -->
          <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700/60 pb-3 shrink-0">
            <div class="flex items-center gap-2.5">
              <div class="w-8 h-8 rounded-lg bg-sky-50 dark:bg-sky-950/60 flex items-center justify-center text-sky-600 dark:text-sky-400">
                <ShieldCheck class="w-5 h-5" />
              </div>
              <div>
                <h2 class="text-base font-bold text-slate-900 dark:text-white">{{ t("global_proxy_title") }}</h2>
                <p class="text-xs text-slate-500 dark:text-slate-400">{{ t("global_proxy_desc") }}</p>
              </div>
            </div>
            <div class="flex items-center gap-2">
              <span v-if="saveSuccess" class="text-xs text-emerald-600 dark:text-emerald-400 font-medium flex items-center gap-1">
                <Check class="w-3.5 h-3.5" /> {{ t("config_saved") }}
              </span>
              <button
                @click="saveCurrentSettings"
                class="px-4 py-1.5 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 transition shadow-sm"
              >
                {{ t("save_proxy") }}
              </button>
            </div>
          </div>

          <!-- Proxy Protocol / Host / Port Form -->
          <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
            <!-- Scheme -->
            <div>
              <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">{{ t("proxy_scheme") }}</label>
              <select
                v-model="settings.proxy.scheme"
                class="w-full text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
              >
                <option value="http">HTTP</option>
                <option value="socks5">SOCKS5</option>
              </select>
            </div>

            <!-- Host -->
            <div>
              <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">{{ t("proxy_host") }}</label>
              <input
                v-model="settings.proxy.host"
                type="text"
                placeholder="127.0.0.1"
                class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
              />
            </div>

            <!-- Port with Scanner -->
            <div class="relative">
              <div class="flex items-center justify-between mb-1.5">
                <label class="text-xs font-medium text-slate-600 dark:text-slate-300">{{ t("proxy_port") }}</label>
                <button
                  @click="handleScanPorts"
                  :disabled="isScanning"
                  class="text-xs text-sky-600 dark:text-sky-400 hover:underline flex items-center gap-1 font-medium disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <Search :class="['w-3 h-3', isScanning ? 'animate-spin' : '']" />
                  {{ isScanning ? t("scanning_ports") : t("scan_ports") }}
                </button>
              </div>
              <input
                v-model.number="settings.proxy.port"
                type="number"
                placeholder="7890"
                class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
              />

              <!-- Scanned Ports Dropdown -->
              <div
                v-if="showPortDropdown && scannedPorts.length > 0"
                class="absolute z-20 left-0 right-0 mt-1 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg shadow-lg overflow-hidden py-1"
              >
                <div class="text-xs px-3 py-1 font-semibold text-slate-400 border-b border-slate-100 dark:border-slate-700">{{ t("scanned_ports_title") }}</div>
                <button
                  v-for="p in scannedPorts"
                  :key="p"
                  @click="selectScannedPort(p)"
                  class="w-full text-left px-3 py-1.5 text-xs text-slate-700 dark:text-slate-200 hover:bg-sky-50 dark:hover:bg-slate-700/60 flex items-center justify-between"
                >
                  <span class="font-mono font-medium">{{ p }}</span>
                  <span class="text-emerald-500 text-[10px]">{{ t("port_online") }}</span>
                </button>
              </div>
            </div>
          </div>

          <!-- NO_PROXY Bypass Collapsible -->
          <div class="border-t border-slate-100 dark:border-slate-700/40 pt-4">
            <button
              @click="showNoProxy = !showNoProxy"
              class="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 transition font-medium mb-2"
            >
              <component :is="showNoProxy ? ChevronUp : ChevronDown" class="w-3.5 h-3.5" />
              {{ t("no_proxy_bypass") }}
            </button>

            <div v-if="showNoProxy" class="space-y-1">
              <textarea
                v-model="settings.proxy.no_proxy"
                rows="3"
                class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
              ></textarea>
              <p class="text-[11px] text-slate-400">{{ t("no_proxy_tip") }}</p>
            </div>
          </div>

          <!-- GitHub Version Update & Schedule Card -->
          <div class="border-t border-slate-100 dark:border-slate-700/40 pt-4">
            <div class="rounded-xl border border-slate-200/80 dark:border-slate-700/70 bg-slate-50/70 dark:bg-slate-900/40 p-4 space-y-3.5">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="flex items-center gap-2.5">
                  <div class="w-8 h-8 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 flex items-center justify-center text-indigo-600 dark:text-indigo-400">
                    <ArrowUpCircle class="w-4 h-4" />
                  </div>
                  <div>
                    <div class="flex items-center gap-2">
                      <h3 class="text-xs font-bold text-slate-900 dark:text-white">{{ t("section_app_update") }}</h3>
                      <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-700 text-slate-600 dark:text-slate-300">
                        v{{ appVersion }}
                      </span>
                      <span
                        v-if="updateCheckResult?.has_update"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700 dark:bg-emerald-900/50 dark:text-emerald-300"
                      >
                        {{ t("update_new_version_found") }} v{{ updateCheckResult.latest_version }}
                      </span>
                      <span
                        v-else-if="updateCheckResult && !updateCheckResult.has_update"
                        class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
                      >
                        {{ t("update_up_to_date") }}
                      </span>
                    </div>
                    <p class="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{{ t("section_app_update_desc") }}</p>
                  </div>
                </div>

                <div class="flex items-center gap-2">
                  <button
                    @click="handleCheckForUpdates(false)"
                    :disabled="isCheckingUpdate || isDownloadingUpdate"
                    class="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 transition flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <RotateCw :class="['w-3.5 h-3.5', isCheckingUpdate ? 'animate-spin' : '']" />
                    <span>{{ isCheckingUpdate ? t("update_btn_checking") : t("update_btn_check") }}</span>
                  </button>
                  <button
                    v-if="updateCheckResult?.has_update && updateCheckResult.asset && !isDownloadingUpdate"
                    @click="updateModalOpen = true; handleDownloadAndUpdate()"
                    class="px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white shadow-sm transition flex items-center gap-1.5"
                  >
                    <Download class="w-3.5 h-3.5" />
                    <span>{{ t("update_btn_download") }}</span>
                  </button>
                  <button
                    v-if="updateCheckResult?.has_update"
                    @click="updateModalOpen = true"
                    class="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-sky-200 dark:border-sky-800 text-sky-600 dark:text-sky-400 hover:bg-sky-50 dark:hover:bg-sky-950/40 transition"
                  >
                    {{ t("update_release_notes") }}
                  </button>
                </div>
              </div>

              <!-- Frequency & Proxy Settings Row -->
              <div class="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-200/70 dark:border-slate-700/50">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="text-xs font-medium text-slate-600 dark:text-slate-300">{{ t("update_check_frequency") }}:</span>
                  <div class="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 p-0.5">
                    <button
                      v-for="opt in UPDATE_FREQUENCY_OPTIONS"
                      :key="opt.id"
                      @click="setUpdateFrequency(opt.id)"
                      :class="[
                        'px-2.5 py-1 text-[11px] font-medium rounded-md transition',
                        (settings.update?.frequency || 'daily') === opt.id
                          ? 'bg-sky-600 text-white shadow-xs'
                          : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700/60'
                      ]"
                    >
                      {{ t(opt.labelKey) }}
                    </button>
                  </div>
                </div>

                <label class="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    :checked="settings.update?.use_proxy ?? true"
                    @change="toggleUpdateUseProxy"
                    class="rounded text-sky-600 focus:ring-sky-500 border-slate-300 dark:border-slate-600 dark:bg-slate-700 w-3.5 h-3.5 cursor-pointer"
                  />
                  <span>{{ t("update_use_proxy") }}</span>
                  <span v-if="settings.update?.use_proxy ?? true" class="text-[11px] font-mono text-sky-600 dark:text-sky-400">
                    ({{ currentProxyUrlPreview }})
                  </span>
                </label>
              </div>

              <!-- Last Checked & Inline Progress -->
              <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                <div class="flex items-center gap-1.5">
                  <Clock class="w-3 h-3" />
                  <span>{{ t("update_last_checked") }}: {{ formatUpdateTimestamp(settings.update?.last_checked_at) }}</span>
                </div>
                <button
                  v-if="updateCheckResult"
                  @click="openReleasePage"
                  class="text-sky-600 dark:text-sky-400 hover:underline flex items-center gap-1"
                >
                  <span>{{ t("update_btn_view_release") }}</span>
                  <ExternalLink class="w-3 h-3" />
                </button>
              </div>

              <!-- Inline Download Progress -->
              <div v-if="isDownloadingUpdate || updateProgress" class="space-y-1.5 pt-1">
                <div class="flex items-center justify-between text-[11px]">
                  <span class="font-medium text-slate-700 dark:text-slate-200">{{ getUpdateStageLabel(updateProgress?.stage) }}</span>
                  <div class="flex items-center gap-2 font-mono text-slate-500 dark:text-slate-400">
                    <span v-if="updateProgress && updateProgress.total_bytes > 0">
                      {{ formatBytes(updateProgress.downloaded_bytes) }} / {{ formatBytes(updateProgress.total_bytes) }}
                    </span>
                    <span v-if="updateProgress && updateProgress.speed_bytes_per_sec > 0">
                      ({{ formatBytes(updateProgress.speed_bytes_per_sec) }}/s)
                    </span>
                    <span v-if="updateProgress">{{ updateProgress.percent.toFixed(0) }}%</span>
                  </div>
                </div>
                <div class="w-full h-2 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
                  <div
                    class="h-full bg-emerald-500 transition-all duration-150"
                    :style="{ width: `${Math.min(100, Math.max(0, updateProgress?.percent || 0))}%` }"
                  ></div>
                </div>
                <div v-if="isDownloadingUpdate" class="flex justify-end">
                  <button
                    @click="handleCancelUpdateDownload"
                    class="text-[11px] text-rose-600 dark:text-rose-400 hover:underline font-medium"
                  >
                    {{ t("update_btn_cancel_download") }}
                  </button>
                </div>
              </div>

              <div
                v-if="updateCheckError || updateDownloadError"
                class="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-start gap-2"
              >
                <AlertCircle class="w-4 h-4 shrink-0 mt-0.5" />
                <span class="break-words">{{ updateDownloadError || updateCheckError }}</span>
              </div>
            </div>
          </div>
        </template>

        <!-- VIEW 2: Selected App Details -->
        <template v-else-if="currentTarget">
          <!-- App Detail Header & Primary Action Toolbar -->
          <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 dark:border-slate-700/60 pb-3 shrink-0">
            <div class="flex items-center gap-3">
              <div>
                <div class="flex items-center gap-2">
                  <h2 class="text-lg font-bold text-slate-900 dark:text-white">
                    {{ currentLang === 'en-US' && currentTarget.name_en ? currentTarget.name_en : currentTarget.name }}
                  </h2>
                  <span
                    :class="['text-xs px-2.5 py-0.5 rounded-full border font-medium flex items-center gap-1.5', statusColor(appStatuses[currentTarget.id]?.status)]"
                  >
                    <span class="w-1.5 h-1.5 rounded-full bg-current animate-pulse"></span>
                    {{ statusText(appStatuses[currentTarget.id]?.status) }}
                  </span>
                  <span v-if="currentTarget.builtin" class="text-[10px] px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-700 text-slate-500 font-mono">Builtin</span>
                  <span v-else class="text-[10px] px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-800 font-mono">Custom</span>
                </div>
                <p class="text-[11px] text-slate-400 mt-0.5">ID: {{ currentTarget.id }}</p>
              </div>
            </div>

            <!-- Actions (Launch, Stop, Force Kill, Diag, Shortcut, Delete) -->
            <div class="flex flex-wrap items-center gap-2">
              <!-- Launch / Restart -->
              <button
                v-if="appStatuses[currentTarget.id]?.status === 'restart_needed' || appStatuses[currentTarget.id]?.status === 'running_unproxied'"
                @click="handleLaunch(currentTarget)"
                :disabled="Boolean(launchingIds[currentTarget.id] || stoppingIds[currentTarget.id])"
                class="px-4 py-2 text-xs font-semibold rounded-lg bg-rose-600 text-white hover:bg-rose-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5 whitespace-nowrap shadow-sm transition"
              >
                <RotateCw :class="['w-3.5 h-3.5', launchingIds[currentTarget.id] ? 'animate-spin' : '']" />
                {{ t("btn_restart") }}
              </button>
              <button
                v-else
                @click="handleLaunch(currentTarget)"
                :disabled="Boolean(launchingIds[currentTarget.id] || stoppingIds[currentTarget.id])"
                class="px-4 py-2 text-xs font-semibold rounded-lg bg-emerald-600 text-white hover:bg-emerald-700 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5 whitespace-nowrap shadow-sm transition"
              >
                <RotateCw v-if="launchingIds[currentTarget.id]" class="w-3.5 h-3.5 animate-spin" />
                <Play v-else class="w-3.5 h-3.5" />
                {{ t("btn_launch") }}
              </button>

              <!-- Stop & Force Kill Buttons -->
              <template v-if="appStatuses[currentTarget.id]?.status && appStatuses[currentTarget.id]?.status !== 'stopped'">
                <button
                  @click="handleStop(currentTarget)"
                  :disabled="Boolean(stoppingIds[currentTarget.id] || launchingIds[currentTarget.id])"
                  class="px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-600 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700/60 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5 whitespace-nowrap transition"
                  :title="t('btn_stop_tip')"
                >
                  <RotateCw v-if="stoppingIds[currentTarget.id] === 'stop'" class="w-3.5 h-3.5 animate-spin" />
                  <Square v-else class="w-3.5 h-3.5" />
                  {{ t("btn_stop") }}
                </button>
                <button
                  @click="handleForceStop(currentTarget)"
                  :disabled="Boolean(stoppingIds[currentTarget.id] || launchingIds[currentTarget.id])"
                  class="px-3.5 py-2 text-xs font-medium rounded-lg border border-rose-400/80 dark:border-rose-700 bg-rose-50 dark:bg-rose-950/50 text-rose-600 dark:text-rose-400 hover:bg-rose-600 hover:text-white dark:hover:bg-rose-700 dark:hover:text-white disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5 whitespace-nowrap transition"
                  :title="t('btn_force_kill_tip')"
                >
                  <RotateCw v-if="stoppingIds[currentTarget.id] === 'force'" class="w-3.5 h-3.5 animate-spin" />
                  <OctagonX v-else class="w-3.5 h-3.5" />
                  {{ t("btn_force_kill") }}
                </button>
              </template>

              <!-- Diagnostics Button -->
              <button
                @click="handleRunDiagnostics(currentTarget)"
                :disabled="isRunningDiag"
                class="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 flex items-center gap-1.5 whitespace-nowrap transition disabled:opacity-50 disabled:cursor-not-allowed"
              >
                <Activity :class="['w-3.5 h-3.5 text-sky-500', isRunningDiag ? 'animate-spin' : '']" />
                {{ isRunningDiag ? t("diag_running") : t("btn_diagnostics") }}
              </button>

              <!-- Desktop Shortcut -->
              <button
                @click="handleCreateShortcut(currentTarget)"
                class="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 flex items-center gap-1.5 whitespace-nowrap transition"
                :title="t('btn_shortcut_tip')"
              >
                <ExternalLink class="w-3.5 h-3.5 text-indigo-500" />
                {{ t("btn_shortcut") }}
              </button>

              <!-- Delete Custom App -->
              <button
                v-if="!currentTarget.builtin"
                @click="handlePromptRemoveCustomApp(currentTarget)"
                class="p-2 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition"
                :title="t('btn_remove_app')"
              >
                <Trash2 class="w-4 h-4" />
              </button>
            </div>
          </div>

          <!-- Card 1: 路由代理模式 (Routing Mode) -->
          <div class="p-4 rounded-xl border border-slate-200/80 dark:border-slate-700/80 bg-slate-50/50 dark:bg-slate-900/30 space-y-3">
            <div class="flex items-center justify-between">
              <div class="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-200">
                <Sliders class="w-4 h-4 text-sky-500" />
                <span>{{ t("section_routing_mode") }}</span>
              </div>

              <!-- Proxied vs Direct Segmented Toggle -->
              <div class="flex items-center bg-slate-200/80 dark:bg-slate-900 p-0.5 rounded-lg border border-slate-300/80 dark:border-slate-700">
                <button
                  @click="!currentTarget.proxy_enabled && toggleProxyMode(currentTarget)"
                  :class="['px-3 py-1 text-xs font-medium rounded-md transition', currentTarget.proxy_enabled ? 'bg-sky-600 text-white shadow-sm' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200']"
                >
                  {{ t("mode_proxied") }}
                </button>
                <button
                  @click="currentTarget.proxy_enabled && toggleProxyMode(currentTarget)"
                  :class="['px-3 py-1 text-xs font-medium rounded-md transition', !currentTarget.proxy_enabled ? 'bg-slate-600 text-white shadow-sm' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200']"
                >
                  {{ t("mode_direct") }}
                </button>
              </div>
            </div>

            <p class="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              {{ currentTarget.proxy_enabled ? t("mode_proxied_desc") : t("mode_direct_desc") }}
              <span v-if="currentTarget.proxy_enabled" class="font-mono text-sky-600 dark:text-sky-400 ml-1">
                ({{ settings.proxy.scheme }}://{{ settings.proxy.host }}:{{ settings.proxy.port }})
              </span>
            </p>
          </div>

          <!-- Card 2: 目标程序路径 (Executable Path) -->
          <div class="p-4 rounded-xl border border-slate-200/80 dark:border-slate-700/80 bg-slate-50/50 dark:bg-slate-900/30 space-y-3">
            <div class="flex items-center justify-between">
              <div class="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-200">
                <Folder class="w-4 h-4 text-indigo-500" />
                <span>{{ t("section_exe_path") }}</span>
              </div>
              <button
                v-if="currentTarget.builtin"
                @click="handleAutoDetect(currentTarget.id)"
                class="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 transition shadow-xs"
              >
                <Search class="w-3.5 h-3.5" /> {{ t("btn_detect") }}
              </button>
            </div>

            <div class="flex items-center gap-2">
              <input
                v-model="currentTarget.exe_path"
                type="text"
                :placeholder="t('path_not_found')"
                class="flex-1 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none text-slate-700 dark:text-slate-200"
                @change="onTargetExeChange(currentTarget)"
              />
            </div>

            <!-- Probe URL Display -->
            <div v-if="currentTarget.probe_urls?.length" class="flex items-center gap-2 text-[11px] text-slate-400">
              <span>{{ t("probe_endpoint") }}:</span>
              <span class="font-mono text-slate-500 dark:text-slate-400">{{ currentTarget.probe_urls[0] }}</span>
            </div>
          </div>

          <!-- Card: 解除地区限制 -->
          <div
            v-if="isSupportsRegionUnlock"
            class="p-4 rounded-xl border border-violet-200/80 dark:border-violet-900/50 bg-violet-50/40 dark:bg-violet-950/20 space-y-3"
          >
            <div class="flex items-start justify-between flex-wrap gap-3">
              <div class="flex items-start gap-2.5 min-w-0">
                <div class="w-7 h-7 rounded-lg bg-violet-500/10 dark:bg-violet-400/10 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                  <ShieldOff class="w-4 h-4" />
                </div>
                <div class="min-w-0">
                  <div class="flex items-center gap-2 flex-wrap">
                    <span class="text-xs font-bold text-slate-800 dark:text-slate-200">{{ t("section_region_unlock") }}</span>
                    <span
                      :class="[
                        'text-[10px] font-medium px-1.5 py-0.5 rounded border',
                        eligibility?.status === 'patched'
                          ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-800'
                          : eligibility?.status === 'unpatched'
                          ? 'bg-amber-100 dark:bg-amber-950 text-amber-700 dark:text-amber-300 border-amber-300 dark:border-amber-800'
                          : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                      ]"
                    >
                      {{ isLoadingEligibility ? t("region_status_checking") : regionStatusText(eligibility?.status) }}
                    </span>
                  </div>
                  <p class="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed mt-1">
                    {{ eligibility?.message || t("region_unlock_desc") }}
                  </p>
                </div>
              </div>

              <div class="flex items-center gap-1.5 shrink-0">
                <button
                  @click="handleEligibilityPatch()"
                  :disabled="isPatchingEligibility || isLoadingEligibility || eligibility?.status === 'patched' || eligibility?.status === 'unknown' || eligibility?.status === 'missing'"
                  class="px-2.5 py-1 text-xs font-semibold rounded-lg bg-violet-600 hover:bg-violet-700 text-white flex items-center gap-1 transition shadow-xs disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <RotateCw v-if="isPatchingEligibility" class="w-3.5 h-3.5 animate-spin" />
                  <ShieldOff v-else class="w-3.5 h-3.5" />
                  <span>{{ t("btn_region_unlock") }}</span>
                </button>
                <button
                  @click="handleEligibilityRestore()"
                  :disabled="isPatchingEligibility || isLoadingEligibility || !eligibility?.backup_path"
                  class="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 transition disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {{ t("btn_region_restore") }}
                </button>
              </div>
            </div>

            <div v-if="eligibility?.targets?.length" class="text-[11px] text-slate-500 dark:text-slate-400 space-y-1.5 pt-1 border-t border-violet-200/50 dark:border-violet-900/40">
              <p class="font-medium text-slate-600 dark:text-slate-300">{{ t("region_targets_label") }} ({{ eligibility.targets.length }}):</p>
              <div
                v-for="item in eligibility.targets"
                :key="item.target_path + item.kind"
                class="flex items-center gap-2 min-w-0"
              >
                <span
                  :class="[
                    'text-[10px] font-medium px-1.5 py-0.5 rounded border shrink-0',
                    item.status === 'patched'
                      ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 border-emerald-300 dark:border-emerald-800'
                      : item.status === 'unpatched'
                      ? 'bg-amber-100 dark:bg-amber-950 text-amber-700 dark:text-amber-300 border-amber-300 dark:border-amber-800'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                  ]"
                >
                  {{ regionStatusText(item.status) }}
                </span>
                <span class="font-medium text-slate-700 dark:text-slate-200 shrink-0">{{ item.label }}</span>
                <span
                  v-if="item.backup_path"
                  :title="`${t('region_backup_label')}: ${item.backup_path}`"
                  class="text-[10px] font-medium px-1.5 py-0.5 rounded border shrink-0 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700"
                >
                  {{ t("region_backed_up_badge") }}
                </span>
                <span class="font-mono text-slate-400 truncate" :title="item.backup_path ? `${item.target_path} (${t('region_backup_label')}: ${item.backup_path})` : item.target_path">
                  {{ item.target_path }}
                </span>
              </div>
            </div>
            <div v-else-if="eligibility?.target_path" class="text-[11px] text-slate-400 space-y-1">
              <p class="font-mono truncate" :title="eligibility.target_path">
                {{ t("region_target_label") }}: {{ eligibility.target_path }}
              </p>
              <p v-if="eligibility.backup_path" class="font-mono truncate" :title="eligibility.backup_path">
                {{ t("region_backup_label") }}: {{ eligibility.backup_path }}
              </p>
            </div>
          </div>

          <!-- Card: 多账号与配额管理 (Account & Quota Management) -->
          <div
            v-if="isSupportsAccounts"
            class="p-4 rounded-xl border border-sky-200/80 dark:border-sky-900/60 bg-gradient-to-b from-sky-50/40 to-white dark:from-slate-900/60 dark:to-slate-900/30 space-y-4 shadow-xs"
          >
            <!-- Card Header: Title & Actions -->
            <div class="flex items-center justify-between flex-wrap gap-2">
              <div class="flex items-center gap-2">
                <div class="w-7 h-7 rounded-lg bg-sky-500/10 dark:bg-sky-400/10 flex items-center justify-center text-sky-600 dark:text-sky-400">
                  <Users class="w-4 h-4" />
                </div>
                <div>
                  <div class="flex items-center gap-2">
                    <span class="text-xs font-bold text-slate-800 dark:text-slate-200">{{ t("section_accounts") }}</span>
                    <span class="text-[10px] font-mono px-1.5 py-0.5 rounded-full bg-sky-100 dark:bg-sky-950 text-sky-700 dark:text-sky-300">
                      {{ accounts.length }}
                    </span>
                  </div>
                  <p class="text-[11px] text-slate-400 leading-none mt-0.5">{{ t("section_accounts_desc") }}</p>
                </div>
              </div>

              <!-- Top Toolbar Actions -->
              <div class="flex items-center gap-1.5 flex-wrap">
                <!-- Refresh Quota -->
                <button
                  @click="handleRefreshQuota()"
                  :disabled="isRefreshingQuota || isResettingLogin || accounts.length === 0"
                  class="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 flex items-center gap-1 transition shadow-xs disabled:opacity-50 disabled:cursor-not-allowed"
                  :title="t('btn_refresh_quota')"
                >
                  <RefreshCw :class="['w-3.5 h-3.5 text-sky-500', isRefreshingQuota ? 'animate-spin' : '']" />
                  <span>{{ t("btn_refresh_quota") }}</span>
                </button>

                <!-- Import Active Account -->
                <button
                  @click="handleImportCurrentAccount()"
                  :disabled="isLoadingAccounts || isResettingLogin"
                  class="px-2.5 py-1 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white flex items-center gap-1 transition shadow-xs disabled:opacity-50"
                  :title="t('btn_import_active_account')"
                >
                  <RotateCw v-if="isLoadingAccounts" class="w-3.5 h-3.5 animate-spin" />
                  <UserCheck v-else class="w-3.5 h-3.5" />
                  <span>{{ t("btn_import_active_account") }}</span>
                </button>

                <!-- OAuth Browser Login -->
                <button
                  @click="openAddAccountModal('oauth', true)"
                  :disabled="isResettingLogin"
                  class="px-2.5 py-1 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white flex items-center gap-1 transition shadow-xs disabled:opacity-50 disabled:cursor-not-allowed"
                  :title="t('btn_oauth_login')"
                >
                  <Globe class="w-3.5 h-3.5" />
                  <span>{{ t("btn_oauth_login") }}</span>
                </button>

                <!-- Add Account (Manual / OAuth Modal) -->
                <button
                  @click="openAddAccountModal('manual', false)"
                  :disabled="isResettingLogin"
                  class="px-2.5 py-1 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 flex items-center gap-1 transition shadow-xs disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  <PlusCircle class="w-3.5 h-3.5 text-indigo-500" />
                  <span>{{ t("btn_add_account") }}</span>
                </button>

                <!-- Reset App Login State (All supported apps) -->
                <button
                  v-if="isSupportsResetLogin"
                  @click="requestResetLogin(currentTarget)"
                  :disabled="isResettingLogin"
                  class="px-2.5 py-1 text-xs font-medium rounded-lg border border-amber-300 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 flex items-center gap-1 transition disabled:opacity-50 disabled:cursor-not-allowed"
                  :title="t('btn_reset_login_tip')"
                >
                  <RotateCw v-if="isResettingLogin" class="w-3.5 h-3.5 animate-spin text-amber-500" />
                  <LogOut v-else class="w-3.5 h-3.5 text-amber-500" />
                  <span>{{ t("btn_reset_login") }}</span>
                </button>
              </div>
            </div>

            <!-- Active Account Card & Quota Display -->
            <div v-if="activeAccount" class="space-y-3">
              <!-- Active Account Banner -->
              <div class="p-3 rounded-lg border border-emerald-200/80 dark:border-emerald-800/60 bg-emerald-50/40 dark:bg-emerald-950/20 flex items-center justify-between flex-wrap gap-2">
                <div class="flex items-center gap-3">
                  <div class="w-8 h-8 rounded-full bg-emerald-600 text-white font-bold flex items-center justify-center text-xs shadow-xs">
                    {{ activeAccount.name.slice(0, 2).toUpperCase() }}
                  </div>
                  <div>
                    <div class="flex items-center gap-2 flex-wrap">
                      <span class="text-xs font-bold text-slate-800 dark:text-slate-100">{{ activeAccount.name }}</span>
                      <span class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-900/60 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-700/80">
                        {{ t("active_account_badge") }}
                      </span>
                      <span v-if="activeAccount.plan_type" class="text-[10px] font-semibold px-2 py-0.5 rounded bg-indigo-100 dark:bg-indigo-950 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800">
                        {{ activeAccount.plan_type }}
                      </span>
                      <span
                        v-if="activeAntigravityQuotaView?.aiCredits"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-800"
                      >
                        {{ t("quota_ai_credits") }}: {{ activeAntigravityQuotaView.aiCredits }}
                      </span>
                      <span
                        v-if="activeAntigravityQuotaView && (activeAntigravityQuotaView.isForbidden || activeAntigravityQuotaView.isNeedsReauth)"
                        class="text-[10px] font-semibold px-2 py-0.5 rounded bg-rose-100 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800"
                      >
                        {{ t("quota_forbidden_badge") }}
                      </span>

                      <!-- Factory Session Token Expiry Badge -->
                      <template v-if="activeAccount.quota?.extra_info?.['token_expires_at']">
                        <span
                          v-if="activeAccount.quota.extra_info['token_is_expired'] === 'true'"
                          class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-rose-100 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border border-rose-300 dark:border-rose-800/80 flex items-center gap-1"
                          :title="`令牌到期时间: ${activeAccount.quota.extra_info['token_expires_at']}`"
                        >
                          <AlertCircle class="w-3 h-3 text-rose-500 shrink-0" />
                          <span>{{ t("token_status_expired") }}</span>
                        </span>
                        <span
                          v-else
                          class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border border-slate-300 dark:border-slate-700 flex items-center gap-1"
                          :title="`令牌到期时间: ${activeAccount.quota.extra_info['token_expires_at']}`"
                        >
                          <Key class="w-3 h-3 text-slate-400 shrink-0" />
                          <span>{{ t("token_status_valid") }}: {{ activeAccount.quota.extra_info['token_status'] }}</span>
                        </span>
                      </template>

                      <!-- ChatGPT Subscription Expiry Badge (when fallback view is shown; ChatgptQuotaPanel renders full live strip) -->
                      <template v-if="!activeChatgptQuotaView && activeAccount.quota?.extra_info?.['subscription_expires_at']">
                        <span
                          v-if="activeAccount.quota.extra_info['subscription_is_expired'] === 'true'"
                          class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-rose-100 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border border-rose-300 dark:border-rose-800/80 flex items-center gap-1"
                          :title="`订阅到期时间: ${activeAccount.quota.extra_info['subscription_expires_at']}`"
                        >
                          <AlertCircle class="w-3 h-3 text-rose-500 shrink-0" />
                          <span>{{ t("subscription_expired") }}: {{ activeAccount.quota.extra_info['subscription_expires_at'].slice(0, 10) }}</span>
                        </span>
                        <span
                          v-else
                          class="text-[10px] font-medium px-2 py-0.5 rounded-full bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800/60 flex items-center gap-1"
                          :title="`订阅到期时间: ${activeAccount.quota.extra_info['subscription_expires_at']}`"
                        >
                          <Calendar class="w-3 h-3 text-indigo-500 shrink-0" />
                          <span>{{ t("subscription_valid_until") }}: {{ activeAccount.quota.extra_info['subscription_expires_at'].slice(0, 10) }}</span>
                        </span>
                      </template>
                    </div>
                    <p class="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono">
                      {{ activeAccount.email || activeAccount.account_id || "本地凭证" }}
                    </p>
                  </div>
                </div>

                <div class="flex items-center gap-3 text-[11px] text-slate-400 font-mono">
                  <span v-if="activeAccount.quota?.fetched_at">
                    {{ t("btn_refresh_quota") }}: {{ activeAccount.quota.fetched_at }}
                  </span>
                </div>
              </div>

              <!-- Antigravity Quota View (Buckets + Stale/Reauth Warning + Model Details) -->
              <AntigravityQuotaPanel
                v-if="activeAntigravityQuotaView"
                :view="activeAntigravityQuotaView"
                :format-countdown="formatCountdown"
                @open-validation-url="openValidationUrl"
                @copy-validation-url="copyValidationUrl"
              />

              <!-- ChatGPT Quota View (5h/7d Windows + Live Subscription + Reset Credits) -->
              <ChatgptQuotaPanel
                v-else-if="activeChatgptQuotaView"
                :view="activeChatgptQuotaView"
                :format-countdown="formatCountdown"
                :is-consuming-credit="isConsumingResetCredit"
                :now-ms="nowMs"
                @consume-reset-credit="handleConsumeResetCredit"
              />

              <!-- Quota Windows Grid (Other Providers) -->
              <div v-else-if="activeAccount.quota?.windows?.length" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                <div
                  v-for="(w, idx) in activeAccount.quota.windows"
                  :key="idx"
                  class="p-3.5 rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white dark:bg-slate-800/80 flex flex-col justify-between space-y-2.5 shadow-2xs hover:border-slate-300 dark:hover:border-slate-600 transition"
                >
                  <div class="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-1">
                    <span class="text-xs font-bold text-slate-800 dark:text-slate-100 break-words leading-snug" :title="w.name">
                      {{ w.name }}
                    </span>
                    <span v-if="w.used_percent !== undefined && w.used_percent !== null && w.remaining_percent !== undefined && w.remaining_percent !== null" class="text-xs font-bold font-mono shrink-0 whitespace-nowrap ml-auto">
                      <span class="text-amber-600 dark:text-amber-400">{{ w.used_percent }}% {{ t("quota_used") }}</span>
                      <span class="text-slate-300 dark:text-slate-600 mx-1">/</span>
                      <span class="text-sky-600 dark:text-sky-400">{{ w.remaining_percent }}% {{ t("quota_remaining") }}</span>
                    </span>
                    <span v-else-if="w.remaining_percent !== undefined && w.remaining_percent !== null" class="text-xs font-bold font-mono text-sky-600 dark:text-sky-400 shrink-0 whitespace-nowrap pt-0.5">
                      {{ w.remaining_percent }}% {{ t("quota_remaining") }}
                    </span>
                    <span v-else-if="w.used_percent !== undefined && w.used_percent !== null" class="text-xs font-bold font-mono text-amber-600 dark:text-amber-400 shrink-0 whitespace-nowrap pt-0.5">
                      {{ w.used_percent }}% {{ t("quota_used") }}
                    </span>
                  </div>

                  <!-- Progress Bar -->
                  <div v-if="w.remaining_percent != null || w.used_percent != null" class="w-full bg-slate-100 dark:bg-slate-700 h-2 rounded-full overflow-hidden">
                    <div
                      class="h-full rounded-full transition-all duration-300"
                      :class="[
                        (w.remaining_percent ?? (100 - (w.used_percent || 0))) > 40
                          ? 'bg-emerald-500'
                          : (w.remaining_percent ?? (100 - (w.used_percent || 0))) > 15
                          ? 'bg-amber-500'
                          : 'bg-rose-500'
                      ]"
                      :style="{ width: `${w.remaining_percent ?? (100 - (w.used_percent || 0))}%` }"
                    ></div>
                  </div>

                  <!-- Reset Information -->
                  <div class="flex items-center justify-between text-[11px] text-slate-400 pt-1.5 border-t border-slate-100 dark:border-slate-700/50">
                    <div class="flex items-center gap-1.5 text-slate-500 dark:text-slate-400" :title="w.resets_at ? `重置/到期时间: ${w.resets_at}` : undefined">
                      <Clock class="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span v-if="w.reset_in_seconds && w.reset_in_seconds > 0" class="font-mono text-sky-600 dark:text-sky-400 font-semibold">
                        {{ formatCountdown(w.reset_in_seconds) }}
                      </span>
                      <span v-else>--</span>
                    </div>

                    <span v-if="w.resets_at" class="font-mono text-[10px] text-slate-400 shrink-0 ml-auto whitespace-nowrap" :title="`到期/重置时间: ${w.resets_at}`">
                      {{ w.resets_at }}
                    </span>
                  </div>

                  <!-- Detail Description -->
                  <p v-if="w.detail" class="text-[11px] text-slate-500 dark:text-slate-400 leading-snug line-clamp-2" :title="w.detail">
                    {{ w.detail }}
                  </p>
                </div>
              </div>
            </div>

            <!-- Empty State if no saved accounts -->
            <div
              v-else-if="accounts.length === 0"
              class="py-6 px-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 text-center space-y-2 bg-white/60 dark:bg-slate-800/40"
            >
              <Users class="w-8 h-8 text-slate-300 dark:text-slate-600 mx-auto" />
              <p class="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                {{ t("no_accounts_tip") }}
              </p>
              <div class="flex items-center justify-center gap-2 pt-1">
                <button
                  @click="handleImportCurrentAccount()"
                  class="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white inline-flex items-center gap-1.5 shadow-sm transition"
                >
                  <UserCheck class="w-3.5 h-3.5" />
                  {{ t("btn_import_active_account") }}
                </button>
                <button
                  @click="openAddAccountModal('oauth', true)"
                  class="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white inline-flex items-center gap-1.5 shadow-sm transition"
                >
                  <Globe class="w-3.5 h-3.5" />
                  {{ t("btn_oauth_login") }}
                </button>
              </div>
            </div>

            <!-- Hint when saved accounts exist, but none is currently active -->
            <div
              v-else
              class="px-3.5 py-2.5 rounded-lg border border-amber-200/80 dark:border-amber-800/50 bg-amber-50/50 dark:bg-amber-950/20 text-xs text-amber-700 dark:text-amber-300 flex items-center gap-2"
            >
              <Info class="w-4 h-4 shrink-0 text-amber-500" />
              <span class="leading-relaxed">{{ t("no_active_account_tip") }}</span>
            </div>

            <!-- Saved Accounts List Section -->
            <div v-if="accounts.length > 0" class="space-y-2 pt-2 border-t border-slate-200/60 dark:border-slate-700/60">
              <div class="flex items-center justify-between">
                <span class="text-[11px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                  {{ t("saved_accounts_list") }} ({{ accounts.length }})
                </span>
              </div>

              <div class="space-y-1.5">
                <div
                  v-for="acct in accounts"
                  :key="acct.id"
                  :class="[
                    'p-2.5 rounded-lg border text-xs flex items-center justify-between transition',
                    acct.is_active
                      ? 'bg-sky-50/60 dark:bg-sky-950/30 border-sky-300 dark:border-sky-800/80 shadow-xs'
                      : 'bg-white dark:bg-slate-800/80 border-slate-200/80 dark:border-slate-700/80 hover:bg-slate-50 dark:hover:bg-slate-750'
                  ]"
                >
                  <div class="flex items-center gap-2.5 min-w-0 pr-2">
                    <!-- Dot / Avatar -->
                    <span
                      :class="[
                        'w-2 h-2 rounded-full shrink-0',
                        acct.is_active ? 'bg-emerald-500 ring-2 ring-emerald-200 dark:ring-emerald-900' : 'bg-slate-300 dark:bg-slate-600'
                      ]"
                    ></span>

                    <div class="min-w-0">
                      <div class="flex items-center gap-1.5">
                        <span class="font-semibold text-slate-800 dark:text-slate-200 truncate">{{ acct.name }}</span>
                        <span v-if="acct.is_active" class="text-[9px] font-medium px-1.5 py-0.2 rounded bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800">
                          {{ t("active_account_badge") }}
                        </span>
                        <span v-if="acct.plan_type" class="text-[9px] px-1.5 py-0.2 rounded bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 border border-indigo-200 dark:border-indigo-800 font-mono">
                          {{ acct.plan_type }}
                        </span>
                        <span v-if="acct.quota?.extra_info?.['token_is_expired'] === 'true' || acct.quota?.extra_info?.['subscription_is_expired'] === 'true'" class="text-[9px] font-medium px-1.5 py-0.2 rounded bg-rose-100 dark:bg-rose-950 text-rose-700 dark:text-rose-300 border border-rose-300 dark:border-rose-800">
                          {{ t("badge_expired") }}
                        </span>
                        <span v-if="acct.quota?.provider === 'antigravity' && (acct.quota?.extra_info?.['is_forbidden'] === 'true' || isAntigravityAccountNeedsReauth(acct))" class="text-[9px] font-medium px-1.5 py-0.2 rounded bg-rose-100 dark:bg-rose-950 text-rose-700 dark:text-rose-300 border border-rose-300 dark:border-rose-800">
                          {{ t("quota_forbidden_badge") }}
                        </span>
                      </div>
                      <p class="text-[11px] text-slate-400 font-mono truncate">
                        {{ acct.email || acct.account_id || t("unbound_email") }}
                      </p>
                      <div
                        v-if="antigravityMiniPillsByAccountId[acct.id]?.length"
                        class="flex items-center gap-1 flex-wrap mt-1"
                      >
                        <span
                          v-for="pill in antigravityMiniPillsByAccountId[acct.id]"
                          :key="pill.key"
                          :class="[
                            'text-[10px] font-mono px-1.5 py-0.5 rounded border',
                            pill.blockedByWeekly || pill.quotaClass === 'low'
                              ? 'bg-rose-50 dark:bg-rose-950/40 text-rose-600 dark:text-rose-400 border-rose-200 dark:border-rose-800/70'
                              : pill.quotaClass === 'medium'
                              ? 'bg-amber-50 dark:bg-amber-950/40 text-amber-600 dark:text-amber-400 border-amber-200 dark:border-amber-800/70'
                              : pill.quotaClass === 'high'
                              ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-600 dark:text-emerald-400 border-emerald-200 dark:border-emerald-800/70'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                          ]"
                          :title="pill.blockedByWeekly ? t('quota_weekly_limit_reached') : undefined"
                        >
                          {{ pill.shortLabel }} {{ pill.percentageText }}
                        </span>
                      </div>
                      <div
                        v-else-if="
                          chatgptMiniPillsByAccountId[acct.id]?.length ||
                          chatgptViewsByAccountId[acct.id]?.subscription.source !== 'none' ||
                          chatgptViewsByAccountId[acct.id]?.subscription.refreshError ||
                          chatgptViewsByAccountId[acct.id]?.errorMessage
                        "
                        class="flex items-center gap-1 flex-wrap mt-1"
                      >
                        <span
                          v-for="pill in chatgptMiniPillsByAccountId[acct.id]"
                          :key="pill.key"
                          :class="[
                            'text-[10px] font-mono px-1.5 py-0.5 rounded border',
                            pill.quotaClass === 'low'
                              ? 'bg-rose-50 dark:bg-rose-950/40 text-rose-600 dark:text-rose-400 border-rose-200 dark:border-rose-800/70'
                              : pill.quotaClass === 'medium'
                              ? 'bg-amber-50 dark:bg-amber-950/40 text-amber-600 dark:text-amber-400 border-amber-200 dark:border-amber-800/70'
                              : pill.quotaClass === 'high'
                              ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-600 dark:text-emerald-400 border-emerald-200 dark:border-emerald-800/70'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                          ]"
                          :title="pill.stale ? t('quota_cached_refresh_failed') : undefined"
                        >
                          {{ pill.shortLabel }} {{ pill.percentageText }}<template v-if="pill.stale"> *</template>
                        </span>
                        <span
                          v-if="chatgptViewsByAccountId[acct.id]?.subscription.planType?.toLowerCase() === 'free'"
                          class="text-[10px] px-1.5 py-0.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                        >
                          {{ t("chatgpt_sub_free") }}
                        </span>
                        <span
                          v-else-if="chatgptViewsByAccountId[acct.id]?.subscription.isActive === false"
                          class="text-[10px] px-1.5 py-0.5 rounded border border-rose-200 dark:border-rose-800/70 bg-rose-50 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400"
                        >
                          {{ t("chatgpt_sub_inactive") }}
                        </span>
                        <span
                          v-else-if="chatgptViewsByAccountId[acct.id]?.subscription.expiresDate"
                          class="text-[10px] font-mono px-1.5 py-0.5 rounded border border-indigo-200 dark:border-indigo-800/70 bg-indigo-50/70 dark:bg-indigo-950/30 text-indigo-600 dark:text-indigo-300"
                        >
                          {{ chatgptViewsByAccountId[acct.id].subscription.expiresDate }}
                        </span>
                        <span
                          v-if="chatgptViewsByAccountId[acct.id]?.subscription.isDelinquent"
                          class="text-[10px] px-1.5 py-0.5 rounded border border-rose-300 dark:border-rose-800 bg-rose-100 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300"
                        >
                          {{ t("chatgpt_sub_delinquent") }}
                        </span>
                        <span
                          v-if="chatgptViewsByAccountId[acct.id]?.isStale || chatgptViewsByAccountId[acct.id]?.subscription.isStale || chatgptViewsByAccountId[acct.id]?.subscription.refreshError"
                          class="text-[10px] px-1.5 py-0.5 rounded border border-amber-200 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/30 text-amber-600 dark:text-amber-400"
                          :title="chatgptViewsByAccountId[acct.id]?.errorMessage || chatgptViewsByAccountId[acct.id]?.subscription.refreshError"
                        >
                          {{ t("chatgpt_sub_needs_update") }}
                        </span>
                      </div>
                    </div>
                  </div>

                  <!-- Actions -->
                  <div class="flex items-center gap-1.5 shrink-0">
                    <button
                      v-if="!acct.is_active"
                      @click="requestSwitchAccount(acct)"
                      :disabled="isSwitchingAccount || isResettingLogin"
                      class="px-3 py-1 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white flex items-center gap-1 shadow-xs transition disabled:opacity-50"
                    >
                      <ArrowRightLeft class="w-3 h-3" />
                      <span>{{ t("btn_switch") }}</span>
                    </button>

                    <button
                      @click="openRenameAccountModal(acct)"
                      :disabled="isResettingLogin"
                      class="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 transition disabled:opacity-50"
                      :title="t('btn_edit_account_name')"
                    >
                      <Pencil class="w-3.5 h-3.5" />
                    </button>

                    <button
                      @click="handleRefreshQuota(acct.id)"
                      :disabled="isRefreshingQuota || isResettingLogin"
                      class="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 transition disabled:opacity-50"
                      :title="t('btn_refresh_quota')"
                    >
                      <RefreshCw class="w-3.5 h-3.5" />
                    </button>

                    <button
                      @click="requestDeleteAccount(acct)"
                      :disabled="isDeletingAccount || isResettingLogin"
                      class="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 transition disabled:opacity-50"
                      :title="t('btn_delete')"
                    >
                      <Trash2 class="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </div>

          <!-- Card: 应用登录状态 (For apps without multi-account list, e.g. Gemini Desktop) -->
          <div
            v-else-if="isSupportsResetLogin"
            class="p-4 rounded-xl border border-amber-200/80 dark:border-amber-900/50 bg-amber-50/30 dark:bg-amber-950/15 space-y-2"
          >
            <div class="flex items-center justify-between flex-wrap gap-2">
              <div class="flex items-center gap-2.5">
                <div class="w-7 h-7 rounded-lg bg-amber-500/10 dark:bg-amber-400/10 flex items-center justify-center text-amber-600 dark:text-amber-400">
                  <LogOut class="w-4 h-4" />
                </div>
                <div>
                  <span class="text-xs font-bold text-slate-800 dark:text-slate-200 block">{{ t("section_login_state") }}</span>
                  <p class="text-[11px] text-slate-500 dark:text-slate-400 leading-snug mt-0.5">
                    {{ t("gemini_reset_login_desc") }}
                  </p>
                </div>
              </div>

              <button
                @click="requestResetLogin(currentTarget)"
                :disabled="isResettingLogin"
                class="px-3 py-1.5 text-xs font-medium rounded-lg border border-amber-300 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/60 flex items-center gap-1.5 transition shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
                :title="t('btn_reset_login_tip')"
              >
                <RotateCw v-if="isResettingLogin" class="w-3.5 h-3.5 animate-spin text-amber-500" />
                <LogOut v-else class="w-3.5 h-3.5 text-amber-500" />
                <span>{{ t("btn_reset_login") }}</span>
              </button>
            </div>
          </div>


          <!-- Card 3: 运行监控与进程信息 (Process Monitoring & Runtime Info) -->
          <div class="p-4 rounded-xl border border-slate-200/80 dark:border-slate-700/80 bg-slate-50/50 dark:bg-slate-900/30 space-y-3">
            <div class="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-200">
              <Cpu class="w-4 h-4 text-emerald-500" />
              <span>{{ t("section_process_info") }}</span>
            </div>

            <div v-if="isCurrentTargetRunning" class="space-y-2.5">
              <div class="grid grid-cols-2 gap-3 text-xs">
                <div class="p-2.5 rounded-lg bg-white dark:bg-slate-800 border border-slate-200/60 dark:border-slate-700/60">
                  <span class="text-slate-400 block text-[11px] mb-1">{{ t("process_pid") }}</span>
                  <span class="font-mono font-bold text-slate-800 dark:text-slate-200">
                    {{ currentTargetStatus?.pids?.join(", ") || "N/A" }}
                  </span>
                </div>
                <div class="p-2.5 rounded-lg bg-white dark:bg-slate-800 border border-slate-200/60 dark:border-slate-700/60">
                  <span class="text-slate-400 block text-[11px] mb-1">{{ t("process_matched_proxy") }}</span>
                  <span class="font-mono font-bold text-emerald-600 dark:text-emerald-400">
                    {{ currentTargetStatus?.matched_proxy || "DIRECT" }}
                  </span>
                </div>
              </div>
            </div>

            <div v-else class="text-xs text-slate-400 dark:text-slate-500 py-1 flex items-center gap-2">
              <span class="w-1.5 h-1.5 rounded-full bg-slate-300 dark:bg-slate-600"></span>
              <span>{{ t("app_stopped_idle_tip") }}</span>
            </div>

            <!-- Merged: 进程启动命令与参数 (Process Launch Command & Arguments) -->
            <div class="border-t border-slate-200/70 dark:border-slate-700/70 pt-3 space-y-2.5">
              <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-2 text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                  <Terminal class="w-3.5 h-3.5 text-emerald-500" />
                  <span>{{ t("process_cmdline") }}</span>
                  <span
                    :class="[
                      'text-[10px] font-medium px-1.5 py-0.5 rounded border',
                      isLaunchArgsCustom
                        ? 'bg-amber-100/80 dark:bg-amber-950/60 text-amber-700 dark:text-amber-300 border-amber-300/80 dark:border-amber-800'
                        : 'bg-slate-200/70 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-300/60 dark:border-slate-700',
                    ]"
                  >
                    {{ isLaunchArgsCustom ? t("launch_args_custom_badge") : t("launch_args_default_badge") }}
                  </span>
                </div>

                <div class="flex items-center gap-1.5">
                  <button
                    v-if="hasLaunchArgsDraftChanges"
                    @mousedown.prevent
                    @click="saveTargetLaunchArgs(currentTarget)"
                    class="px-2.5 py-1 text-[11px] font-medium rounded-lg bg-sky-600 hover:bg-sky-700 text-white flex items-center gap-1 transition shadow-xs"
                  >
                    <Check class="w-3 h-3" /> {{ t("btn_apply_launch_args") }}
                  </button>
                  <button
                    v-if="isLaunchArgsCustom"
                    @mousedown.prevent
                    @click="resetTargetLaunchArgs(currentTarget)"
                    class="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 transition shadow-xs"
                  >
                    <RotateCw class="w-3 h-3" /> {{ t("btn_reset_default") }}
                  </button>
                </div>
              </div>

              <textarea
                v-model="launchArgsDraft"
                rows="3"
                spellcheck="false"
                :placeholder="t('launch_args_placeholder')"
                class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none text-slate-700 dark:text-slate-200 resize-y leading-relaxed"
                @blur="saveTargetLaunchArgs(currentTarget)"
              ></textarea>

              <p
                v-if="launchArgsHasUnclosedQuote"
                class="text-[11px] text-amber-600 dark:text-amber-400 flex items-center gap-1.5"
              >
                <AlertTriangle class="w-3.5 h-3.5 shrink-0" />
                <span>{{ t("launch_args_unclosed_quote_warn") }}</span>
              </p>

              <p class="text-[11px] text-slate-400 dark:text-slate-500 leading-relaxed">
                {{ isLaunchArgsCustom ? t("launch_args_desc_custom") : t("launch_args_desc_default") }}
              </p>

              <div
                v-if="isCurrentTargetRunning && currentTargetStatus?.cmdline_preview"
                class="p-2.5 rounded-lg bg-slate-900 text-slate-300 font-mono text-[11px]"
              >
                <div class="text-[10px] text-slate-500 font-sans mb-1 flex items-center gap-1">
                  <Terminal class="w-3 h-3" />
                  {{ t("process_cmdline_running") }}
                </div>
                <div class="overflow-x-auto whitespace-nowrap select-text" :title="currentTargetStatus.cmdline_preview">
                  {{ currentTargetStatus.cmdline_preview }}
                </div>
              </div>
            </div>
          </div>
        </template>

        <!-- VIEW 3: Empty Fallback -->
        <div v-else class="flex-1 flex flex-col items-center justify-center text-slate-400 space-y-2">
          <Info class="w-8 h-8 text-slate-300 dark:text-slate-600" />
          <p class="text-xs">{{ t("no_app_selected") }}</p>
        </div>
      </main>
    </div>

    <!-- Diagnostics Modal -->
    <div
      v-if="diagModalOpen && activeDiagReport"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl shadow-2xl border border-slate-200 dark:border-slate-700 max-w-2xl w-full p-6 space-y-5 animate-in fade-in zoom-in-95 duration-150">
        <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700 pb-3">
          <div class="flex items-center gap-2 text-slate-900 dark:text-white font-bold text-base">
            <Activity class="w-5 h-5 text-sky-500" />
            <span>{{ activeDiagReport.app_name }} · {{ t("diag_title") }}</span>
          </div>
          <button @click="diagModalOpen = false" class="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            <X class="w-5 h-5" />
          </button>
        </div>

        <div class="space-y-3 max-h-[60vh] overflow-y-auto pr-1 select-text">
          <div
            v-for="(item, idx) in activeDiagReport.items"
            :key="idx"
            class="p-3.5 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-slate-900/40 space-y-1.5 select-text"
          >
            <div class="flex items-center justify-between">
              <span class="text-xs font-bold text-slate-800 dark:text-slate-200 select-text">{{ item.title }}</span>
              <span
                :class="[
                  'text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase select-none',
                  item.status === 'pass' ? 'bg-emerald-500/20 text-emerald-600 dark:text-emerald-400' : '',
                  item.status === 'warn' ? 'bg-amber-500/20 text-amber-600 dark:text-amber-400' : '',
                  item.status === 'fail' ? 'bg-rose-500/20 text-rose-600 dark:text-rose-400' : '',
                  item.status === 'skipped' ? 'bg-slate-500/20 text-slate-500' : '',
                ]"
              >
                {{ item.status }}
              </span>
            </div>
            <p class="text-xs text-slate-600 dark:text-slate-400 select-text">{{ item.summary }}</p>
            <ul v-if="item.details.length" class="text-[11px] font-mono text-slate-500 dark:text-slate-400 space-y-0.5 mt-1 border-t border-slate-200/50 dark:border-slate-800 pt-1.5 select-text">
              <li v-for="(d, dIdx) in item.details" :key="dIdx" class="select-text">{{ d }}</li>
            </ul>
          </div>
        </div>

        <div class="flex items-center justify-between border-t border-slate-100 dark:border-slate-700 pt-4">
          <button
            @click="copyReport"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-700/50 hover:bg-slate-100 text-slate-700 dark:text-slate-200 flex items-center gap-1.5 transition"
          >
            <Copy class="w-3.5 h-3.5" /> {{ t("diag_copy") }}
          </button>
          <button
            @click="diagModalOpen = false"
            class="px-4 py-1.5 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 transition"
          >
            {{ t("diag_close") }}
          </button>
        </div>
      </div>
    </div>

    <!-- Add Custom App Modal -->
    <div
      v-if="addModalOpen"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl shadow-2xl border border-slate-200 dark:border-slate-700 max-w-md w-full p-6 space-y-4 animate-in fade-in zoom-in-95 duration-150">
        <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700 pb-3">
          <h3 class="font-bold text-slate-900 dark:text-white text-base">{{ t("add_modal_title") }}</h3>
          <button @click="addModalOpen = false" class="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            <X class="w-5 h-5" />
          </button>
        </div>

        <div class="space-y-3">
          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">{{ t("app_name") }}</label>
            <input
              v-model="customAppForm.name"
              type="text"
              placeholder="e.g. Cursor / Windsurf"
              class="w-full text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2 focus:ring-2 focus:ring-sky-500 outline-none"
            />
          </div>

          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">{{ t("app_exe") }}</label>
            <input
              v-model="customAppForm.exe_path"
              type="text"
              placeholder="C:\Users\...\app.exe"
              class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2 focus:ring-2 focus:ring-sky-500 outline-none"
            />
          </div>

          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">{{ t("app_probe_url") }}</label>
            <input
              v-model="customAppForm.probe_url"
              type="text"
              :placeholder="t('app_probe_placeholder')"
              class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2 focus:ring-2 focus:ring-sky-500 outline-none"
            />
          </div>

          <div>
            <label class="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1">{{ t("app_launch_args") }}</label>
            <input
              v-model="customAppForm.launch_args"
              type="text"
              :placeholder="t('launch_args_placeholder')"
              class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2 focus:ring-2 focus:ring-sky-500 outline-none"
            />
          </div>

          <div class="flex items-center gap-2 pt-1">
            <input
              id="warnUnsaved"
              v-model="customAppForm.warn_unsaved"
              type="checkbox"
              class="rounded border-slate-300 text-sky-600 focus:ring-sky-500"
            />
            <label for="warnUnsaved" class="text-xs text-slate-600 dark:text-slate-400">{{ t("warn_unsaved") }}</label>
          </div>
        </div>

        <div class="flex items-center justify-end gap-2 border-t border-slate-100 dark:border-slate-700 pt-3">
          <button
            @click="addModalOpen = false"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="handleAddCustomApp"
            class="px-4 py-1.5 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700"
          >
            {{ t("btn_confirm") }}
          </button>
        </div>
      </div>
    </div>

    <!-- Confirm Stop Modal for warn_unsaved_on_kill -->
    <div
      v-if="confirmStopModal.open && confirmStopModal.target"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl shadow-2xl border border-amber-500/30 dark:border-amber-500/30 max-w-md w-full p-6 space-y-4 animate-in fade-in zoom-in-95 duration-150">
        <div class="flex items-center gap-2.5 text-amber-600 dark:text-amber-400 font-bold text-base">
          <AlertTriangle class="w-5 h-5" />
          <h3>{{ confirmStopModal.mode === 'force_stop' ? t("warn_force_stop_title") : t("warn_stop_title") }}</h3>
        </div>
        <p class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          {{ currentLang === 'en-US' && confirmStopModal.target.name_en ? confirmStopModal.target.name_en : confirmStopModal.target.name }}：
          {{ confirmStopModal.mode === 'force_stop' ? t("warn_force_stop_desc") : t("warn_stop_desc") }}
        </p>
        <div class="flex items-center justify-end gap-2 border-t border-slate-100 dark:border-slate-700 pt-3">
          <button
            @click="confirmStopModal.open = false"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700/50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            v-if="confirmStopModal.mode !== 'force_stop'"
            @click="confirmStopModal.mode === 'restart' ? executeLaunch(confirmStopModal.target, false) : executeStop(confirmStopModal.target, false)"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-sky-600 text-white hover:bg-sky-700 shadow-sm"
          >
            {{ t("btn_confirm_close") }}
          </button>
          <button
            @click="confirmStopModal.mode === 'restart' ? executeLaunch(confirmStopModal.target, true) : executeStop(confirmStopModal.target, true)"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-rose-600 text-white hover:bg-rose-700 shadow-sm"
          >
            {{ t("btn_force_kill") }}
          </button>
        </div>
      </div>
    </div>

    <!-- Confirm Remove Custom App Modal -->
    <div
      v-if="confirmRemoveModal.open"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-sm p-4"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl shadow-2xl border border-rose-500/30 max-w-md w-full p-6 space-y-4 animate-in fade-in zoom-in-95 duration-150">
        <div class="flex items-center gap-2.5 text-rose-600 dark:text-rose-400 font-bold text-base">
          <Trash2 class="w-5 h-5" />
          <h3>{{ t("confirm_remove_title") }}</h3>
        </div>
        <p class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          {{ confirmRemoveModal.appName }}：{{ t("confirm_remove_desc") }}
        </p>
        <div
          v-if="confirmRemoveModal.isRunning"
          class="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-600 dark:text-amber-400 text-xs flex items-center gap-2"
        >
          <AlertTriangle class="w-4 h-4 shrink-0" />
          <span>{{ t("confirm_remove_running_note") }}</span>
        </div>
        <div class="flex items-center justify-end gap-2 border-t border-slate-100 dark:border-slate-700 pt-3">
          <button
            @click="confirmRemoveModal.open = false"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700/50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="executeRemoveCustomApp"
            class="px-4 py-1.5 text-xs font-medium rounded-lg bg-rose-600 text-white hover:bg-rose-700 shadow-sm"
          >
            {{ t("btn_remove_app") }}
          </button>
        </div>
      </div>
    </div>

    <!-- Confirm Switch Account Modal -->
    <div
      v-if="confirmSwitchModal.open"
      class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl max-w-sm w-full p-5 space-y-4 shadow-xl border border-slate-200 dark:border-slate-700">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 rounded-full bg-sky-100 dark:bg-sky-900/60 flex items-center justify-center text-sky-600 shrink-0">
            <ArrowRightLeft class="w-5 h-5" />
          </div>
          <div>
            <h3 class="text-sm font-bold text-slate-900 dark:text-white">{{ t("confirm_switch_title") }}</h3>
            <p class="text-xs text-sky-600 dark:text-sky-400 font-semibold mt-0.5">{{ confirmSwitchModal.accountName }}</p>
          </div>
        </div>

        <p class="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
          {{ t("confirm_switch_desc") }}
        </p>

        <div class="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60">
          <button
            @click="confirmSwitchModal.open = false"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="executeSwitchAccount"
            :disabled="isSwitchingAccount"
            class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white flex items-center gap-1 shadow-sm transition disabled:opacity-50"
          >
            <RotateCw v-if="isSwitchingAccount" class="w-3.5 h-3.5 animate-spin" />
            <span>{{ t("btn_confirm") }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Confirm Delete Account Modal -->
    <div
      v-if="confirmDeleteAccountModal.open && confirmDeleteAccountModal.account"
      class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl max-w-md w-full p-5 space-y-4 shadow-xl border border-rose-500/30">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 rounded-full bg-rose-100 dark:bg-rose-950/60 flex items-center justify-center text-rose-600 dark:text-rose-400 shrink-0">
            <Trash2 class="w-5 h-5" />
          </div>
          <div class="min-w-0">
            <h3 class="text-sm font-bold text-slate-900 dark:text-white">{{ t("confirm_delete_account_title") }}</h3>
            <div class="flex items-center gap-1.5 mt-0.5 flex-wrap">
              <span class="text-xs text-rose-600 dark:text-rose-400 font-semibold truncate">
                {{ confirmDeleteAccountModal.account.name }}
              </span>
              <span
                v-if="confirmDeleteAccountModal.account.is_active"
                class="text-[9px] font-medium px-1.5 py-0.2 rounded bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 border border-emerald-300 dark:border-emerald-800"
              >
                {{ t("active_account_badge") }}
              </span>
            </div>
            <p
              v-if="confirmDeleteAccountModal.account.email || confirmDeleteAccountModal.account.account_id"
              class="text-[11px] text-slate-400 font-mono truncate"
            >
              {{ confirmDeleteAccountModal.account.email || confirmDeleteAccountModal.account.account_id }}
            </p>
          </div>
        </div>

        <p class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          {{ t("confirm_delete_account_desc") }}
        </p>

        <div
          v-if="confirmDeleteAccountModal.account.is_active"
          class="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs flex items-start gap-2"
        >
          <Info class="w-4 h-4 shrink-0 mt-0.5" />
          <span class="leading-relaxed">{{ t("confirm_delete_active_account_note") }}</span>
        </div>

        <div class="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60">
          <button
            @click="confirmDeleteAccountModal.open = false"
            :disabled="isDeletingAccount"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition disabled:opacity-50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="executeDeleteAccount"
            :disabled="isDeletingAccount"
            class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-rose-600 hover:bg-rose-700 text-white flex items-center gap-1.5 shadow-sm transition disabled:opacity-50"
          >
            <RotateCw v-if="isDeletingAccount" class="w-3.5 h-3.5 animate-spin" />
            <Trash2 v-else class="w-3.5 h-3.5" />
            <span>{{ t("btn_confirm_delete") }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Confirm Reset App Login State Modal -->
    <div
      v-if="confirmResetLoginModal.open && confirmResetLoginModal.target"
      class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl max-w-md w-full p-5 space-y-4 shadow-xl border border-amber-500/30">
        <div class="flex items-center gap-3">
          <div class="w-10 h-10 rounded-full bg-amber-100 dark:bg-amber-950/60 flex items-center justify-center text-amber-600 dark:text-amber-400 shrink-0">
            <LogOut class="w-5 h-5" />
          </div>
          <div>
            <h3 class="text-sm font-bold text-slate-900 dark:text-white">{{ t("confirm_reset_login_title") }}</h3>
            <p class="text-xs text-amber-600 dark:text-amber-400 font-semibold mt-0.5">
              {{ currentLang === 'en-US' && confirmResetLoginModal.target.name_en ? confirmResetLoginModal.target.name_en : confirmResetLoginModal.target.name }}
            </p>
          </div>
        </div>

        <p class="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          {{ confirmResetLoginModal.target.id === 'gemini' ? t("confirm_reset_login_desc_gemini") : t("confirm_reset_login_desc_accounts") }}
        </p>

        <div
          v-if="confirmResetLoginModal.target.id === 'antigravity-app' || confirmResetLoginModal.target.id === 'antigravity-ide'"
          class="p-2.5 rounded-lg bg-sky-500/10 border border-sky-500/30 text-sky-700 dark:text-sky-300 text-xs flex items-start gap-2"
        >
          <Info class="w-4 h-4 shrink-0 mt-0.5" />
          <span class="leading-relaxed">{{ t("confirm_reset_login_antigravity_note") }}</span>
        </div>

        <div
          v-if="confirmResetSiblingTarget"
          class="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs flex items-start gap-2"
        >
          <AlertCircle class="w-4 h-4 shrink-0 mt-0.5" />
          <span class="leading-relaxed">
            {{ currentLang === 'en-US' && confirmResetSiblingTarget.name_en ? confirmResetSiblingTarget.name_en : confirmResetSiblingTarget.name }}
            {{ t("confirm_reset_login_sibling_running_note") }}
          </span>
        </div>

        <div
          v-if="confirmResetLoginIsRunning"
          class="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs flex items-start gap-2"
        >
          <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
          <div class="space-y-1 leading-relaxed">
            <p>{{ t("confirm_reset_login_running_note") }}</p>
            <p v-if="confirmResetLoginModal.target.warn_unsaved_on_kill" class="font-semibold text-rose-600 dark:text-rose-400">
              {{ t("confirm_reset_login_unsaved_note") }}
            </p>
          </div>
        </div>

        <div class="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60">
          <button
            @click="confirmResetLoginModal.open = false"
            :disabled="isResettingLogin"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition disabled:opacity-50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="executeResetLogin"
            :disabled="isResettingLogin || Boolean(confirmResetSiblingTarget)"
            class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-amber-600 hover:bg-amber-700 text-white flex items-center gap-1.5 shadow-sm transition disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <RotateCw v-if="isResettingLogin" class="w-3.5 h-3.5 animate-spin" />
            <LogOut v-else class="w-3.5 h-3.5" />
            <span>{{ t("btn_confirm_reset_login") }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Add / Import Account Modal -->
    <div
      v-if="addAccountModal.open"
      class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl max-w-lg w-full p-5 space-y-4 shadow-xl border border-slate-200 dark:border-slate-700">
        <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700/60 pb-3">
          <div class="flex items-center gap-2">
            <PlusCircle class="w-4 h-4 text-sky-500" />
            <h3 class="text-sm font-bold text-slate-900 dark:text-white">
              {{ currentTarget ? (currentLang === 'en-US' && currentTarget.name_en ? currentTarget.name_en : currentTarget.name) + ' · ' : '' }}{{ t("modal_add_account_title") }}
            </h3>
          </div>
          <button @click="closeAddAccountModal" class="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            <X class="w-4 h-4" />
          </button>
        </div>

        <!-- Mode Switch Tabs: OAuth Login vs Manual Paste -->
        <div class="grid grid-cols-2 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200/70 dark:border-slate-700/70">
          <button
            @click="addAccountModal.tab = 'oauth'"
            :class="[
              'py-1.5 px-3 rounded-md text-xs font-semibold flex items-center justify-center gap-1.5 transition',
              addAccountModal.tab === 'oauth'
                ? 'bg-white dark:bg-slate-800 text-indigo-600 dark:text-indigo-400 shadow-xs'
                : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            ]"
          >
            <Globe class="w-3.5 h-3.5" />
            <span>{{ t("tab_oauth_login") }}</span>
          </button>
          <button
            @click="addAccountModal.tab = 'manual'"
            :class="[
              'py-1.5 px-3 rounded-md text-xs font-semibold flex items-center justify-center gap-1.5 transition',
              addAccountModal.tab === 'manual'
                ? 'bg-white dark:bg-slate-800 text-sky-600 dark:text-sky-400 shadow-xs'
                : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            ]"
          >
            <Key class="w-3.5 h-3.5" />
            <span>{{ t("tab_manual_paste") }}</span>
          </button>
        </div>

        <!-- Account Custom Label (Shared) -->
        <div>
          <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            {{ t("account_custom_name") }}
          </label>
          <input
            v-model="addAccountModal.name"
            type="text"
            :placeholder="t('account_name_optional_placeholder')"
            class="w-full text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
          />
        </div>

        <!-- TAB 1: OAuth Browser Login -->
        <div v-if="addAccountModal.tab === 'oauth'" class="space-y-3">
          <!-- Launch / Regenerate OAuth Button -->
          <div class="flex items-center gap-2">
            <button
              @click="handleStartOAuthLogin"
              :disabled="oauthState.isStarting"
              class="flex-1 py-2.5 px-4 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-semibold flex items-center justify-center gap-2 shadow-sm transition disabled:opacity-50"
            >
              <RotateCw v-if="oauthState.isStarting" class="w-4 h-4 animate-spin" />
              <Globe v-else class="w-4 h-4" />
              <span>{{ oauthState.session ? t("btn_restart_oauth") : t("btn_start_oauth") }}</span>
            </button>
          </div>

          <!-- Active OAuth Session Box -->
          <div
            v-if="oauthState.session"
            class="p-3.5 rounded-lg border border-indigo-200/80 dark:border-indigo-800/60 bg-indigo-50/40 dark:bg-indigo-950/20 space-y-3"
          >
            <!-- Status Banner -->
            <div class="flex items-center gap-2 text-xs text-indigo-700 dark:text-indigo-300 font-medium">
              <RotateCw class="w-3.5 h-3.5 animate-spin shrink-0 text-indigo-500" />
              <span v-if="oauthState.session.mode === 'device_code'">{{ t("oauth_waiting_device") }}</span>
              <span v-else-if="oauthState.session.mode === 'code_paste'">{{ t("oauth_waiting_claude_code") }}</span>
              <span v-else>{{ t("oauth_waiting_callback") }}</span>
            </div>

            <!-- Device Verification Code (Factory WorkOS) -->
            <div
              v-if="oauthState.session.user_code"
              class="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-indigo-200 dark:border-indigo-800 flex items-center justify-between"
            >
              <div>
                <span class="block text-[10px] text-slate-400 uppercase">{{ t("oauth_device_code_label") }}</span>
                <span class="text-base font-mono font-bold tracking-widest text-indigo-600 dark:text-indigo-400 select-text">
                  {{ oauthState.session.user_code }}
                </span>
              </div>
              <button
                @click="copyOAuthUserCode"
                class="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 flex items-center gap-1 transition"
              >
                <Copy class="w-3.5 h-3.5" />
                <span>Copy</span>
              </button>
            </div>

            <!-- Authorization URL + Copy / Reopen -->
            <div class="space-y-1">
              <div class="flex items-center justify-between">
                <span class="text-[11px] font-medium text-slate-500 dark:text-slate-400">{{ t("oauth_auth_url_label") }}</span>
                <div class="flex items-center gap-1.5">
                  <button
                    @click="copyOAuthUrl"
                    class="px-2 py-0.5 text-[11px] font-medium rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 transition"
                  >
                    <Copy class="w-3 h-3" />
                    <span>{{ t("btn_copy_auth_url") }}</span>
                  </button>
                  <button
                    @click="reopenOAuthBrowser"
                    class="px-2 py-0.5 text-[11px] font-medium rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 flex items-center gap-1 transition"
                  >
                    <ExternalLink class="w-3 h-3" />
                    <span>{{ t("btn_reopen_browser") }}</span>
                  </button>
                </div>
              </div>
              <input
                :value="oauthState.session.auth_url"
                readonly
                class="w-full text-[11px] font-mono rounded border border-slate-200 dark:border-slate-700 bg-white/80 dark:bg-slate-900/70 px-2.5 py-1.5 text-slate-500 dark:text-slate-400 select-all outline-none"
              />
            </div>

            <!-- Callback URL / Authorization Code Paste Input -->
            <div class="space-y-1.5 pt-1 border-t border-indigo-200/50 dark:border-indigo-800/40">
              <label class="block text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                {{
                  oauthState.session.provider === 'antigravity'
                    ? t("oauth_antigravity_callback_label")
                    : t("oauth_callback_input_label")
                }}
              </label>
              <div class="flex items-center gap-2">
                <input
                  v-model="oauthState.callbackInput"
                  type="text"
                  :placeholder="
                    oauthState.session.provider === 'antigravity'
                      ? t('oauth_antigravity_callback_placeholder')
                      : t('oauth_callback_input_placeholder')
                  "
                  @keydown.enter="handleSubmitOAuthCallback"
                  class="flex-1 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-2 focus:ring-2 focus:ring-indigo-500 outline-none"
                />
                <button
                  @click="handleSubmitOAuthCallback"
                  :disabled="!oauthState.callbackInput.trim() || oauthState.isSubmitting"
                  class="px-3 py-2 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white flex items-center gap-1 shrink-0 transition disabled:opacity-50"
                >
                  <RotateCw v-if="oauthState.isSubmitting" class="w-3.5 h-3.5 animate-spin" />
                  <Check v-else class="w-3.5 h-3.5" />
                  <span>{{ t("btn_submit_oauth_code") }}</span>
                </button>
              </div>
            </div>
          </div>

          <!-- Error Alert -->
          <div
            v-if="oauthState.error"
            class="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-center gap-2"
          >
            <AlertCircle class="w-4 h-4 shrink-0" />
            <span class="break-all">{{ oauthState.error }}</span>
          </div>
        </div>

        <!-- TAB 2: Manual Paste Credential -->
        <div v-else class="space-y-3">
          <div>
            <div class="flex items-center justify-between mb-1">
              <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300">
                {{ t("account_credential_content") }}
              </label>
              <button
                type="button"
                @click="triggerJsonFilePicker"
                class="px-2 py-1 text-[11px] font-medium rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 flex items-center gap-1 transition"
                :title="t('account_import_file_tip')"
              >
                <Upload class="w-3 h-3 text-sky-500" />
                <span>{{ t("btn_import_json_file") }}</span>
              </button>
              <input
                ref="jsonFileInput"
                type="file"
                accept=".json,application/json,text/plain"
                class="hidden"
                @change="handleJsonFileSelected"
              />
            </div>
            <textarea
              v-model="addAccountModal.content"
              rows="6"
              :placeholder="t('account_content_placeholder')"
              class="w-full text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
            ></textarea>
          </div>
          <div
            v-if="addAccountModal.manualError"
            class="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-start gap-2"
          >
            <AlertCircle class="w-4 h-4 shrink-0 mt-0.5" />
            <span class="break-words">{{ addAccountModal.manualError }}</span>
          </div>
        </div>

        <div class="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60">
          <button
            @click="closeAddAccountModal"
            :disabled="addAccountModal.isSubmitting"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition disabled:opacity-50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            v-if="addAccountModal.tab === 'manual'"
            @click="handleAddAccountSubmit"
            :disabled="addAccountModal.isSubmitting"
            class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white shadow-sm transition flex items-center gap-1.5 disabled:opacity-50"
          >
            <RotateCw v-if="addAccountModal.isSubmitting" class="w-3.5 h-3.5 animate-spin" />
            <span>{{ t("btn_confirm") }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Rename Account / Edit Note Modal -->
    <div
      v-if="renameAccountModal.open && renameAccountModal.account"
      class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
    >
      <div class="bg-white dark:bg-slate-800 rounded-xl max-w-sm w-full p-5 space-y-4 shadow-xl border border-slate-200 dark:border-slate-700">
        <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700/60 pb-2.5">
          <h3 class="text-sm font-bold text-slate-900 dark:text-white">{{ t("edit_account_name_title") }}</h3>
          <button @click="renameAccountModal.open = false" class="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div>
          <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">
            {{ t("account_custom_name") }}
          </label>
          <input
            v-model="renameAccountModal.name"
            type="text"
            :placeholder="t('account_name_optional_placeholder')"
            @keydown.enter="executeRenameAccount"
            class="w-full text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-900/60 p-2.5 focus:ring-2 focus:ring-sky-500 outline-none"
          />
        </div>
        <div class="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60">
          <button
            @click="renameAccountModal.open = false"
            :disabled="renameAccountModal.isSaving"
            class="px-3.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition disabled:opacity-50"
          >
            {{ t("btn_cancel") }}
          </button>
          <button
            @click="executeRenameAccount"
            :disabled="renameAccountModal.isSaving"
            class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white shadow-sm transition disabled:opacity-50"
          >
            {{ t("btn_confirm") }}
          </button>
        </div>
      </div>
    </div>

    <!-- GitHub Software Update Modal -->
    <UpdateModal
      :open="updateModalOpen"
      :app-version="appVersion"
      :frequency="settings.update?.frequency || 'daily'"
      :use-proxy="settings.update?.use_proxy ?? true"
      :proxy-url-preview="currentProxyUrlPreview"
      :last-checked-label="formatUpdateTimestamp(settings.update?.last_checked_at)"
      :check-result="updateCheckResult"
      :is-checking="isCheckingUpdate"
      :is-downloading="isDownloadingUpdate"
      :progress="updateProgress"
      :progress-stage-label="getUpdateStageLabel(updateProgress?.stage)"
      :check-error="updateCheckError"
      :download-error="updateDownloadError"
      :install-message="updateInstallMessage"
      :format-bytes="formatBytes"
      @close="closeUpdateModal"
      @set-frequency="setUpdateFrequency"
      @toggle-proxy="toggleUpdateUseProxy"
      @check="handleCheckForUpdates(false)"
      @download="handleDownloadAndUpdate"
      @cancel="handleCancelUpdateDownload"
      @skip="handleSkipUpdateVersion"
      @open-release="openReleasePage"
    />
  </div>
</template>
