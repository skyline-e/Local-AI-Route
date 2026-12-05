import type { AccountProfile, QuotaWindow } from "./types";
import type { QuotaHealthClass } from "./antigravityQuota";

export function getChatgptQuotaClass(
  remainingPercent: number | null | undefined,
  hasData = true,
): QuotaHealthClass {
  if (!hasData || remainingPercent == null || !Number.isFinite(remainingPercent)) {
    return "neutral";
  }
  if (remainingPercent >= 70) return "high";
  if (remainingPercent >= 30) return "medium";
  return "low";
}

export interface ChatgptQuotaSlot {
  key: string;
  label: string;
  shortLabel: string;
  remainingPercent: number | null;
  usedPercent: number | null;
  resetsAt?: string;
  resetInSeconds?: number;
  resetTimeIso?: string;
  detail?: string;
  stale: boolean;
  hasData: boolean;
  quotaClass: QuotaHealthClass;
}

export function computeEffectiveResetSeconds(
  fallbackSeconds?: number,
  resetTimeIso?: string,
  nowMs = Date.now(),
): number | undefined {
  if (resetTimeIso) {
    const parsedMs = Date.parse(resetTimeIso);
    if (Number.isFinite(parsedMs)) {
      return Math.max(0, Math.floor((parsedMs - nowMs) / 1000));
    }
  }
  return fallbackSeconds;
}

export interface ChatgptResetCreditItem {
  id: string;
  status: string;
  resetType: string;
  expiresAt?: number;
}

export interface ChatgptSubscriptionView {
  source: "live" | "snapshot" | "none";
  planType?: string;
  isActive?: boolean;
  willRenew?: boolean;
  isDelinquent?: boolean;
  expiresAt?: string;
  expiresDate?: string;
  secRemaining?: number;
  isExpired: boolean;
  isStale: boolean;
  refreshError?: string;
  historyActiveUntil?: string;
  historyLastChecked?: string;
}

export interface ChatgptQuotaView {
  windows: ChatgptQuotaSlot[];
  subscription: ChatgptSubscriptionView;
  resetCreditsRemaining?: number;
  availableResetCredits: ChatgptResetCreditItem[];
  extraCreditsBalance?: string;
  extraCreditsUnlimited: boolean;
  isStale: boolean;
  errorMessage?: string;
  errorCode?: string;
}

export interface ChatgptMiniPill {
  key: string;
  shortLabel: string;
  percentageText: string;
  quotaClass: QuotaHealthClass;
  stale: boolean;
}

function parseBoolFlag(value?: string): boolean | undefined {
  if (value === "true") return true;
  if (value === "false") return false;
  return undefined;
}

function inferWindowMeta(
  w: QuotaWindow,
  lang: string,
): { key: string; label: string; shortLabel: string } {
  const wk = w.window_key?.trim().toLowerCase();
  if (wk === "chatgpt:5h") {
    return {
      key: "chatgpt:5h",
      label: lang === "en-US" ? "5-Hour Rate Limit" : "5 小时速率限制",
      shortLabel: "5h",
    };
  }
  if (wk === "chatgpt:weekly") {
    return {
      key: "chatgpt:weekly",
      label: lang === "en-US" ? "Weekly Usage Limit" : "周用量限制 (7天)",
      shortLabel: "7d",
    };
  }

  const lower = w.name.toLowerCase();
  if (lower.includes("5") && (lower.includes("小时") || lower.includes("hour"))) {
    return {
      key: wk || "chatgpt:5h",
      label: lang === "en-US" ? "5-Hour Rate Limit" : "5 小时速率限制",
      shortLabel: "5h",
    };
  }
  if (lower.includes("周") || lower.includes("week") || lower.includes("7天") || lower.includes("7d")) {
    return {
      key: wk || "chatgpt:weekly",
      label: lang === "en-US" ? "Weekly Usage Limit" : "周用量限制 (7天)",
      shortLabel: "7d",
    };
  }

  return {
    key: wk || w.name,
    label: w.name,
    shortLabel: w.name.slice(0, 4),
  };
}

function isRealQuotaWindow(w: QuotaWindow): boolean {
  return (
    (w.remaining_percent !== undefined && w.remaining_percent !== null) ||
    (w.used_percent !== undefined && w.used_percent !== null)
  );
}

function parseResetCredits(raw?: string): ChatgptResetCreditItem[] {
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return [];
    return arr
      .filter((item) => item && typeof item.id === "string" && typeof item.status === "string")
      .map((item) => ({
        id: String(item.id),
        status: String(item.status),
        resetType: String(item.resetType || ""),
        expiresAt: typeof item.expiresAt === "number" ? item.expiresAt : undefined,
      }));
  } catch {
    return [];
  }
}

export function getChatgptQuotaView(account: AccountProfile, lang: string): ChatgptQuotaView {
  const quota = account.quota;
  const extra = quota?.extra_info || {};
  const rawWindows = (quota?.windows || []).filter(isRealQuotaWindow);

  const slots: ChatgptQuotaSlot[] = rawWindows.map((w) => {
    const meta = inferWindowMeta(w, lang);
    const remaining =
      w.remaining_percent !== undefined && w.remaining_percent !== null
        ? w.remaining_percent
        : w.used_percent !== undefined && w.used_percent !== null
          ? Math.max(0, Math.min(100, Math.round((100 - w.used_percent) * 10) / 10))
          : null;
    const used =
      w.used_percent !== undefined && w.used_percent !== null
        ? w.used_percent
        : remaining !== null
          ? Math.max(0, Math.min(100, Math.round((100 - remaining) * 10) / 10))
          : null;
    const hasData = remaining !== null;
    return {
      key: meta.key,
      label: meta.label,
      shortLabel: meta.shortLabel,
      remainingPercent: remaining,
      usedPercent: used,
      resetsAt: w.resets_at,
      resetInSeconds: w.reset_in_seconds,
      resetTimeIso: w.reset_time_iso,
      detail: w.detail,
      stale: Boolean(w.stale),
      hasData,
      quotaClass: getChatgptQuotaClass(remaining, hasData),
    };
  });

  // Sort canonical 5h before 7d
  slots.sort((a, b) => {
    const order = (k: string) => (k === "chatgpt:5h" ? 0 : k === "chatgpt:weekly" ? 1 : 2);
    return order(a.key) - order(b.key);
  });

  const subSourceRaw = extra["subscription_source"];
  const subSource: "live" | "snapshot" | "none" =
    subSourceRaw === "live" || subSourceRaw === "snapshot"
      ? subSourceRaw
      : extra["subscription_expires_at"]
        ? "snapshot"
        : "none";

  const secRemainingRaw = extra["subscription_sec_remaining"];
  const secRemaining =
    secRemainingRaw !== undefined && secRemainingRaw !== "" && !Number.isNaN(Number(secRemainingRaw))
      ? Number(secRemainingRaw)
      : undefined;

  const expiresAt = extra["subscription_expires_at"];
  const subscription: ChatgptSubscriptionView = {
    source: subSource,
    planType: extra["plan_type"] || quota?.plan_type || account.plan_type,
    isActive: parseBoolFlag(extra["subscription_is_active"]),
    willRenew: parseBoolFlag(extra["subscription_will_renew"]),
    isDelinquent: parseBoolFlag(extra["subscription_is_delinquent"]),
    expiresAt,
    expiresDate: expiresAt ? expiresAt.slice(0, 10) : undefined,
    secRemaining,
    isExpired: extra["subscription_is_expired"] === "true",
    isStale: extra["subscription_stale"] === "true",
    refreshError: extra["subscription_refresh_error"],
    historyActiveUntil: extra["subscription_history_active_until"],
    historyLastChecked: extra["subscription_history_last_checked"],
  };

  const resetCreditsRaw = extra["reset_credits_remaining"];
  const resetCreditsRemaining =
    resetCreditsRaw !== undefined && resetCreditsRaw !== "" && !Number.isNaN(Number(resetCreditsRaw))
      ? Number(resetCreditsRaw)
      : undefined;

  const availableResetCredits = parseResetCredits(extra["reset_credits_json"]).filter(
    (c) => c.status === "available",
  );

  const extraCreditsUnlimited = extra["credits_unlimited"] === "true";
  const extraCreditsBalance =
    extra["credits_has_credits"] === "true" && extra["credits_balance"]
      ? extra["credits_balance"]
      : undefined;

  const isStale =
    extra["quota_summary_stale"] === "true" || slots.some((s) => s.stale);

  return {
    windows: slots,
    subscription,
    resetCreditsRemaining,
    availableResetCredits,
    extraCreditsBalance,
    extraCreditsUnlimited,
    isStale,
    errorMessage: extra["quota_error_message"],
    errorCode: extra["quota_error_code"],
  };
}

export function getChatgptMiniPills(account: AccountProfile, lang: string): ChatgptMiniPill[] {
  const view = getChatgptQuotaView(account, lang);
  return view.windows.map((w) => ({
    key: w.key,
    shortLabel: w.shortLabel,
    percentageText: w.hasData && w.remainingPercent !== null ? `${w.remainingPercent}%` : "—",
    quotaClass: w.quotaClass,
    stale: w.stale,
  }));
}
