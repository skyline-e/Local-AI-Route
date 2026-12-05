<script setup lang="ts">
import { AlertTriangle, Calendar, Clock, RefreshCw, Sparkles } from "lucide-vue-next";
import { t } from "../i18n";
import {
  computeEffectiveResetSeconds,
  type ChatgptQuotaView,
} from "../chatgptQuota";

defineProps<{
  view: ChatgptQuotaView;
  formatCountdown: (sec?: number) => string;
  isConsumingCredit?: boolean;
  nowMs?: number;
}>();

const emit = defineEmits<{
  (e: "consume-reset-credit", creditId: string): void;
}>();
</script>

<template>
  <!-- Stale / Error Banner -->
  <div
    v-if="view.isStale || view.errorMessage"
    class="p-3 rounded-lg border border-amber-300 dark:border-amber-800/70 bg-amber-50/70 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300 text-xs flex flex-wrap items-center justify-between gap-2"
  >
    <div class="flex items-center gap-2 min-w-0">
      <AlertTriangle class="w-4 h-4 shrink-0" />
      <span class="leading-snug break-words">
        <template v-if="view.isStale && view.windows.length">
          {{ t("quota_cached_refresh_failed") }}<span v-if="view.errorMessage">：{{ view.errorMessage }}</span>
        </template>
        <template v-else-if="view.errorMessage">
          {{ view.errorMessage }}
        </template>
        <template v-else>
          {{ t("quota_cached_refresh_failed") }}
        </template>
      </span>
    </div>
  </div>

  <!-- Rate Limit Quota Windows (5h & Weekly) -->
  <div v-if="view.windows.length" class="grid grid-cols-1 md:grid-cols-2 gap-3">
    <div
      v-for="w in view.windows"
      :key="w.key"
      class="p-3.5 rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white dark:bg-slate-800/80 flex flex-col justify-between space-y-2.5 shadow-2xs hover:border-slate-300 dark:hover:border-slate-600 transition"
    >
      <div class="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-1">
        <span class="text-xs font-bold text-slate-800 dark:text-slate-100 break-words leading-snug">
          {{ w.label }}
        </span>
        <span
          v-if="w.hasData && w.remainingPercent != null"
          class="text-xs font-bold font-mono shrink-0 whitespace-nowrap ml-auto"
        >
          <span class="text-amber-600 dark:text-amber-400">{{ w.usedPercent }}% {{ t("quota_used") }}</span>
          <span class="text-slate-300 dark:text-slate-600 mx-1">/</span>
          <span class="text-sky-600 dark:text-sky-400">{{ w.remainingPercent }}% {{ t("quota_remaining") }}</span>
        </span>
        <span v-else class="text-xs font-bold font-mono text-slate-400 shrink-0 ml-auto">—</span>
      </div>

      <!-- Progress Bar -->
      <div class="w-full bg-slate-100 dark:bg-slate-700 h-2 rounded-full overflow-hidden">
        <div
          v-if="w.hasData && w.remainingPercent != null"
          class="h-full rounded-full transition-all duration-300"
          :class="[
            w.quotaClass === 'high'
              ? 'bg-emerald-500'
              : w.quotaClass === 'medium'
                ? 'bg-amber-500'
                : 'bg-rose-500',
          ]"
          :style="{ width: `${Math.max(0, Math.min(100, w.remainingPercent))}%` }"
        ></div>
      </div>

      <!-- Reset Info -->
      <div class="flex items-center justify-between text-[11px] text-slate-400 pt-1.5 border-t border-slate-100 dark:border-slate-700/50">
        <div class="flex items-center gap-1.5 text-slate-500 dark:text-slate-400" :title="w.resetsAt || undefined">
          <Clock class="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <span
            v-if="(computeEffectiveResetSeconds(w.resetInSeconds, w.resetTimeIso, nowMs) ?? 0) > 0"
            class="font-mono text-sky-600 dark:text-sky-400 font-semibold"
          >
            {{ formatCountdown(computeEffectiveResetSeconds(w.resetInSeconds, w.resetTimeIso, nowMs)) }}
          </span>
          <span v-else>--</span>
        </div>
        <span v-if="w.resetsAt" class="font-mono text-[10px] text-slate-400 shrink-0 ml-auto whitespace-nowrap">
          {{ w.resetsAt }}
        </span>
      </div>

      <p v-if="w.detail" class="text-[11px] text-slate-500 dark:text-slate-400 leading-snug line-clamp-2" :title="w.detail">
        {{ w.detail }}
      </p>
    </div>
  </div>

  <div
    v-else-if="!view.errorMessage"
    class="p-4 rounded-lg border border-dashed border-slate-200 dark:border-slate-700 text-center text-xs text-slate-400"
  >
    {{ t("quota_no_data") }}
  </div>

  <!-- Live Subscription & Reset Credits Strip -->
  <div
    v-if="view.subscription.source !== 'none' || view.resetCreditsRemaining !== undefined || view.extraCreditsUnlimited || view.extraCreditsBalance || view.subscription.refreshError"
    class="p-3 rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white/80 dark:bg-slate-800/60 flex flex-wrap items-center justify-between gap-2 text-xs"
  >
    <div class="flex flex-wrap items-center gap-2 min-w-0">
      <Calendar class="w-3.5 h-3.5 text-indigo-500 shrink-0" />

      <span class="font-semibold text-slate-700 dark:text-slate-200">
        <template v-if="view.subscription.planType?.toLowerCase() === 'free'">
          {{ t("chatgpt_sub_free") }}
        </template>
        <template v-else-if="view.subscription.isActive === false">
          {{ t("chatgpt_sub_inactive") }}
        </template>
        <template v-else-if="view.subscription.expiresDate">
          {{ view.subscription.isExpired ? t("subscription_expired") : t("subscription_valid_until") }}:
          <span class="font-mono">{{ view.subscription.expiresDate }}</span>
        </template>
        <template v-else-if="view.subscription.isActive">
          {{ t("chatgpt_sub_active") }}
        </template>
        <template v-else>
          {{ t("chatgpt_sub_pending") }}
        </template>
      </span>

      <span
        v-if="view.subscription.source === 'live'"
        class="text-[10px] px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/60"
      >
        {{ t("chatgpt_sub_source_live") }}
      </span>
      <span
        v-else-if="view.subscription.source === 'snapshot'"
        class="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-slate-700"
        :title="view.subscription.historyLastChecked ? `${t('chatgpt_sub_snapshot_checked')}: ${view.subscription.historyLastChecked}` : undefined"
      >
        {{ t("chatgpt_sub_source_snapshot") }}
      </span>

      <span
        v-if="view.subscription.willRenew === true"
        class="text-[10px] px-1.5 py-0.5 rounded bg-sky-50 dark:bg-sky-950/40 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800/60"
      >
        {{ t("chatgpt_sub_renew_on") }}
      </span>
      <span
        v-else-if="view.subscription.willRenew === false"
        class="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-700"
      >
        {{ t("chatgpt_sub_renew_off") }}
      </span>

      <span
        v-if="view.subscription.isDelinquent"
        class="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-rose-100 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border border-rose-300 dark:border-rose-800"
      >
        {{ t("chatgpt_sub_delinquent") }}
      </span>

      <span
        v-if="view.subscription.isStale || view.subscription.refreshError"
        class="text-[10px] text-amber-600 dark:text-amber-400"
        :title="view.subscription.refreshError"
      >
        {{ t("chatgpt_sub_needs_update") }}
      </span>
    </div>

    <div class="flex items-center gap-2 shrink-0">
      <span
        v-if="view.extraCreditsUnlimited || view.extraCreditsBalance"
        class="text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800/60"
      >
        Credits: {{ view.extraCreditsUnlimited ? "Unlimited" : view.extraCreditsBalance }}
      </span>

      <span
        v-if="view.resetCreditsRemaining !== undefined"
        class="text-[11px] font-mono px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-950/40 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-800/60 flex items-center gap-1"
      >
        <Sparkles class="w-3 h-3" />
        {{ t("chatgpt_reset_credits") }}: {{ view.resetCreditsRemaining }}
      </span>

      <button
        v-if="view.availableResetCredits.length > 0"
        @click="emit('consume-reset-credit', view.availableResetCredits[0].id)"
        :disabled="isConsumingCredit"
        class="px-2 py-0.5 text-[11px] font-semibold rounded bg-amber-600 hover:bg-amber-700 text-white flex items-center gap-1 transition disabled:opacity-50"
        :title="t('chatgpt_consume_reset_tip')"
      >
        <RefreshCw :class="['w-3 h-3', isConsumingCredit ? 'animate-spin' : '']" />
        <span>{{ t("chatgpt_btn_consume_reset") }}</span>
      </button>
    </div>
  </div>
</template>
