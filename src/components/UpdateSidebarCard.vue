<script setup lang="ts">
import { computed } from "vue";
import { ArrowUpCircle, RotateCw, Sliders } from "lucide-vue-next";
import { t } from "../i18n";
import {
  UPDATE_FREQUENCY_OPTIONS,
  type UpdateCheckFrequency,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../types";

const props = defineProps<{
  frequency: UpdateCheckFrequency;
  useProxy: boolean;
  proxyUrlPreview: string;
  lastCheckedAt?: string | null;
  checkResult: UpdateCheckResult | null;
  hasActiveNewUpdate: boolean;
  isChecking: boolean;
  isDownloading: boolean;
  progress: UpdateProgressEvent | null;
  checkError: string;
}>();

const lastCheckedFullLabel = computed<string>(() => {
  const iso = props.lastCheckedAt;
  if (!iso) return t("update_never_checked");
  try {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
  } catch {
    return iso;
  }
});

const lastCheckedShortLabel = computed<string>(() => {
  const iso = props.lastCheckedAt;
  if (!iso) return t("update_never_checked");
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  } catch {
    return iso;
  }
});

const emit = defineEmits<{
  (e: "open-details"): void;
  (e: "check"): void;
  (e: "set-frequency", freq: UpdateCheckFrequency): void;
  (e: "toggle-proxy"): void;
}>();
</script>

<template>
  <div
    :class="[
      'rounded-lg border p-2.5 space-y-2 transition',
      hasActiveNewUpdate
        ? 'border-emerald-300 dark:border-emerald-700/80 bg-emerald-50/70 dark:bg-emerald-950/30'
        : 'border-slate-200/80 dark:border-slate-700/70 bg-slate-50/80 dark:bg-slate-900/40'
    ]"
  >
    <div class="flex items-center justify-between gap-1.5">
      <button
        @click="emit('open-details')"
        class="flex items-center gap-1.5 min-w-0 text-left group"
        :title="t('update_modal_title')"
      >
        <span class="relative flex h-2 w-2 shrink-0" v-if="hasActiveNewUpdate">
          <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
          <span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
        </span>
        <ArrowUpCircle v-else class="w-3.5 h-3.5 text-sky-500 shrink-0" />
        <span class="text-[11px] font-bold text-slate-700 dark:text-slate-200 group-hover:text-sky-600 dark:group-hover:text-sky-400 truncate">
          {{ t("update_sidebar_title") }}
        </span>
      </button>

      <div class="flex items-center gap-1 shrink-0">
        <button
          @click="emit('check')"
          :disabled="isChecking || isDownloading"
          class="px-1.5 py-0.5 text-[10px] font-medium rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 transition flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
          :title="t('update_btn_check')"
        >
          <RotateCw :class="['w-2.5 h-2.5', isChecking ? 'animate-spin' : '']" />
          <span>{{ isChecking ? '...' : t("update_btn_check_short") }}</span>
        </button>
        <button
          @click="emit('open-details')"
          class="p-1 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-500 dark:text-slate-400 transition"
          :title="t('update_modal_title')"
        >
          <Sliders class="w-2.5 h-2.5" />
        </button>
      </div>
    </div>

    <!-- Frequency 4-option selector -->
    <div class="grid grid-cols-4 gap-0.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 p-0.5">
      <button
        v-for="opt in UPDATE_FREQUENCY_OPTIONS"
        :key="opt.id"
        @click="emit('set-frequency', opt.id)"
        :title="t(opt.labelKey)"
        :class="[
          'py-0.5 text-[10px] font-medium rounded transition text-center truncate',
          frequency === opt.id
            ? 'bg-sky-600 text-white shadow-xs'
            : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700/60'
        ]"
      >
        {{ opt.id === 'manual' ? t('update_freq_manual_short') : t(opt.labelKey) }}
      </button>
    </div>

    <!-- Proxy Toggle & Live Status -->
    <div class="flex items-center justify-between gap-1 text-[10px]">
      <label
        class="flex items-center gap-1 text-slate-600 dark:text-slate-300 cursor-pointer select-none whitespace-nowrap"
        :title="`${t('update_use_proxy')} (${proxyUrlPreview})`"
      >
        <input
          type="checkbox"
          :checked="useProxy"
          @change="emit('toggle-proxy')"
          class="rounded text-sky-600 focus:ring-sky-500 border-slate-300 dark:border-slate-600 dark:bg-slate-700 w-3 h-3 cursor-pointer"
        />
        <span>{{ t("update_use_proxy_short") }}</span>
      </label>

      <button
        v-if="isDownloading"
        @click="emit('open-details')"
        class="font-mono font-semibold text-emerald-600 dark:text-emerald-400 hover:underline truncate"
      >
        {{ (progress?.percent || 0).toFixed(0) }}%
      </button>
      <button
        v-else-if="hasActiveNewUpdate && checkResult"
        @click="emit('open-details')"
        class="font-semibold text-emerald-600 dark:text-emerald-400 hover:underline truncate"
      >
        {{ t("update_new_badge") }} v{{ checkResult.latest_version }}
      </button>
      <button
        v-else-if="checkError"
        @click="emit('open-details')"
        class="text-rose-500 dark:text-rose-400 hover:underline truncate"
        :title="checkError"
      >
        {{ t("update_status_check_failed") }}
      </button>
      <span
        v-else-if="checkResult && !checkResult.has_update"
        class="text-emerald-600 dark:text-emerald-400 truncate"
      >
        {{ t("update_up_to_date") }}
      </span>
      <span
        v-else
        :class="['text-slate-400 truncate', lastCheckedAt ? 'font-mono' : '']"
        :title="`${t('update_last_checked')}: ${lastCheckedFullLabel}`"
      >
        {{ lastCheckedAt ? lastCheckedShortLabel : t("update_never_checked") }}
      </span>
    </div>
  </div>
</template>
