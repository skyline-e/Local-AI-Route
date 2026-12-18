<script setup lang="ts">
import {
  AlertCircle,
  ArrowUpCircle,
  Download,
  ExternalLink,
  RotateCw,
  X,
} from "lucide-vue-next";
import { t } from "../i18n";
import type { UpdateCheckResult, UpdateProgressEvent } from "../types";

defineProps<{
  visible: boolean;
  appVersion: string;
  useProxy: boolean;
  checkResult: UpdateCheckResult | null;
  isDownloading: boolean;
  progress: UpdateProgressEvent | null;
  progressStageLabel: string;
  downloadError: string;
  formatBytes: (bytes?: number | null) => string;
}>();

const emit = defineEmits<{
  (e: "download"): void;
  (e: "cancel"): void;
  (e: "open-details"): void;
  (e: "open-release"): void;
  (e: "skip"): void;
  (e: "dismiss"): void;
}>();
</script>

<template>
  <div
    v-if="visible"
    :class="[
      'rounded-xl px-4 py-2.5 border shadow-sm shrink-0 transition-all',
      downloadError
        ? 'bg-rose-50/90 dark:bg-rose-950/40 border-rose-300 dark:border-rose-700/70'
        : 'bg-gradient-to-r from-emerald-50 via-sky-50 to-indigo-50 dark:from-emerald-950/60 dark:via-sky-950/50 dark:to-indigo-950/50 border-emerald-400/80 dark:border-emerald-600/70 shadow-emerald-500/10'
    ]"
  >
    <!-- Downloading / Stage Progress / Error Mode -->
    <div v-if="isDownloading || progress || downloadError" class="space-y-1.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2 min-w-0">
          <AlertCircle v-if="downloadError" class="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
          <RotateCw v-else-if="isDownloading" class="w-4 h-4 text-emerald-600 dark:text-emerald-400 animate-spin shrink-0" />
          <ArrowUpCircle v-else class="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <span class="text-xs font-bold text-slate-900 dark:text-white truncate">
            {{ downloadError ? t("update_toast_download_failed") : progressStageLabel }}
          </span>
          <span
            v-if="checkResult?.latest_version"
            class="text-[11px] font-mono px-1.5 py-0.5 rounded bg-white/80 dark:bg-slate-800/80 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800"
          >
            v{{ checkResult.latest_version }}
          </span>
        </div>

        <div class="flex items-center gap-2.5">
          <div v-if="progress && !downloadError" class="flex items-center gap-2 text-[11px] font-mono text-slate-600 dark:text-slate-300">
            <span v-if="progress.total_bytes > 0">
              {{ formatBytes(progress.downloaded_bytes) }} / {{ formatBytes(progress.total_bytes) }}
            </span>
            <span v-if="progress.speed_bytes_per_sec > 0">
              {{ formatBytes(progress.speed_bytes_per_sec) }}/s
            </span>
            <span class="font-bold text-emerald-700 dark:text-emerald-300">
              {{ progress.percent.toFixed(1) }}%
            </span>
          </div>
          <button
            v-if="isDownloading"
            @click="emit('cancel')"
            class="px-2.5 py-1 text-[11px] font-semibold rounded-lg bg-rose-600 hover:bg-rose-700 text-white transition"
          >
            {{ t("update_btn_cancel_download") }}
          </button>
          <template v-else>
            <button
              @click="emit('open-details')"
              class="px-2.5 py-1 text-[11px] font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 transition"
            >
              {{ t("update_btn_details") }}
            </button>
            <button
              @click="emit('dismiss')"
              class="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              :title="t('diag_close')"
            >
              <X class="w-3.5 h-3.5" />
            </button>
          </template>
        </div>
      </div>

      <div v-if="!downloadError" class="w-full h-1.5 rounded-full bg-slate-200/80 dark:bg-slate-700 overflow-hidden">
        <div
          class="h-full bg-gradient-to-r from-sky-500 to-emerald-500 transition-all duration-150"
          :style="{ width: `${Math.min(100, Math.max(0, progress?.percent || 0))}%` }"
        ></div>
      </div>
      <p v-else class="text-[11px] text-rose-600 dark:text-rose-400 break-words">
        {{ downloadError }}
      </p>
    </div>

    <!-- New Release Available Prominent Alert -->
    <div v-else-if="checkResult?.has_update" class="flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-3 min-w-0">
        <div class="relative flex items-center justify-center w-8 h-8 rounded-lg bg-emerald-500 text-white shadow-sm shadow-emerald-500/30 shrink-0">
          <span class="absolute -top-0.5 -right-0.5 flex h-2.5 w-2.5">
            <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-300 opacity-85"></span>
            <span class="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-400"></span>
          </span>
          <ArrowUpCircle class="w-4 h-4" />
        </div>
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <span class="text-xs font-bold text-slate-900 dark:text-white">
              {{ t("update_new_version_found") }} v{{ checkResult.latest_version }}
            </span>
            <span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/80 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 border border-slate-200/80 dark:border-slate-700">
              v{{ appVersion }} → v{{ checkResult.latest_version }}
            </span>
            <span
              v-if="checkResult.asset"
              class="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[260px]"
            >
              {{ checkResult.asset.name }} ({{ formatBytes(checkResult.asset.size) }})
            </span>
            <span class="text-[10px] px-1.5 py-0.5 rounded bg-sky-100/80 dark:bg-sky-900/50 text-sky-700 dark:text-sky-300 font-medium">
              {{ useProxy ? t("update_use_proxy_short") : t("update_direct_short") }}
            </span>
          </div>
          <p class="text-[11px] text-slate-600 dark:text-slate-300 truncate mt-0.5">
            {{ checkResult.asset ? t("update_banner_ready_desc") : t("update_no_asset_tip") }}
          </p>
        </div>
      </div>

      <div class="flex items-center gap-2 shrink-0">
        <button
          v-if="checkResult.asset"
          @click="emit('download')"
          class="px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white shadow-sm shadow-emerald-600/20 transition flex items-center gap-1.5 whitespace-nowrap"
        >
          <Download class="w-3.5 h-3.5" />
          <span>{{ t("update_btn_download") }}</span>
        </button>
        <button
          v-else
          @click="emit('open-release')"
          class="px-3 py-1.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-700 text-white shadow-sm transition flex items-center gap-1.5 whitespace-nowrap"
        >
          <ExternalLink class="w-3.5 h-3.5" />
          <span>{{ t("update_btn_view_release") }}</span>
        </button>
        <button
          @click="emit('open-details')"
          class="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white/90 dark:bg-slate-800/90 hover:bg-white dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 transition whitespace-nowrap"
        >
          {{ t("update_btn_details") }}
        </button>
        <button
          @click="emit('skip')"
          class="px-2 py-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition whitespace-nowrap"
        >
          {{ t("update_btn_skip_version") }}
        </button>
        <button
          @click="emit('dismiss')"
          class="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 rounded"
          :title="t('update_btn_later')"
        >
          <X class="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  </div>
</template>
