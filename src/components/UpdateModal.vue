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
import {
  UPDATE_FREQUENCY_OPTIONS,
  type UpdateCheckFrequency,
  type UpdateCheckResult,
  type UpdateProgressEvent,
} from "../types";

defineProps<{
  open: boolean;
  appVersion: string;
  frequency: UpdateCheckFrequency;
  useProxy: boolean;
  proxyUrlPreview: string;
  lastCheckedLabel: string;
  checkResult: UpdateCheckResult | null;
  isChecking: boolean;
  isDownloading: boolean;
  progress: UpdateProgressEvent | null;
  progressStageLabel: string;
  checkError: string;
  downloadError: string;
  installMessage: string;
  formatBytes: (bytes?: number | null) => string;
}>();

const emit = defineEmits<{
  (e: "close"): void;
  (e: "set-frequency", freq: UpdateCheckFrequency): void;
  (e: "toggle-proxy"): void;
  (e: "check"): void;
  (e: "download"): void;
  (e: "cancel"): void;
  (e: "skip"): void;
  (e: "open-release"): void;
}>();
</script>

<template>
  <div
    v-if="open"
    class="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex items-center justify-center p-4 animate-in fade-in"
  >
    <div class="bg-white dark:bg-slate-800 rounded-xl max-w-lg w-full p-5 space-y-4 shadow-xl border border-slate-200 dark:border-slate-700 max-h-[85vh] flex flex-col">
      <div class="flex items-center justify-between border-b border-slate-100 dark:border-slate-700/60 pb-2.5 shrink-0">
        <div class="flex items-center gap-2">
          <ArrowUpCircle class="w-5 h-5 text-sky-600 dark:text-sky-400" />
          <h3 class="text-sm font-bold text-slate-900 dark:text-white">{{ t("update_modal_title") }}</h3>
        </div>
        <button
          @click="emit('close')"
          :disabled="isDownloading"
          class="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 disabled:opacity-40"
        >
          <X class="w-4 h-4" />
        </button>
      </div>

      <div class="space-y-3 overflow-y-auto pr-1 flex-1 min-h-0">
        <!-- Version summary -->
        <div class="grid grid-cols-2 gap-3">
          <div class="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/50 border border-slate-200/80 dark:border-slate-700/60">
            <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ t("update_current_version") }}</div>
            <div class="text-sm font-bold font-mono text-slate-900 dark:text-white mt-0.5">v{{ appVersion }}</div>
          </div>
          <div class="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/50 border border-slate-200/80 dark:border-slate-700/60">
            <div class="text-[11px] text-slate-500 dark:text-slate-400">{{ t("update_latest_version") }}</div>
            <div class="text-sm font-bold font-mono mt-0.5 flex items-center gap-1.5">
              <span :class="checkResult?.has_update ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-900 dark:text-white'">
                {{ checkResult ? `v${checkResult.latest_version}` : '--' }}
              </span>
              <span
                v-if="checkResult?.has_update"
                class="text-[10px] px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-700 dark:bg-emerald-900/50 dark:text-emerald-300 font-sans font-semibold"
              >
                NEW
              </span>
            </div>
          </div>
        </div>

        <!-- Frequency & Proxy Controls -->
        <div class="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/50 border border-slate-200/80 dark:border-slate-700/60 space-y-2.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <span class="text-xs font-medium text-slate-600 dark:text-slate-300">{{ t("update_check_frequency") }}</span>
            <div class="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 p-0.5">
              <button
                v-for="opt in UPDATE_FREQUENCY_OPTIONS"
                :key="opt.id"
                @click="emit('set-frequency', opt.id)"
                :class="[
                  'px-2 py-0.5 text-[11px] font-medium rounded-md transition',
                  frequency === opt.id
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700/60'
                ]"
              >
                {{ t(opt.labelKey) }}
              </button>
            </div>
          </div>

          <div class="flex items-center justify-between gap-2">
            <label class="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                :checked="useProxy"
                @change="emit('toggle-proxy')"
                class="rounded text-sky-600 focus:ring-sky-500 border-slate-300 dark:border-slate-600 dark:bg-slate-700 w-3.5 h-3.5 cursor-pointer"
              />
              <span>{{ t("update_use_proxy") }}</span>
            </label>
            <span class="text-[11px] font-mono text-slate-500 dark:text-slate-400">
              {{ useProxy ? proxyUrlPreview : t("update_direct_mode_label") }}
            </span>
          </div>

          <div class="text-[11px] text-slate-400 flex items-center justify-between">
            <span>{{ t("update_last_checked") }}: {{ lastCheckedLabel }}</span>
            <button
              @click="emit('open-release')"
              class="text-sky-600 dark:text-sky-400 hover:underline flex items-center gap-1"
            >
              <span>{{ t("update_btn_view_release") }}</span>
              <ExternalLink class="w-3 h-3" />
            </button>
          </div>
        </div>

        <!-- Asset info -->
        <div
          v-if="checkResult?.has_update && checkResult.asset"
          class="p-2.5 rounded-lg bg-sky-50/70 dark:bg-sky-950/30 border border-sky-200/80 dark:border-sky-800/50 text-xs flex items-center justify-between gap-2"
        >
          <div class="min-w-0">
            <div class="text-[11px] text-sky-700 dark:text-sky-300 font-semibold">{{ t("update_package_info") }}</div>
            <div class="font-mono text-[11px] text-slate-700 dark:text-slate-200 truncate">{{ checkResult.asset.name }}</div>
          </div>
          <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
            {{ formatBytes(checkResult.asset.size) }}
          </span>
        </div>
        <div
          v-else-if="checkResult?.has_update && !checkResult.asset"
          class="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs"
        >
          {{ t("update_no_asset_tip") }}
        </div>

        <!-- Release notes -->
        <div v-if="checkResult" class="space-y-1.5">
          <div class="text-xs font-semibold text-slate-700 dark:text-slate-300">{{ t("update_release_notes") }}</div>
          <div class="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-700 text-xs text-slate-700 dark:text-slate-300 max-h-44 overflow-y-auto whitespace-pre-wrap leading-relaxed select-text font-sans">
            {{ checkResult.release_notes || t("update_no_release_notes") }}
          </div>
        </div>

        <!-- Real-time Download Progress -->
        <div v-if="isDownloading || progress" class="p-3 rounded-lg bg-slate-50 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-700 space-y-2">
          <div class="flex items-center justify-between text-xs">
            <span class="font-semibold text-slate-800 dark:text-slate-100">{{ progressStageLabel }}</span>
            <span class="font-mono text-emerald-600 dark:text-emerald-400 font-semibold">
              {{ (progress?.percent || 0).toFixed(1) }}%
            </span>
          </div>
          <div class="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-700 overflow-hidden">
            <div
              class="h-full bg-gradient-to-r from-sky-500 to-emerald-500 transition-all duration-150"
              :style="{ width: `${Math.min(100, Math.max(0, progress?.percent || 0))}%` }"
            ></div>
          </div>
          <div class="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-slate-400">
            <span>
              {{ formatBytes(progress?.downloaded_bytes || 0) }}
              <template v-if="progress && progress.total_bytes > 0">
                / {{ formatBytes(progress.total_bytes) }}
              </template>
            </span>
            <span v-if="progress && progress.speed_bytes_per_sec > 0">
              {{ formatBytes(progress.speed_bytes_per_sec) }}/s
            </span>
          </div>
        </div>

        <div
          v-if="installMessage"
          class="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs"
        >
          {{ installMessage }}
        </div>

        <div
          v-if="checkError || downloadError"
          class="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-600 dark:text-rose-400 text-xs flex items-start gap-2"
        >
          <AlertCircle class="w-4 h-4 shrink-0 mt-0.5" />
          <span class="break-words">{{ downloadError || checkError }}</span>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-slate-700/60 shrink-0">
        <div class="flex items-center gap-2">
          <button
            v-if="checkResult?.has_update && !isDownloading"
            @click="emit('skip')"
            class="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-600 dark:text-slate-300 transition"
          >
            {{ t("update_btn_skip_version") }}
          </button>
        </div>

        <div class="flex items-center gap-2">
          <button
            v-if="isDownloading"
            @click="emit('cancel')"
            class="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-rose-600 hover:bg-rose-700 text-white transition"
          >
            {{ t("update_btn_cancel_download") }}
          </button>
          <template v-else>
            <button
              @click="emit('check')"
              :disabled="isChecking"
              class="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition flex items-center gap-1.5 disabled:opacity-50"
            >
              <RotateCw :class="['w-3.5 h-3.5', isChecking ? 'animate-spin' : '']" />
              <span>{{ isChecking ? t("update_btn_checking") : t("update_btn_check") }}</span>
            </button>
            <button
              v-if="checkResult?.has_update && checkResult.asset"
              @click="emit('download')"
              class="px-4 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white shadow-sm transition flex items-center gap-1.5"
            >
              <Download class="w-3.5 h-3.5" />
              <span>{{ t("update_btn_download") }}</span>
            </button>
            <button
              @click="emit('close')"
              class="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-300 transition"
            >
              {{ checkResult?.has_update ? t("update_btn_later") : t("diag_close") }}
            </button>
          </template>
        </div>
      </div>
    </div>
  </div>
</template>
