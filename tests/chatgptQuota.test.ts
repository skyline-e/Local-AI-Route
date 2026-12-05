import assert from "node:assert/strict";
import test from "node:test";
import type { AccountProfile } from "../src/types.ts";
import {
  computeEffectiveResetSeconds,
  getChatgptMiniPills,
  getChatgptQuotaView,
} from "../src/chatgptQuota.ts";

function makeChatgptAccount(
  windows: NonNullable<AccountProfile["quota"]>["windows"],
  opts?: {
    plan_type?: string;
    extra_info?: Record<string, string>;
  },
): AccountProfile {
  return {
    id: "chatgpt-1",
    provider: "chatgpt",
    name: "work",
    email: "work@example.com",
    account_id: "org-team-123",
    plan_type: opts?.plan_type,
    created_at: "2026-12-01 10:00:00",
    is_active: true,
    quota: {
      provider: "chatgpt",
      account_id: "chatgpt-1",
      email: "work@example.com",
      plan_type: opts?.plan_type,
      fetched_at: "2026-12-06 03:50:00",
      windows,
      extra_info: opts?.extra_info || {},
    },
  };
}

test("sorts 5h before weekly and builds mini pills cleanly", () => {
  const acct = makeChatgptAccount(
    [
      {
        name: "周用量限制",
        remaining_percent: 42,
        used_percent: 58,
        window_key: "chatgpt:weekly",
        window_kind: "bucket",
        reset_in_seconds: 86400,
        resets_at: "2026-12-07 10:00:00",
      },
      {
        name: "5小时速率限制",
        remaining_percent: 95,
        used_percent: 5,
        window_key: "chatgpt:5h",
        window_kind: "bucket",
        reset_in_seconds: 3600,
        resets_at: "2026-12-06 04:50:00",
      },
    ],
    {
      plan_type: "Team",
      extra_info: {
        subscription_source: "live",
        subscription_is_active: "true",
        subscription_will_renew: "true",
        subscription_is_delinquent: "false",
        subscription_expires_at: "2027-01-01 00:00:00",
        reset_credits_remaining: "2",
      },
    },
  );

  const view = getChatgptQuotaView(acct, "zh-CN");
  assert.deepEqual(
    view.windows.map((w) => [w.key, w.remainingPercent]),
    [
      ["chatgpt:5h", 95],
      ["chatgpt:weekly", 42],
    ],
  );
  assert.equal(view.subscription.source, "live");
  assert.equal(view.subscription.isActive, true);
  assert.equal(view.subscription.willRenew, true);
  assert.equal(view.subscription.expiresDate, "2027-01-01");
  assert.equal(view.resetCreditsRemaining, 2);

  const pills = getChatgptMiniPills(acct, "en-US");
  assert.deepEqual(
    pills.map((p) => [p.shortLabel, p.percentageText, p.quotaClass]),
    [
      ["5h", "95%", "high"],
      ["7d", "42%", "medium"],
    ],
  );
});

test("ignores synthetic fallback windows without numeric usage and surfaces stale errors", () => {
  const acct = makeChatgptAccount(
    [
      {
        name: "5小时速率限制",
        remaining_percent: 20,
        used_percent: 80,
        window_key: "chatgpt:5h",
        window_kind: "bucket",
        stale: true,
      },
    ],
    {
      extra_info: {
        quota_summary_stale: "true",
        quota_error_message: "401 expired",
        subscription_source: "snapshot",
        subscription_expires_at: "2026-12-20 00:00:00",
      },
    },
  );

  const view = getChatgptQuotaView(acct, "en-US");
  assert.equal(view.isStale, true);
  assert.equal(view.errorMessage, "401 expired");
  assert.equal(view.subscription.source, "snapshot");

  const legacyDummy = makeChatgptAccount([
    {
      name: "ChatGPT 账号就绪 (Account Ready)",
      used_percent: null,
      remaining_percent: null,
    },
  ]);
  assert.equal(getChatgptQuotaView(legacyDummy, "zh-CN").windows.length, 0);
});

test("computes dynamic remaining countdown from reset_time_iso", () => {
  const baseMs = Date.parse("2026-12-06T04:00:00Z");
  const resetIso = "2026-12-06T05:30:15Z";
  assert.equal(computeEffectiveResetSeconds(100, resetIso, baseMs), 5415);
  assert.equal(computeEffectiveResetSeconds(100, resetIso, baseMs + 6000_000), 0);
  assert.equal(computeEffectiveResetSeconds(120, undefined, baseMs), 120);
});
