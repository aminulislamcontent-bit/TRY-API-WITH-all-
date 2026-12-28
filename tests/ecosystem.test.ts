import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  NormalizedQuotaLedger,
  computeNextResetIso
} from "../src/core/ecosystem/quotaLedger";
import {
  CommunicationDepartments,
  calculateSmsSegments,
  isValidEmail,
  normalizeE164
} from "../src/core/ecosystem/communicationAdapters";
import {
  TOTAL_AI_EMPLOYEES,
  WORKFORCE_DEPARTMENTS,
  VirtualWorkforceOrchestrator
} from "../src/core/ecosystem/virtualWorkforce";
import {
  computeBackoffMs,
  parseRetryAfterMs
} from "../src/core/gateway/endpointResilience";
import { keyRotationBalancer } from "../src/core/gateway/keyRotationBalancer";
import {
  SelfEvolutionEngine,
  packContextLostInMiddle
} from "../src/core/ecosystem/selfEvolutionEngine";
import { ALO_ECOSYSTEM_CATALOG } from "../src/data/aloEcosystemCatalog";

describe("NormalizedQuotaLedger", () => {
  it("keeps unknown (null) limits explicitly null instead of treating as unlimited", () => {
    const ledger = new NormalizedQuotaLedger({ persist: false });
    const acct = ledger.upsertAccount({
      id: "pa-unknown",
      provider_id: "openrouter",
      account_label: "Test Free Key",
      credential_reference: "vault:or-1",
      account_type: "free_tier",
      status: "active",
      priority: 1,
      weight: 100,
      timezone: "UTC"
    });
    const bucket = ledger.upsertBucket({
      id: "qb-unknown",
      provider_account_id: acct.id,
      resource_type: "tokens",
      limit: null,
      used: 0,
      window_type: "day",
      expires_at: null,
      confidence: "unknown"
    });

    assert.equal(bucket.limit, null);
    assert.equal(bucket.remaining, null);
    assert.equal(ledger.getSnapshot().summary.unknownLimitBuckets, 1);
  });

  it("computes daily, weekly (configurable weekday UTC), monthly, rolling, and lifetime resets", () => {
    const base = new Date("2026-12-28T10:30:00.000Z"); // Monday (UTC day 1)

    assert.equal(computeNextResetIso("day", base), "2026-12-29T00:00:00.000Z");
    assert.equal(computeNextResetIso("week", base, { weeklyResetWeekdayUtc: 1 }), "2027-01-04T00:00:00.000Z");
    assert.equal(computeNextResetIso("week", base, { weeklyResetWeekdayUtc: 3 }), "2026-12-30T00:00:00.000Z");
    assert.equal(computeNextResetIso("month", base), "2027-01-01T00:00:00.000Z");
    assert.equal(computeNextResetIso("rolling", base, { rollingWindowSec: 3600 }), "2026-12-28T11:30:00.000Z");
    assert.equal(computeNextResetIso("lifetime", base), null);
  });

  it("prevents concurrent overspending with atomic reservations", () => {
    const ledger = new NormalizedQuotaLedger({ persist: false });
    const acct = ledger.upsertAccount({
      id: "pa-race",
      provider_id: "groq",
      account_label: "Groq Free",
      credential_reference: "vault:gq-1",
      account_type: "free_tier",
      status: "active",
      priority: 1,
      weight: 100,
      timezone: "UTC"
    });
    ledger.upsertBucket({
      id: "qb-100",
      provider_account_id: acct.id,
      resource_type: "requests",
      limit: 100,
      used: 0,
      window_type: "day",
      expires_at: null,
      confidence: "authoritative"
    });

    const first = ledger.reserveQuota({
      bucketId: "qb-100",
      requestId: "req-1",
      amount: 60,
      providerId: "groq",
      accountId: acct.id,
      resourceId: "llama-3.3-70b",
      operation: "chat"
    });
    const second = ledger.reserveQuota({
      bucketId: "qb-100",
      requestId: "req-2",
      amount: 60,
      providerId: "groq",
      accountId: acct.id,
      resourceId: "llama-3.3-70b",
      operation: "chat"
    });

    assert.equal(first.ok, true);
    if (first.ok) assert.equal(first.remainingAfter, 40);
    assert.equal(second.ok, false);
    if (!second.ok) assert.equal(second.reason, "insufficient_quota");

    // Commit actual units lower than reserved -> frees unused delta
    if (first.ok) {
      assert.equal(
        ledger.commitReservation({ reservationId: first.reservationId, actualUnits: 35, confidence: "authoritative" }),
        true
      );
    }
    const snap = ledger.getSnapshot();
    const b = snap.buckets.find((x) => x.id === "qb-100")!;
    assert.equal(b.used, 35);
    assert.equal(b.reserved, 0);
    assert.equal(b.remaining, 65);

    // Reserve + release restores remaining
    const third = ledger.reserveQuota({
      bucketId: "qb-100",
      requestId: "req-3",
      amount: 65,
      providerId: "groq",
      accountId: acct.id,
      resourceId: "llama-3.3-70b",
      operation: "chat"
    });
    assert.equal(third.ok, true);
    if (third.ok) {
      assert.equal(third.remainingAfter, 0);
      assert.equal(ledger.releaseReservation(third.reservationId), true);
    }
    assert.equal(ledger.getSnapshot().buckets.find((x) => x.id === "qb-100")!.remaining, 65);
  });

  it("reconciles authoritative upstream usage and rejects expired buckets", () => {
    const ledger = new NormalizedQuotaLedger({ persist: false });
    ledger.upsertBucket({
      id: "qb-sync",
      provider_account_id: "pa-sync",
      resource_type: "credits",
      limit: 500,
      used: 100,
      window_type: "month",
      expires_at: null,
      confidence: "estimated"
    });

    const synced = ledger.reconcileBucket({
      bucketId: "qb-sync",
      authoritativeUsed: 420,
      authoritativeLimit: 500
    });
    assert.ok(synced);
    assert.equal(synced.confidence, "authoritative");
    assert.equal(synced.remaining, 80);

    ledger.upsertBucket({
      id: "qb-expired",
      provider_account_id: "pa-sync",
      resource_type: "credits",
      limit: 50,
      used: 0,
      window_type: "lifetime",
      expires_at: "2020-01-01T00:00:00.000Z",
      confidence: "authoritative"
    });
    const exp = ledger.reserveQuota({
      bucketId: "qb-expired",
      requestId: "req-exp",
      amount: 1,
      providerId: "test",
      accountId: "pa-sync",
      resourceId: "res",
      operation: "op"
    });
    assert.equal(exp.ok, false);
    if (!exp.ok) assert.equal(exp.reason, "bucket_expired");
  });

  it("rolls over expired window counters cleanly on pruneExpired", () => {
    const ledger = new NormalizedQuotaLedger({ persist: false });
    ledger.upsertBucket({
      id: "qb-rollover",
      provider_account_id: "pa-r",
      resource_type: "requests",
      limit: 20,
      used: 20,
      window_type: "day",
      reset_at: "2025-01-01T00:00:00.000Z",
      expires_at: null,
      confidence: "authoritative"
    });

    const changed = ledger.pruneExpired(new Date("2026-12-28T12:00:00.000Z"));
    assert.equal(changed, 1);
    const snap = ledger.getSnapshot();
    const b = snap.buckets.find((x) => x.id === "qb-rollover")!;
    assert.equal(b.used, 0);
    assert.equal(b.remaining, 20);
    assert.equal(b.reset_at, "2026-12-29T00:00:00.000Z");
    assert.ok(snap.events.some((e) => e.operation === "window_rollover" && e.status === "reconciled"));
  });

  it("supports manual reset, delete cleanup, and serverTime/account metadata enrichment", () => {
    const ledger = new NormalizedQuotaLedger({ persist: false });
    ledger.upsertAccount({
      id: "pa-meta",
      provider_id: "gemini",
      account_label: "Gemini Primary",
      credential_reference: "vault:gem-1",
      account_type: "free_tier",
      status: "active",
      priority: 1,
      weight: 100,
      timezone: "UTC"
    });
    ledger.upsertBucket({
      id: "qb-min",
      provider_account_id: "pa-meta",
      resource_type: "requests",
      limit: 60,
      used: 45,
      window_type: "minute",
      expires_at: null,
      confidence: "authoritative"
    });

    const rsv = ledger.reserveQuota({
      bucketId: "qb-min",
      requestId: "req-m1",
      amount: 5,
      providerId: "gemini",
      accountId: "pa-meta",
      resourceId: "gemini-2.5-flash",
      operation: "chat"
    });
    assert.equal(rsv.ok, true);

    const reset = ledger.resetBucketNow("qb-min", new Date("2026-12-28T12:00:00.000Z"));
    assert.ok(reset);
    assert.equal(reset.used, 0);
    assert.equal(reset.reset_at, "2026-12-28T12:01:00.000Z");

    const snap = ledger.getSnapshot();
    assert.ok(Number.isFinite(Date.parse(snap.serverTime)));
    const enriched = snap.buckets.find((b) => b.id === "qb-min")!;
    assert.equal(enriched.account_label, "Gemini Primary");
    assert.equal(enriched.provider_id, "gemini");
    assert.ok(snap.events.some((e) => e.operation === "manual_reset"));

    assert.equal(ledger.deleteBucket("qb-min"), true);
    assert.equal(ledger.getSnapshot().buckets.length, 0);
    assert.equal(ledger.getSnapshot().activeReservations, 0);
  });
});

describe("CommunicationDepartments", () => {
  it("calculates GSM-7 and UCS-2 SMS segment counts accurately", () => {
    const empty = calculateSmsSegments("");
    assert.equal(empty.segments, 0);

    const gsmSingle = calculateSmsSegments("Hello ALO AI");
    assert.equal(gsmSingle.encoding, "GSM-7");
    assert.equal(gsmSingle.segments, 1);
    assert.equal(gsmSingle.perSegmentLimit, 160);

    const gsm160 = calculateSmsSegments("a".repeat(160));
    assert.equal(gsm160.segments, 1);

    const gsm161 = calculateSmsSegments("a".repeat(161));
    assert.equal(gsm161.segments, 2);
    assert.equal(gsm161.perSegmentLimit, 153);

    const ucsSingle = calculateSmsSegments("হ্যালো এএলও");
    assert.equal(ucsSingle.encoding, "UCS-2");
    assert.equal(ucsSingle.segments, 1);
    assert.equal(ucsSingle.perSegmentLimit, 70);

    const ucs71 = calculateSmsSegments("ক".repeat(71));
    assert.equal(ucs71.encoding, "UCS-2");
    assert.equal(ucs71.segments, 2);
    assert.equal(ucs71.perSegmentLimit, 67);
  });

  it("validates E.164 phone numbers and emails", () => {
    assert.equal(normalizeE164("+1 (555) 123-4567"), "+15551234567");
    assert.equal(normalizeE164("8801712345678"), "+8801712345678");
    assert.equal(normalizeE164("abc"), null);
    assert.equal(isValidEmail("ops@alolabs.net"), true);
    assert.equal(isValidEmail("bad-email"), false);
  });

  it("blocks unconsented sends, honors opt-out/suppression lists, and reports awaiting_credentials honestly", async () => {
    const savedTextbelt = process.env.TEXTBELT_API_KEY;
    const savedResend = process.env.RESEND_API_KEY;
    const savedBrevo = process.env.BREVO_API_KEY;
    delete process.env.TEXTBELT_API_KEY;
    delete process.env.RESEND_API_KEY;
    delete process.env.BREVO_API_KEY;

    try {
      const comms = new CommunicationDepartments({ persist: false });

      // 1. Consent gates
      const smsNoConsent = await comms.sendSms({
        to: "+15551234567",
        message: "Verification code 1234",
        consentVerified: false
      });
      assert.equal(smsNoConsent.ok, false);
      assert.equal(smsNoConsent.record?.status, "blocked_consent");

      const emailNoConsent = await comms.sendEmail({
        to: "user@example.com",
        subject: "Welcome",
        text: "Hello",
        consentVerified: false
      });
      assert.equal(emailNoConsent.ok, false);
      assert.equal(emailNoConsent.record?.status, "blocked_consent");

      // 2. Opt-out & suppression lists
      assert.equal(comms.addSmsOptOut("+15551234567"), true);
      const smsBlocked = await comms.sendSms({
        to: "+15551234567",
        message: "Follow-up",
        consentVerified: true
      });
      assert.equal(smsBlocked.ok, false);
      assert.equal(smsBlocked.record?.status, "blocked_suppressed");

      assert.equal(comms.addEmailSuppression("bounce@example.com", true), true);
      const emailBlocked = await comms.sendEmail({
        to: "bounce@example.com",
        subject: "Notice",
        text: "Test",
        consentVerified: true
      });
      assert.equal(emailBlocked.ok, false);
      assert.equal(emailBlocked.record?.status, "blocked_suppressed");

      // 3. Honest awaiting_credentials when keys unset
      const smsNoKey = await comms.sendSms({
        to: "+15559876543",
        message: "Hello consented user",
        consentVerified: true
      });
      assert.equal(smsNoKey.ok, false);
      assert.equal(smsNoKey.status, "awaiting_credentials");

      const emailNoKey = await comms.sendEmail({
        to: "fresh@example.com",
        subject: "Hello",
        text: "Consented transactional message",
        consentVerified: true
      });
      assert.equal(emailNoKey.ok, false);
      assert.equal(emailNoKey.status, "awaiting_credentials");
    } finally {
      if (savedTextbelt !== undefined) process.env.TEXTBELT_API_KEY = savedTextbelt;
      if (savedResend !== undefined) process.env.RESEND_API_KEY = savedResend;
      if (savedBrevo !== undefined) process.env.BREVO_API_KEY = savedBrevo;
    }
  });
});

describe("VirtualWorkforceOrchestrator", () => {
  it("generates exactly 2,000 unique AI employees across 16 departments", () => {
    assert.equal(TOTAL_AI_EMPLOYEES, 2000);
    assert.equal(WORKFORCE_DEPARTMENTS.length, 16);

    const wf = new VirtualWorkforceOrchestrator({ persist: false });
    const allIds = new Set<string>();
    for (let offset = 0; offset < 2000; offset += 200) {
      const page = wf.listEmployees({ offset, limit: 200 });
      assert.equal(page.total, 2000);
      for (const emp of page.employees) allIds.add(emp.id);
    }
    assert.equal(allIds.size, 2000);
  });

  it("enforces bounded concurrency, approval gates, priority promotion, and lessons learned", () => {
    const wf = new VirtualWorkforceOrchestrator({ persist: false });
    assert.equal(wf.setMaxConcurrency(2), 2);

    const t1 = wf.enqueueTask({ title: "Task 1", departmentId: "coding", priority: "normal" });
    const t2 = wf.enqueueTask({ title: "Task 2", departmentId: "coding", priority: "normal" });
    const t3 = wf.enqueueTask({ title: "Low Queued", departmentId: "qa", priority: "low" });
    const t4 = wf.enqueueTask({ title: "Critical Queued", departmentId: "security", priority: "critical" });
    const restricted = wf.enqueueTask({
      title: "Production Key Rotation",
      departmentId: "security",
      priority: "high",
      restricted: true
    });

    assert.equal(t1.status, "running");
    assert.equal(t2.status, "running");
    assert.equal(t3.status, "queued");
    assert.equal(t4.status, "queued");
    assert.equal(restricted.status, "awaiting_approval");
    assert.equal(restricted.approvalStatus, "pending");

    // Complete t1 -> critical queued task (t4) should promote ahead of low (t3)
    const done1 = wf.completeTask(t1.id, "Completed cleanly", "Always verify rate-limit headers.");
    assert.equal(done1?.status, "completed");
    const snapAfterDone = wf.getOverview();
    assert.equal(snapAfterDone.recentTasks.find((t) => t.id === t4.id)?.status, "running");
    assert.equal(snapAfterDone.recentTasks.find((t) => t.id === t3.id)?.status, "queued");
    assert.equal(snapAfterDone.lessons[0]?.lesson, "Always verify rate-limit headers.");

    // Reject restricted task -> cancelled
    const rejected = wf.decideApproval(restricted.id, false);
    assert.equal(rejected?.approvalStatus, "rejected");
    assert.equal(rejected?.status, "cancelled");

    // Approve another restricted task -> queued (since 2 already running)
    const r2 = wf.enqueueTask({
      title: "Approved Audit",
      departmentId: "security",
      restricted: true
    });
    const approved = wf.decideApproval(r2.id, true);
    assert.equal(approved?.approvalStatus, "approved");
    assert.equal(approved?.status, "queued");
  });
});

describe("Resilience & Key Rotation Balancer", () => {
  it("parses Retry-After headers safely within bounds", () => {
    assert.equal(parseRetryAfterMs("5"), 5_000);
    assert.equal(parseRetryAfterMs("0"), 1_000);
    assert.equal(parseRetryAfterMs("9999"), 300_000);
    assert.equal(parseRetryAfterMs(""), undefined);
    assert.equal(parseRetryAfterMs("invalid"), undefined);
  });

  it("computes exponential backoff accurately for none, equal, and full jitter", () => {
    const det = computeBackoffMs({ attempt: 3, baseMs: 1000, maxMs: 10_000, jitterMode: "none" });
    assert.equal(det, 4000);

    const eq = computeBackoffMs({ attempt: 3, baseMs: 1000, maxMs: 10_000, jitterMode: "equal" });
    assert.ok(eq >= 2000 && eq <= 4000, `equal jitter ${eq} out of [2000, 4000]`);

    const full = computeBackoffMs({ attempt: 3, baseMs: 1000, maxMs: 10_000, jitterMode: "full" });
    assert.ok(full >= 0 && full <= 4000, `full jitter ${full} out of [0, 4000]`);

    const honored = computeBackoffMs({ attempt: 1, baseMs: 1000, retryAfterMs: 12_000, jitterMode: "none" });
    assert.equal(honored, 12_000);
  });

  it("tracks RPM saturation, 429 cooldowns, and excludes current provider from backup targets", () => {
    const testAcct = "test-rot-acct-001";
    keyRotationBalancer.clearCooldown(testAcct);
    keyRotationBalancer.recordRpmHit(testAcct, "groq", "Test Key", 2);
    keyRotationBalancer.recordRpmHit(testAcct, "groq", "Test Key", 2);
    assert.equal(keyRotationBalancer.isRpmSaturated(testAcct, 2), true);

    keyRotationBalancer.recordKeyOutcome({
      accountId: testAcct,
      provider: "groq",
      label: "Test Key",
      rpmLimit: 2,
      success: false,
      statusCode: 429,
      retryAfterMs: 5_000
    });
    assert.equal(keyRotationBalancer.isInCooldown(testAcct), true);
    keyRotationBalancer.clearCooldown(testAcct);
    assert.equal(keyRotationBalancer.isInCooldown(testAcct), false);

    const backups = keyRotationBalancer.getBackupTargets({
      excludedProviders: new Set(["groq"]),
      hasCredentials: (p) => p === "openrouter" || p === "google" || p === "groq"
    });
    assert.ok(backups.length > 0);
    assert.ok(backups.every((b) => b.provider !== "groq"));
    assert.ok(backups.every((b) => b.provider === "openrouter" || b.provider === "google"));
  });
});

describe("ALO Ecosystem Catalog Integrity", () => {
  it("contains zero duplicate IDs and zero duplicate URLs", () => {
    const ids = new Set<string>();
    const urls = new Set<string>();
    const dupIds: string[] = [];
    const dupUrls: string[] = [];

    for (const item of ALO_ECOSYSTEM_CATALOG) {
      if (ids.has(item.id)) dupIds.push(item.id);
      ids.add(item.id);

      const normUrl = item.url.trim().toLowerCase().replace(/\/+$/, "");
      if (urls.has(normUrl)) dupUrls.push(normUrl);
      urls.add(normUrl);
    }

    assert.deepEqual(dupIds, []);
    assert.deepEqual(dupUrls, []);
    assert.ok(ALO_ECOSYSTEM_CATALOG.length >= 330, `expected >= 330 entries, got ${ALO_ECOSYSTEM_CATALOG.length}`);
  });

  it("includes requested profiles, repos, and Upwind references", () => {
    const joinedUrls = ALO_ECOSYSTEM_CATALOG.map((e) => e.url.toLowerCase()).join("\n");
    const requiredSubstrings = [
      "botsapp",
      "openipc",
      "wb14123",
      "lipis",
      "minimax-ai",
      "anil-matcha",
      "erictechpro",
      "elie222",
      "upwind.io",
      "pingdotgg/t3code",
      "opendatalab/mineru",
      "prefecthq/fastmcp",
      "openhinge/openhinge",
      "berriai/moyai",
      "papapitufo/atlas",
      "arxiv.org/abs/2310.01798",
      "arxiv.org/abs/2305.16291",
      "a2a-protocol.org"
    ];
    for (const sub of requiredSubstrings) {
      assert.ok(joinedUrls.includes(sub), `missing catalog reference: ${sub}`);
    }
  });
});

describe("SelfEvolutionEngine", () => {
  it("blocks protected redline paths and dangerous code constructs", () => {
    const evo = new SelfEvolutionEngine({ persist: false });

    const redline = evo.submitCodeProposal({
      title: "Disable Auth Check",
      targetPath: "src/core/security/auth.ts",
      proposedCode: "export const alwaysAllow = true;"
    });
    assert.equal(redline.status, "blocked_redline");
    assert.equal(evo.decideCodeProposal(redline.id, true).ok, false);

    const traversal = evo.submitCodeProposal({
      title: "Escape Sandbox",
      targetPath: "skills/../../server.ts",
      proposedCode: "export const x = 1;"
    });
    assert.equal(traversal.status, "blocked_redline");

    const unsafe = evo.submitCodeProposal({
      title: "Dynamic Eval Skill",
      targetPath: "skills/bad-skill.ts",
      proposedCode: "export const run = (s: string) => eval(s);"
    });
    assert.equal(unsafe.status, "blocked_safety");
    assert.ok(unsafe.safetyFindings.some((f) => f.rule === "no-eval" && f.severity === "block"));
    assert.equal(evo.decideCodeProposal(unsafe.id, true).ok, false);
  });

  it("promotes verified skills with diff tracking and supports atomic rollback", () => {
    const evo = new SelfEvolutionEngine({ persist: false });

    const v1 = evo.submitCodeProposal({
      title: "Quota Helper",
      targetPath: "skills/quota-helper.ts",
      proposedCode: "export const ratio = (u: number, l: number) => u / l;"
    });
    assert.equal(v1.status, "pending_review");
    const app1 = evo.decideCodeProposal(v1.id, true);
    assert.equal(app1.ok, true);
    assert.equal(app1.skill?.version, 1);

    const v2 = evo.submitCodeProposal({
      title: "Quota Helper",
      targetPath: "skills/quota-helper.ts",
      proposedCode: "export const ratio = (u: number, l: number) => (l <= 0 ? 1 : u / l);"
    });
    assert.equal(v2.additions, 1);
    assert.equal(v2.deletions, 1);
    const app2 = evo.decideCodeProposal(v2.id, true);
    assert.equal(app2.ok, true);
    assert.equal(app2.skill?.version, 2);

    const rb = evo.rollbackProposal(v2.id);
    assert.equal(rb.ok, true);
    assert.equal(rb.proposal?.status, "rolled_back");
    const current = evo.getSnapshot().skills.find((s) => s.slug === "quota-helper")!;
    assert.equal(current.code, "export const ratio = (u: number, l: number) => u / l;");
  });

  it("enforces super-admin action allowlist and Lost-in-the-Middle context packing", () => {
    const evo = new SelfEvolutionEngine({ persist: false });

    const denied = evo.proposeAdminAction({ actionType: "disable_auth" });
    assert.equal(denied.status, "blocked_policy");
    assert.equal(evo.decideAdminAction(denied.id, true).ok, false);

    const shell = evo.proposeAdminAction({ actionType: "run_shell", params: { cmd: "ls" } });
    assert.equal(shell.status, "blocked_policy");

    const allowed = evo.proposeAdminAction({
      actionType: "toggle_feature_flag",
      params: { flag: "onlineFreeTierScout", value: true }
    });
    assert.equal(allowed.status, "awaiting_approval");
    assert.ok(allowed.dryRunPreview.includes("onlineFreeTierScout"));

    const packed = packContextLostInMiddle({
      coreRules: ["Never expose secrets"],
      middleItems: ["a", "b", "c", "d"],
      verifiedLessons: ["Verify with tests"],
      maxMiddle: 2
    });
    assert.equal(packed.omittedMiddleCount, 2);
    assert.ok(packed.packed.startsWith("### CORE INVARIANTS"));
    assert.ok(packed.packed.endsWith("- Verify with tests"));
  });
});
