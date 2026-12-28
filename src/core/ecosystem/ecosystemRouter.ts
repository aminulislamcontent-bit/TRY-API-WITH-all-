/**
 * Control-plane Express router for ALO Ecosystem OS modules:
 * - Normalized Quota Ledger (accounts, buckets, atomic reserve/commit/release)
 * - SMS & Email Resource Departments
 * - 2,000 AI Employee Virtual Office & Bounded Task Scheduler
 * - Upwind-Inspired Security Command Center & Feature Flags
 *
 * Protected by requireAdminOrSession so external /v1 API keys cannot reach
 * internal management endpoints.
 */
import express from "express";
import { requireAdminOrSession } from "../security/auth";
import { appendAuditLog, getPublicGatewaySnapshot } from "../gateway/gatewayStore";
import { keyRotationBalancer } from "../gateway/keyRotationBalancer";
import {
  normalizedQuotaLedger,
  QuotaConfidence,
  QuotaWindowType,
  ResourceUnitType
} from "./quotaLedger";
import { communicationDepartments } from "./communicationAdapters";
import { virtualWorkforce } from "./virtualWorkforce";
import { securityCommandCenter } from "./securityCommandCenter";
import { selfEvolutionEngine } from "./selfEvolutionEngine";

const VALID_WINDOWS = new Set<QuotaWindowType>([
  "minute",
  "hour",
  "day",
  "week",
  "month",
  "rolling",
  "lifetime"
]);
const VALID_RESOURCES = new Set<ResourceUnitType>([
  "tokens",
  "requests",
  "sms_segments",
  "emails",
  "characters",
  "compute_seconds",
  "storage_bytes",
  "bandwidth_bytes",
  "credits"
]);
const VALID_CONFIDENCE = new Set<QuotaConfidence>(["authoritative", "estimated", "unknown"]);

function enrichLedgerSnapshot() {
  const snap = normalizedQuotaLedger.getSnapshot();
  const buckets = snap.buckets.map((b) => {
    // Live RPM telemetry overlay for gateway-synced per-minute request buckets
    if (b.window_type === "minute" && b.resource_type === "requests" && b.provider_account_id.startsWith("gw-")) {
      const gwAccountId = b.provider_account_id.slice(3);
      const liveRpm = keyRotationBalancer.getRpmUsed(gwAccountId);
      const effectiveUsed = Math.max(b.used, liveRpm);
      const remaining = b.limit === null ? null : Math.max(0, b.limit - effectiveUsed - b.reserved);
      return { ...b, used: effectiveUsed, remaining };
    }
    return b;
  });
  return {
    ...snap,
    buckets,
    summary: {
      ...snap.summary,
      exhaustedBuckets: buckets.filter((b) => b.remaining !== null && b.remaining === 0).length
    }
  };
}

export function createEcosystemAdminRouter() {
  const router = express.Router();
  router.use(requireAdminOrSession);

  // Unified Ecosystem Overview
  router.get("/overview", (_req, res) => {
    const ledger = normalizedQuotaLedger.getSnapshot();
    const comms = communicationDepartments.getSnapshot();
    const workforce = virtualWorkforce.getOverview();
    const security = securityCommandCenter.getPostureReport();
    return res.json({
      success: true,
      canonicalApi: "https://api.alolabs.net/v1",
      ledger: { summary: ledger.summary, activeReservations: ledger.activeReservations },
      comms: {
        smsProviders: comms.sms.providers.length,
        smsReady: comms.sms.providers.filter((p) => p.status === "ready").length,
        emailProviders: comms.email.providers.length,
        emailReady: comms.email.providers.filter((p) => p.status === "ready").length,
        smsOptOutCount: comms.sms.optOutCount,
        emailSuppressionCount: comms.email.suppressionCount
      },
      workforce: {
        totalEmployees: workforce.totalEmployees,
        departmentCount: workforce.departmentCount,
        maxConcurrency: workforce.maxConcurrency,
        scheduler: workforce.scheduler
      },
      security: {
        score: security.score,
        catalogStats: security.catalogStats
      },
      flags: security.flags
    });
  });

  // Quota Ledger
  router.get("/ledger", (_req, res) => {
    return res.json({ success: true, ...enrichLedgerSnapshot() });
  });

  router.post("/ledger/accounts", (req, res) => {
    const b = req.body || {};
    if (!b.provider_id || !b.account_label) {
      return res.status(400).json({ success: false, error: "provider_id and account_label are required." });
    }
    const account = normalizedQuotaLedger.upsertAccount({
      id: typeof b.id === "string" ? b.id : undefined,
      provider_id: String(b.provider_id),
      account_label: String(b.account_label).slice(0, 80),
      credential_reference: String(b.credential_reference || "vault:unlinked").slice(0, 64),
      account_type: b.account_type || "free_tier",
      status: b.status || "awaiting_verification",
      priority: Number(b.priority || 10),
      weight: Number(b.weight || 50),
      timezone: String(b.timezone || "UTC")
    });
    return res.status(201).json({ success: true, account, ...enrichLedgerSnapshot() });
  });

  router.post("/ledger/buckets", (req, res) => {
    const b = req.body || {};
    if (!b.provider_account_id || !b.resource_type || !b.window_type) {
      return res.status(400).json({
        success: false,
        error: "provider_account_id, resource_type, and window_type are required."
      });
    }
    if (!VALID_RESOURCES.has(b.resource_type) || !VALID_WINDOWS.has(b.window_type)) {
      return res.status(400).json({
        success: false,
        error: "Invalid resource_type or window_type."
      });
    }
    const rawLimit = b.limit === null || b.limit === undefined || b.limit === "" ? null : Number(b.limit);
    if (rawLimit !== null && (!Number.isFinite(rawLimit) || rawLimit < 0)) {
      return res.status(400).json({ success: false, error: "limit must be a non-negative number or null." });
    }
    const used = Number(b.used || 0);
    if (!Number.isFinite(used) || used < 0) {
      return res.status(400).json({ success: false, error: "used must be a non-negative number." });
    }
    const confidence: QuotaConfidence = VALID_CONFIDENCE.has(b.confidence) ? b.confidence : "unknown";
    const bucket = normalizedQuotaLedger.upsertBucket({
      id: typeof b.id === "string" ? b.id : undefined,
      provider_account_id: String(b.provider_account_id).slice(0, 80),
      resource_type: b.resource_type,
      limit: rawLimit,
      used,
      window_type: b.window_type,
      rolling_window_sec: b.rolling_window_sec ? Number(b.rolling_window_sec) : undefined,
      weekly_reset_weekday_utc:
        typeof b.weekly_reset_weekday_utc === "number" &&
        b.weekly_reset_weekday_utc >= 0 &&
        b.weekly_reset_weekday_utc <= 6
          ? b.weekly_reset_weekday_utc
          : undefined,
      expires_at: typeof b.expires_at === "string" ? b.expires_at : null,
      confidence
    });
    return res.status(201).json({ success: true, bucket, ...enrichLedgerSnapshot() });
  });

  router.post("/ledger/buckets/:id/reconcile", (req, res) => {
    const b = req.body || {};
    const authoritativeUsed = Number(b.authoritativeUsed);
    if (!Number.isFinite(authoritativeUsed) || authoritativeUsed < 0) {
      return res.status(400).json({ success: false, error: "authoritativeUsed must be a non-negative number." });
    }
    const rawLimit =
      b.authoritativeLimit === undefined
        ? undefined
        : b.authoritativeLimit === null || b.authoritativeLimit === ""
        ? null
        : Number(b.authoritativeLimit);
    if (rawLimit !== undefined && rawLimit !== null && (!Number.isFinite(rawLimit) || rawLimit < 0)) {
      return res.status(400).json({ success: false, error: "authoritativeLimit must be a non-negative number or null." });
    }
    const updated = normalizedQuotaLedger.reconcileBucket({
      bucketId: req.params.id,
      authoritativeUsed,
      authoritativeLimit: rawLimit,
      resetAt: typeof b.resetAt === "string" || b.resetAt === null ? b.resetAt : undefined
    });
    if (!updated) return res.status(404).json({ success: false, error: "Quota bucket not found." });
    return res.json({ success: true, bucket: updated, ...enrichLedgerSnapshot() });
  });

  router.post("/ledger/buckets/:id/reset", (req, res) => {
    const updated = normalizedQuotaLedger.resetBucketNow(req.params.id);
    if (!updated) return res.status(404).json({ success: false, error: "Quota bucket not found." });
    appendAuditLog({
      action: "quota.manual_reset",
      actor: "admin",
      targetType: "gateway",
      targetId: req.params.id,
      summary: `Manually rolled over quota bucket ${req.params.id}`,
      status: "ok"
    });
    return res.json({ success: true, bucket: updated, ...enrichLedgerSnapshot() });
  });

  router.delete("/ledger/buckets/:id", (req, res) => {
    const ok = normalizedQuotaLedger.deleteBucket(req.params.id);
    if (!ok) return res.status(404).json({ success: false, error: "Quota bucket not found." });
    return res.json({ success: true, ...enrichLedgerSnapshot() });
  });

  // Import real connected gateway accounts into normalized minute/day/week/month buckets
  router.post("/ledger/sync-gateway", (_req, res) => {
    const gw = getPublicGatewaySnapshot();
    let syncedAccounts = 0;
    let syncedBuckets = 0;

    for (const acct of gw.accounts) {
      const ledgerAcctId = `gw-${acct.id}`;
      normalizedQuotaLedger.upsertAccount({
        id: ledgerAcctId,
        provider_id: acct.provider,
        account_label: acct.label,
        credential_reference: acct.keyPreview ? `vault:${acct.keyPreview}` : "vault:masked",
        account_type: acct.provider === "ollama" || acct.provider === "local" ? "local" : "free_tier",
        status: acct.isActive ? (acct.cooldownUntil ? "cooling" : "active") : "disabled",
        priority: acct.priority,
        weight: acct.weight,
        timezone: "UTC",
        verified_at: acct.lastVerifiedAt
      });
      syncedAccounts += 1;

      const q = acct.providerQuota;
      const hasRateHeaders = q?.exposure === "rate_limit_headers" || q?.exposure === "provider_reported";
      const liveRpmUsed = keyRotationBalancer.getRpmUsed(acct.id);

      // 1. Per-minute requests (RPM)
      normalizedQuotaLedger.upsertBucket({
        id: `qb-${acct.id}-min-req`,
        provider_account_id: ledgerAcctId,
        resource_type: "requests",
        limit: acct.rpmLimit > 0 ? acct.rpmLimit : null,
        used: liveRpmUsed,
        window_type: "minute",
        reset_at: q?.resetAt || undefined,
        expires_at: null,
        confidence: hasRateHeaders && q?.rpmRemaining !== undefined ? "authoritative" : acct.rpmLimit > 0 ? "estimated" : "unknown"
      });
      syncedBuckets += 1;

      // 2. Daily tokens
      normalizedQuotaLedger.upsertBucket({
        id: `qb-${acct.id}-day-tok`,
        provider_account_id: ledgerAcctId,
        resource_type: "tokens",
        limit: acct.dailyTokenQuota > 0 ? acct.dailyTokenQuota : null,
        used: acct.usedTokensToday,
        window_type: "day",
        expires_at: null,
        confidence: acct.dailyTokenQuota > 0 ? "estimated" : "unknown"
      });
      syncedBuckets += 1;

      // 3. Daily requests (limit unknown unless exposed by upstream)
      normalizedQuotaLedger.upsertBucket({
        id: `qb-${acct.id}-day-req`,
        provider_account_id: ledgerAcctId,
        resource_type: "requests",
        limit: null,
        used: acct.requestsToday,
        window_type: "day",
        expires_at: null,
        confidence: "unknown"
      });
      syncedBuckets += 1;

      // 4. Weekly tokens (projected cap = 7x daily when configured, else UNKNOWN)
      normalizedQuotaLedger.upsertBucket({
        id: `qb-${acct.id}-week-tok`,
        provider_account_id: ledgerAcctId,
        resource_type: "tokens",
        limit: acct.dailyTokenQuota > 0 ? acct.dailyTokenQuota * 7 : null,
        used: acct.usedTokensToday,
        window_type: "week",
        weekly_reset_weekday_utc: 1,
        expires_at: null,
        confidence: acct.dailyTokenQuota > 0 ? "estimated" : "unknown"
      });
      syncedBuckets += 1;

      // 5. Monthly tokens (projected cap = 30x daily when configured, else UNKNOWN)
      normalizedQuotaLedger.upsertBucket({
        id: `qb-${acct.id}-month-tok`,
        provider_account_id: ledgerAcctId,
        resource_type: "tokens",
        limit: acct.dailyTokenQuota > 0 ? acct.dailyTokenQuota * 30 : null,
        used: acct.usedTokensToday,
        window_type: "month",
        expires_at: null,
        confidence: acct.dailyTokenQuota > 0 ? "estimated" : "unknown"
      });
      syncedBuckets += 1;
    }

    return res.json({
      success: true,
      syncedAccounts,
      syncedBuckets,
      ...enrichLedgerSnapshot()
    });
  });

  // SMS & Email Departments
  router.get("/comms", (_req, res) => {
    return res.json({ success: true, ...communicationDepartments.getSnapshot() });
  });

  router.post("/comms/sms/opt-out", (req, res) => {
    const ok = communicationDepartments.addSmsOptOut(String(req.body?.phone || ""));
    if (!ok) return res.status(400).json({ success: false, error: "Valid E.164 phone is required." });
    return res.json({ success: true, ...communicationDepartments.getSnapshot() });
  });

  router.post("/comms/email/suppress", (req, res) => {
    const ok = communicationDepartments.addEmailSuppression(
      String(req.body?.email || ""),
      Boolean(req.body?.bounce)
    );
    if (!ok) return res.status(400).json({ success: false, error: "Valid email address is required." });
    return res.json({ success: true, ...communicationDepartments.getSnapshot() });
  });

  router.post("/comms/sms/send", async (req, res) => {
    const result = await communicationDepartments.sendSms({
      to: String(req.body?.to || ""),
      message: String(req.body?.message || ""),
      consentVerified: Boolean(req.body?.consentVerified)
    });
    return res.status(result.ok ? 200 : 400).json({ success: result.ok, ...result });
  });

  router.post("/comms/email/send", async (req, res) => {
    const result = await communicationDepartments.sendEmail({
      to: String(req.body?.to || ""),
      subject: String(req.body?.subject || ""),
      text: String(req.body?.text || ""),
      from: typeof req.body?.from === "string" ? req.body.from : undefined,
      consentVerified: Boolean(req.body?.consentVerified)
    });
    return res.status(result.ok ? 200 : 400).json({ success: result.ok, ...result });
  });

  // 2,000 AI Workforce & Virtual Office
  router.get("/workforce", (_req, res) => {
    return res.json({ success: true, ...virtualWorkforce.getOverview() });
  });

  router.get("/workforce/employees", (req, res) => {
    const departmentId = typeof req.query.departmentId === "string" ? req.query.departmentId : undefined;
    const offset = Number(req.query.offset || 0);
    const limit = Number(req.query.limit || 40);
    return res.json({ success: true, ...virtualWorkforce.listEmployees({ departmentId, offset, limit }) });
  });

  router.post("/workforce/tasks", (req, res) => {
    const b = req.body || {};
    if (!b.title || typeof b.title !== "string") {
      return res.status(400).json({ success: false, error: "Task title is required." });
    }
    const task = virtualWorkforce.enqueueTask({
      title: b.title,
      departmentId: String(b.departmentId || "discovery"),
      priority: b.priority,
      restricted: Boolean(b.restricted)
    });
    appendAuditLog({
      action: "workforce.enqueue",
      actor: "admin",
      targetType: "gateway",
      targetId: task.id,
      summary: `Assigned "${task.title}" to ${task.departmentId} (${task.status})`,
      status: "ok"
    });
    return res.status(201).json({ success: true, task, ...virtualWorkforce.getOverview() });
  });

  router.post("/workforce/tasks/:id/approve", (req, res) => {
    const approve = Boolean(req.body?.approve);
    const task = virtualWorkforce.decideApproval(req.params.id, approve);
    if (!task) return res.status(404).json({ success: false, error: "Pending approval task not found." });
    return res.json({ success: true, task, ...virtualWorkforce.getOverview() });
  });

  router.post("/workforce/tasks/:id/complete", (req, res) => {
    const task = virtualWorkforce.completeTask(
      req.params.id,
      String(req.body?.summary || "Completed"),
      typeof req.body?.lesson === "string" ? req.body.lesson : undefined
    );
    if (!task) return res.status(404).json({ success: false, error: "Task not found." });
    return res.json({ success: true, task, ...virtualWorkforce.getOverview() });
  });

  router.put("/workforce/concurrency", (req, res) => {
    const maxConcurrency = virtualWorkforce.setMaxConcurrency(Number(req.body?.maxConcurrency || 8));
    return res.json({ success: true, maxConcurrency, ...virtualWorkforce.getOverview() });
  });

  // Security Command Center & Feature Flags
  router.get("/security", (_req, res) => {
    return res.json({ success: true, ...securityCommandCenter.getPostureReport() });
  });

  router.put("/flags", (req, res) => {
    const flags = securityCommandCenter.updateFlags(req.body || {});
    appendAuditLog({
      action: "ecosystem.flags_update",
      actor: "admin",
      targetType: "gateway",
      targetId: "feature-flags",
      summary: "Updated Ecosystem OS feature flags.",
      status: "ok"
    });
    return res.json({ success: true, flags, ...securityCommandCenter.getPostureReport() });
  });

  // Governed Self-Evolution, Voyager Skill Library & Super-Admin Queue
  router.get("/evolution", (_req, res) => {
    return res.json({ success: true, ...selfEvolutionEngine.getSnapshot() });
  });

  router.post("/evolution/recommend", (req, res) => {
    const pattern = selfEvolutionEngine.recommendPattern(String(req.body?.task || ""));
    return res.json({ success: true, pattern });
  });

  router.post("/evolution/proposals", (req, res) => {
    const b = req.body || {};
    if (!b.title || !b.targetPath || typeof b.proposedCode !== "string") {
      return res.status(400).json({
        success: false,
        error: "title, targetPath, and proposedCode are required."
      });
    }
    const proposal = selfEvolutionEngine.submitCodeProposal({
      title: String(b.title),
      targetPath: String(b.targetPath),
      proposedCode: b.proposedCode,
      rationale: typeof b.rationale === "string" ? b.rationale : undefined,
      patternId: typeof b.patternId === "string" ? b.patternId : undefined
    });
    appendAuditLog({
      action: "evolution.propose_code",
      actor: "admin",
      targetType: "gateway",
      targetId: proposal.id,
      summary: `Submitted code evolution "${proposal.title}" for ${proposal.targetPath} (${proposal.status})`,
      status: proposal.status.startsWith("blocked") ? "error" : "ok"
    });
    return res.status(201).json({ success: true, proposal, ...selfEvolutionEngine.getSnapshot() });
  });

  router.post("/evolution/proposals/:id/decide", (req, res) => {
    const approve = Boolean(req.body?.approve);
    const result = selfEvolutionEngine.decideCodeProposal(req.params.id, approve, "admin");
    if (!result.ok) {
      return res.status(400).json({ success: false, error: result.error });
    }
    appendAuditLog({
      action: approve ? "evolution.approve_code" : "evolution.reject_code",
      actor: "admin",
      targetType: "gateway",
      targetId: req.params.id,
      summary: `${approve ? "Approved & promoted" : "Rejected"} evolution proposal ${req.params.id}`,
      status: "ok"
    });
    return res.json({ success: true, ...result, ...selfEvolutionEngine.getSnapshot() });
  });

  router.post("/evolution/proposals/:id/rollback", (req, res) => {
    const result = selfEvolutionEngine.rollbackProposal(req.params.id);
    if (!result.ok) {
      return res.status(400).json({ success: false, error: result.error });
    }
    appendAuditLog({
      action: "evolution.rollback_code",
      actor: "admin",
      targetType: "gateway",
      targetId: req.params.id,
      summary: `Rolled back evolution proposal ${req.params.id}`,
      status: "ok"
    });
    return res.json({ success: true, ...result, ...selfEvolutionEngine.getSnapshot() });
  });

  router.post("/evolution/admin-actions", (req, res) => {
    const b = req.body || {};
    if (!b.actionType || typeof b.actionType !== "string") {
      return res.status(400).json({ success: false, error: "actionType is required." });
    }
    const action = selfEvolutionEngine.proposeAdminAction({
      actionType: b.actionType,
      title: typeof b.title === "string" ? b.title : undefined,
      params: b.params && typeof b.params === "object" ? b.params : undefined
    });
    return res.status(201).json({ success: true, action, ...selfEvolutionEngine.getSnapshot() });
  });

  router.post("/evolution/admin-actions/:id/decide", (req, res) => {
    const approve = Boolean(req.body?.approve);
    const result = selfEvolutionEngine.decideAdminAction(req.params.id, approve);
    if (!result.ok) {
      return res.status(400).json({ success: false, error: result.error });
    }
    return res.json({ success: true, ...result, ...selfEvolutionEngine.getSnapshot() });
  });

  return router;
}
