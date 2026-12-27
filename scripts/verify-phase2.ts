import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { AloClient } from "../sdk/alo-sdk";

const BASE = process.env.ALO_TEST_BASE_URL || "http://127.0.0.1:3000";
const GEMINI_KEY = process.env.GEMINI_API_KEY || "";

async function apiJson(reqPath: string, init?: RequestInit) {
  const res = await fetch(`${BASE}${reqPath}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) }
  });
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text };
  }
  return { status: res.status, ok: res.ok, headers: res.headers, data: json, rawText: text };
}

async function run() {
  assert.ok(GEMINI_KEY, "GEMINI_API_KEY must be present in environment");

  const cleanupAccountIds: string[] = [];
  const cleanupKeyIds: string[] = [];
  const cleanupPluginIds: string[] = [];
  const cleanupComboIds: string[] = [];

  console.log("=== 1. PERSISTENT STORAGE & PERMISSIONS CHECK ===");
  const secRes = await apiJson("/api/gateway/security/status");
  assert.equal(secRes.ok, true);
  const sec = secRes.data.securityStatus;
  assert.equal(sec.storageDurable, true);
  assert.ok(sec.dataDir.endsWith(path.join("data", "gateway")), `Expected data/gateway dir, got ${sec.dataDir}`);
  const dirStat = fs.statSync(sec.dataDir);
  const storeStat = fs.statSync(sec.storePath);
  console.log(`Persistent data dir: ${sec.dataDir} (mode=${(dirStat.mode & 0o777).toString(8)})`);
  console.log(`Store file: ${sec.storePath} (mode=${(storeStat.mode & 0o777).toString(8)}, size=${storeStat.size}B)`);

  // Crash recovery check in isolated temp dir using real gatewayStore module
  const crashDir = fs.mkdtempSync(path.join(os.tmpdir(), "alo-crash-test-"));
  const prevDataDir = process.env.ALO_DATA_DIR;
  try {
    process.env.ALO_DATA_DIR = crashDir;
    const storeMod = await import("../src/core/gateway/gatewayStore");
    storeMod.reloadGatewayStoreFromDisk();
    const acctTmp = storeMod.upsertProviderAccount({
      provider: "google",
      label: "CrashRecoveryProbe",
      authType: "api_key",
      secretKey: "test-secret-recovery-check"
    });
    const storeFile = path.join(crashDir, "alo_gateway_store.json");
    const bakFile = `${storeFile}.bak`;
    assert.equal(fs.existsSync(storeFile), true);
    assert.equal(fs.existsSync(bakFile), true);
    // Corrupt primary JSON
    fs.writeFileSync(storeFile, "{corrupt-json-truncated!!!");
    storeMod.reloadGatewayStoreFromDisk();
    const recovered = storeMod.loadGatewayStore();
    assert.ok(
      recovered.accounts.some((a) => a.id === acctTmp.id),
      "Crash recovery must restore account from .bak when primary store is corrupted"
    );
    console.log("Crash recovery (.bak fallback on corrupt JSON): VERIFIED");
  } finally {
    if (prevDataDir === undefined) delete process.env.ALO_DATA_DIR;
    else process.env.ALO_DATA_DIR = prevDataDir;
    fs.rmSync(crashDir, { recursive: true, force: true });
  }

  try {
    console.log("\n=== 2. PROVIDER & MODEL REGISTRY CRUD ===");
    const regSlug = "test-plugin-p2";
    const regCreate = await apiJson("/api/gateway/registry", {
      method: "POST",
      body: JSON.stringify({
        id: regSlug,
        name: "Phase2 Custom Endpoint",
        defaultBaseUrl: "https://api.example.com/v1",
        capabilities: ["chat"],
        sampleModels: ["custom-m1"]
      })
    });
    assert.equal(regCreate.ok, true);
    cleanupPluginIds.push(regSlug);

    const regEdit = await apiJson(`/api/gateway/registry/${regSlug}`, {
      method: "PUT",
      body: JSON.stringify({ name: "Phase2 Edited Endpoint", freeTierSummary: "Edited summary" })
    });
    assert.equal(regEdit.ok, true);
    assert.equal(regEdit.data.provider.name, "Phase2 Edited Endpoint");

    const modelAdd = await apiJson(`/api/gateway/registry/${regSlug}/models`, {
      method: "POST",
      body: JSON.stringify({ modelId: "custom-m2" })
    });
    assert.equal(modelAdd.ok, true);
    assert.ok(modelAdd.data.provider.sampleModels.includes("custom-m2"));

    const modelRename = await apiJson(`/api/gateway/registry/${regSlug}/models`, {
      method: "POST",
      body: JSON.stringify({ modelId: "custom-m2-edited", previousModelId: "custom-m2" })
    });
    assert.equal(modelRename.ok, true);
    assert.ok(modelRename.data.provider.sampleModels.includes("custom-m2-edited"));

    const modelDel = await apiJson(`/api/gateway/registry/${regSlug}/models/custom-m2-edited`, { method: "DELETE" });
    assert.equal(modelDel.ok, true);
    assert.equal(modelDel.data.provider.sampleModels.includes("custom-m2-edited"), false);
    console.log("Provider & Model Registry Add/Edit/Delete: VERIFIED");

    console.log("\n=== 3. ACCOUNT LIFECYCLE, BACKUP/RESTORE & MASTER KEY ROTATION ===");
    const acctRes = await apiJson("/api/gateway/accounts", {
      method: "POST",
      body: JSON.stringify({
        provider: "google",
        label: "Phase2 Google Live Account",
        authType: "api_key",
        secretKey: GEMINI_KEY,
        priority: 1
      })
    });
    assert.equal(acctRes.ok, true);
    const acctId = acctRes.data.account.id;
    cleanupAccountIds.push(acctId);

    const acctEdit = await apiJson(`/api/gateway/accounts/${acctId}`, {
      method: "PATCH",
      body: JSON.stringify({ label: "Phase2 Google Edited", priority: 2, rpmLimit: 90 })
    });
    assert.equal(acctEdit.ok, true);
    assert.equal(acctEdit.data.account.label, "Phase2 Google Edited");
    assert.equal(acctEdit.data.account.priority, 2);

    const fpBefore = secRes.data.securityStatus.masterKeyFingerprint;
    const rotMasterRes = await apiJson("/api/gateway/security/rotate-master-key", { method: "POST" });
    assert.equal(rotMasterRes.ok, true);
    assert.equal(rotMasterRes.data.ok, true);
    assert.notEqual(rotMasterRes.data.newFingerprint, fpBefore);
    console.log(`Master key rotated: ${fpBefore} -> ${rotMasterRes.data.newFingerprint}, reencrypted=${rotMasterRes.data.reEncryptedAccounts}`);

    // Verify account STILL decrypts cleanly and passes live Google verification after master key rotation!
    const verifyAfterRot = await apiJson(`/api/gateway/accounts/${acctId}/verify`, { method: "POST" });
    assert.equal(verifyAfterRot.data.verification.ok, true, "Live Google verify must succeed after master key rotation");
    console.log(`Post-rotation live verify OK (${verifyAfterRot.data.verification.discoveredModels.length} models, ${verifyAfterRot.data.verification.latencyMs}ms)`);

    // Create backup under rotated master key, then restore and verify
    const backupAfterRot = await apiJson("/api/gateway/security/backup", {
      method: "POST",
      body: JSON.stringify({ reason: "phase2-verify" })
    });
    assert.equal(backupAfterRot.ok, true);
    const backupFilename = backupAfterRot.data.backup.filename;
    console.log(`Created backup: ${backupFilename}`);

    const restoreRes = await apiJson("/api/gateway/security/restore", {
      method: "POST",
      body: JSON.stringify({ filename: backupFilename })
    });
    assert.equal(restoreRes.ok, true);
    const verifyAfterRestore = await apiJson(`/api/gateway/accounts/${acctId}/verify`, { method: "POST" });
    assert.equal(verifyAfterRestore.data.verification.ok, true, "Live Google verify must succeed after backup restore");
    console.log("Backup & Restore verified end-to-end.");

    console.log("\n=== 4. OPENROUTER OAUTH PKCE FLOW CHECK ===");
    const pkceStart = await apiJson("/api/gateway/oauth/openrouter/start?origin=http://127.0.0.1:3000&label=PKCEProbe");
    assert.equal(pkceStart.ok, true);
    assert.ok(pkceStart.data.authUrl.startsWith("https://openrouter.ai/auth?"));
    assert.ok(pkceStart.data.authUrl.includes("code_challenge="));
    assert.ok(pkceStart.data.authUrl.includes("code_challenge_method=S256"));
    const badCb = await apiJson("/api/gateway/oauth/openrouter/callback?code=fake&state=tampered_invalid_state");
    assert.equal(badCb.status, 400);
    assert.ok(badCb.rawText.includes("Invalid, expired, or already-used PKCE state token"));
    console.log("OpenRouter OAuth PKCE S256 start & single-use state validation: VERIFIED");

    console.log("\n=== 5. ALO KEY EDIT, ROTATION & CUSTOM COMBO ===");
    const keyRes = await apiJson("/api/gateway/keys", {
      method: "POST",
      body: JSON.stringify({
        name: "Phase2 Key",
        projectScope: "p2-test",
        scopes: ["chat", "combos", "image", "video", "audio", "embeddings", "tools"],
        rpmLimit: 60,
        dailyTokenQuota: 200000
      })
    });
    assert.equal(keyRes.ok, true);
    const keyId = keyRes.data.key.id;
    const oldPlainKey = keyRes.data.plaintextKey;
    cleanupKeyIds.push(keyId);

    const keyPatch = await apiJson(`/api/gateway/keys/${keyId}`, {
      method: "PATCH",
      body: JSON.stringify({ rpmLimit: 95, budgetLimitUsd: 12.5, projectScope: "p2-edited" })
    });
    assert.equal(keyPatch.ok, true);
    assert.equal(keyPatch.data.key.rpmLimit, 95);
    assert.equal(keyPatch.data.key.budgetLimitUsd, 12.5);

    const keyRot = await apiJson(`/api/gateway/keys/${keyId}/rotate`, { method: "POST" });
    assert.equal(keyRot.ok, true);
    const activePlainKey = keyRot.data.plaintextKey;
    assert.notEqual(activePlainKey, oldPlainKey);

    const oldCheck = await apiJson("/v1/models", { headers: { Authorization: `Bearer ${oldPlainKey}` } });
    assert.equal(oldCheck.status, 401, "Old ALO key must be invalidated immediately on rotation");
    const newCheck = await apiJson("/v1/models", { headers: { Authorization: `Bearer ${activePlainKey}` } });
    assert.equal(newCheck.status, 200, "Rotated ALO key must authenticate immediately");
    console.log("ALO Key Edit + Rotation (old=401, new=200): VERIFIED");

    const comboCreate = await apiJson("/api/gateway/combos", {
      method: "POST",
      body: JSON.stringify({
        id: "alo-p2-test-combo",
        name: "Phase2 Test Combo",
        serviceKind: "chat",
        strategy: "priority_failover",
        compression: "rtk",
        targets: [{ provider: "google", model: "gemini-3.5-flash-lite", tier: "free", accountId: acctId }]
      })
    });
    assert.equal(comboCreate.ok, true);
    cleanupComboIds.push("alo-p2-test-combo");

    console.log("\n=== 6. PERMANENT /v1/* ENDPOINTS & TRANSLATORS LIVE MATRIX ===");
    const client = new AloClient({ baseUrl: `${BASE}/v1`, apiKey: activePlainKey, defaultModel: "alo-p2-test-combo" });

    // A) /v1/chat/completions non-stream & stream
    const chatRes = await client.chat({ messages: [{ role: "user", content: "Reply with P2_CHAT_OK" }], compression: "rtk" });
    assert.equal(chatRes.alo_gateway.provider, "google");
    console.log(`/v1/chat/completions (non-stream): HTTP 200 id=${chatRes.id} tokens=${chatRes.usage.total_tokens}`);

    const sseRes = await fetch(`${BASE}/v1/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: "alo-p2-test-combo", stream: true, messages: [{ role: "user", content: "Say SSE_OK" }] })
    });
    const sseText = await sseRes.text();
    assert.equal(sseRes.status, 200);
    assert.ok(sseText.includes("data: [DONE]"));
    console.log(`/v1/chat/completions (SSE stream): HTTP 200 bytes=${sseText.length}`);

    // B) /v1/messages (Anthropic Messages translator)
    const anthRes = await apiJson("/v1/messages", {
      method: "POST",
      headers: { "x-api-key": activePlainKey },
      body: JSON.stringify({
        model: "alo-p2-test-combo",
        max_tokens: 64,
        messages: [{ role: "user", content: "Say ANTHROPIC_OK" }]
      })
    });
    assert.equal(anthRes.status, 200);
    assert.equal(anthRes.data.type, "message");
    console.log(`/v1/messages (Anthropic translator): HTTP 200 id=${anthRes.data.id}`);

    // C) /v1/gemini/:modelAndAction
    const gemTranslatorRes = await apiJson("/v1/gemini/alo-p2-test-combo:generateContent", {
      method: "POST",
      headers: { "x-goog-api-key": activePlainKey },
      body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "Say GEMINI_TR_OK" }] }] })
    });
    assert.equal(gemTranslatorRes.status, 200, `Gemini translator failed: ${JSON.stringify(gemTranslatorRes.data)}`);
    assert.ok(Array.isArray(gemTranslatorRes.data.candidates));
    console.log(`/v1/gemini/alo-p2-test-combo:generateContent (Gemini translator): HTTP 200`);

    const gemAutoRes = await apiJson("/v1/gemini/alo-auto:generateContent", {
      method: "POST",
      headers: { "x-goog-api-key": activePlainKey },
      body: JSON.stringify({ contents: [{ role: "user", parts: [{ text: "Say GEMINI_AUTO_OK" }] }] })
    });
    console.log(`/v1/gemini/alo-auto:generateContent -> HTTP ${gemAutoRes.status} (${gemAutoRes.ok ? "ok" : JSON.stringify(gemAutoRes.data).slice(0, 180)})`);

    // D) /v1/audio/speech (Live Google Gemini TTS -> WAV)
    const ttsRes = await fetch(`${BASE}/v1/audio/speech`, {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ input: "Hello ALO Gateway verification complete.", voice: "Kore", model: "alo-audio" })
    });
    const ttsBuf = Buffer.from(await ttsRes.arrayBuffer());
    assert.equal(ttsRes.status, 200, `TTS failed: ${ttsBuf.toString("utf8").slice(0, 200)}`);
    assert.ok(ttsBuf.length > 1000, "Expected non-empty WAV audio bytes from Gemini TTS");
    console.log(`/v1/audio/speech (Google Gemini TTS): HTTP 200 content-type=${ttsRes.headers.get("content-type")} bytes=${ttsBuf.length}`);

    // E) /v1/audio/transcriptions (Live Google Gemini STT using generated WAV!)
    const sttRes = await apiJson("/v1/audio/transcriptions", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({
        audio_base64: ttsBuf.toString("base64"),
        mime_type: ttsRes.headers.get("content-type") || "audio/wav",
        model: "alo-audio"
      })
    });
    assert.equal(sttRes.status, 200, `STT failed: ${JSON.stringify(sttRes.data)}`);
    assert.ok(sttRes.data.text && sttRes.data.text.length > 0);
    console.log(`/v1/audio/transcriptions (Google Gemini STT): HTTP 200 model=${sttRes.data.model} text="${sttRes.data.text}"`);

    // F) /v1/tools/web-search & /v1/tools/web-fetch
    const wsRes = await apiJson("/v1/tools/web-search", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({ query: "Node.js 22 LTS release" })
    });
    console.log(`/v1/tools/web-search: HTTP ${wsRes.status} success=${wsRes.data.success}`);

    const wfRes = await apiJson("/v1/tools/web-fetch", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({ url: "https://example.com" })
    });
    console.log(`/v1/tools/web-fetch: HTTP ${wfRes.status} success=${wfRes.data.success}`);

    // G) /v1/embeddings, /v1/images/generations, /v1/videos/generations (Report actual live upstream response honestly!)
    const embRes = await apiJson("/v1/embeddings", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({ input: "ALO vector embedding test" })
    });
    console.log(`/v1/embeddings: HTTP ${embRes.status} -> ${JSON.stringify(embRes.data).slice(0, 180)}`);

    const imgRes = await apiJson("/v1/images/generations", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({ prompt: "Minimal geometric dark slate hexagon logo", model: "alo-image" })
    });
    console.log(`/v1/images/generations: HTTP ${imgRes.status} -> ${imgRes.ok ? `b64_len=${imgRes.data?.data?.[0]?.b64_json?.length}` : JSON.stringify(imgRes.data).slice(0, 180)}`);

    const vidRes = await apiJson("/v1/videos/generations", {
      method: "POST",
      headers: { Authorization: `Bearer ${activePlainKey}` },
      body: JSON.stringify({ prompt: "Slow pan over a dark server rack", model: "alo-video" })
    });
    console.log(`/v1/videos/generations: HTTP ${vidRes.status} -> ${JSON.stringify(vidRes.data).slice(0, 180)}`);

    console.log("\n=== 7. AUDIT HASH CHAIN & SERVER ACCESS LOG REDACTION ===");
    const fakeSecretToken = "AIzaSyFakeTestRedactionToken1234567890";
    await apiJson(`/api/gateway/security/status?key=${fakeSecretToken}`);
    const chainRes = await apiJson("/api/gateway/audit-logs/verify");
    assert.equal(chainRes.ok, true);
    assert.equal(chainRes.data.valid, true, `Audit hash chain must remain intact! ${JSON.stringify(chainRes.data)}`);
    console.log(`Audit hash chain valid=${chainRes.data.valid} entries=${chainRes.data.totalEntries}`);

    const auditFile = path.join(process.cwd(), "server_audit.log");
    if (fs.existsSync(auditFile)) {
      const tail = fs.readFileSync(auditFile, "utf-8").slice(-4096);
      assert.equal(tail.includes(fakeSecretToken), false, "server_audit.log MUST redact query ?key= secrets!");
      console.log("server_audit.log query-string secret redaction: VERIFIED");
    }

    console.log("\nALL PHASE 2 LIVE VERIFICATION CHECKS COMPLETED.");
  } finally {
    for (const id of cleanupComboIds) {
      await apiJson(`/api/gateway/combos/${encodeURIComponent(id)}`, { method: "DELETE" }).catch(() => {});
    }
    for (const id of cleanupKeyIds) {
      await apiJson(`/api/gateway/keys/${id}`, { method: "DELETE" }).catch(() => {});
    }
    for (const id of cleanupAccountIds) {
      await apiJson(`/api/gateway/accounts/${id}`, { method: "DELETE" }).catch(() => {});
    }
    for (const id of cleanupPluginIds) {
      await apiJson(`/api/gateway/registry/${encodeURIComponent(id)}`, { method: "DELETE" }).catch(() => {});
    }
  }
}

run().catch((err) => {
  console.error("PHASE 2 VERIFICATION FAILED:", err);
  process.exit(1);
});
