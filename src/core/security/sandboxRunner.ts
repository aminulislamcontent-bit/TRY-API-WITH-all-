/**
 * sandboxRunner — the ONE hardened code-execution engine (P0 unification).
 *
 * Both POST /api/code/sandbox (server.ts) and the agent-facing
 * code_execution_tool (toolRegistry.ts) execute through here. The previous
 * tool implementation ran user code via shell `exec("node …")` in the repo
 * cwd with only a regex filter and a Module._load wrapper — it inherited
 * the full server environment and filesystem. That alternate, weaker route
 * is gone.
 *
 * Enforcement is by the runtime/OS, not by source filtering:
 * - fresh per-execution directory under os.tmpdir(); the child cwd is that
 *   directory and nothing outside it is readable/writable;
 * - `node --permission` with --allow-fs-read/write scoped to that directory,
 *   which makes the runtime itself deny child_process, worker_threads,
 *   addons, and out-of-root filesystem access (ERR_ACCESS_DENIED);
 * - `unshare -rn` when the kernel allows it (probed once): user+mount+network
 *   namespace, so network access is dropped and the uid is unprivileged.
 *   When unshare is unavailable the runner still applies the Node permission
 *   model and reports `isolation: "node-permission"` — it never describes
 *   permission flags alone as a complete OS sandbox (see
 *   SANDBOX_SECURITY_POLICY.md for the residual network caveat);
 * - scrubbed environment (PATH, NODE_ENV, ALO_SANDBOX, TMPDIR, HOME only) —
 *   no provider credentials or server secrets are inherited;
 * - execFile (no shell), V8 heap cap, 10s wall-clock SIGKILL timeout,
 *   512KB child-output cap, output slicing, per-run directory cleanup
 *   (fail-closed: any error returns success:false).
 *
 * A source deny-list gives fast, friendly rejections only; it is NOT the
 * security boundary.
 */
import { execFile, execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { redactSecretsInText } from "./redact";

export const SANDBOX_DENY_PATTERNS: Array<[RegExp, string]> = [
  [/child_process/i, "child_process"],
  [/worker_threads/i, "worker_threads"],
  [/process\.binding/i, "process.binding"],
  [/node:vm/i, "node:vm"],
  [/\bimport\s*\(/i, "dynamic import()"]
];

export function sandboxDenyLabel(code: string): string | null {
  for (const [pattern, label] of SANDBOX_DENY_PATTERNS) {
    if (pattern.test(code)) return label;
  }
  return null;
}

export type SandboxIsolation = "node-permission+unshare-rn" | "node-permission";

let unshareCache: boolean | null = null;

export function unshareAvailable(): boolean {
  if (unshareCache !== null) return unshareCache;
  try {
    execFileSync("unshare", ["-rn", "true"], { timeout: 2000, stdio: "ignore" });
    unshareCache = true;
  } catch {
    unshareCache = false;
  }
  return unshareCache;
}

export interface SandboxRunRequest {
  code: string;
  language?: string;
  timeoutMs?: number;
  /** Hard cap on child stdout+stderr buffering. Default 512KB. */
  maxOutputBytes?: number;
}

export interface SandboxRunResult {
  success: boolean;
  logs: string;
  errors: string;
  denied?: boolean;
  timedOut?: boolean;
  isolation: SandboxIsolation;
}

export interface SandboxAuditEntry {
  success: boolean;
  denied: boolean;
  timedOut: boolean;
  codeBytes: number;
  isolation: SandboxIsolation;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_OUTPUT = 512 * 1024;
const LOG_SLICE = 64 * 1024;
const ERROR_SLICE = 8 * 1024;

export async function runSandboxedCode(
  req: SandboxRunRequest,
  onAudit?: (entry: SandboxAuditEntry) => void
): Promise<SandboxRunResult> {
  const code = req.code || "";
  const timeoutMs = req.timeoutMs && req.timeoutMs > 0 ? req.timeoutMs : DEFAULT_TIMEOUT_MS;
  const maxOutputBytes = req.maxOutputBytes && req.maxOutputBytes > 0 ? req.maxOutputBytes : DEFAULT_MAX_OUTPUT;
  const isolation: SandboxIsolation = unshareAvailable() ? "node-permission+unshare-rn" : "node-permission";

  const emitAudit = (entry: SandboxAuditEntry) => {
    if (!onAudit) return;
    try {
      onAudit(entry);
    } catch (err: any) {
      console.error(`[sandbox] audit callback failed: ${redactSecretsInText(String(err?.message || err)).slice(0, 200)}`);
    }
  };

  const deniedLabel = sandboxDenyLabel(code);
  if (deniedLabel) {
    emitAudit({ success: false, denied: true, timedOut: false, codeBytes: code.length, isolation });
    return {
      success: false,
      logs: "",
      errors: `Forbidden construct: ${deniedLabel}`,
      denied: true,
      isolation
    };
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "alo-sandbox-"));
  const startedAt = Date.now();
  try {
    const scriptPath = path.join(dir, "run.mjs");
    fs.writeFileSync(path.join(dir, "package.json"), '{"type":"module"}', "utf-8");
    fs.writeFileSync(
      scriptPath,
      // CommonJS interop for agent-generated snippets; the Node permission
      // model still denies child_process/worker/addon loading and any fs
      // access outside this directory regardless of require/import style.
      `import { createRequire } from "node:module";\nconst require = createRequire(import.meta.url);\n${code}\n`,
      "utf-8"
    );

    const nodeArgs = [
      "--permission",
      `--allow-fs-read=${dir}`,
      `--allow-fs-write=${dir}`,
      "--max-old-space-size=128",
      scriptPath
    ];
    const [file, args] = unshareAvailable()
      ? (["unshare", ["-rn", process.execPath, ...nodeArgs]] as const)
      : ([process.execPath, nodeArgs] as const);

    const env: NodeJS.ProcessEnv = {
      PATH: "/usr/local/bin:/usr/bin:/bin",
      NODE_ENV: "production",
      ALO_SANDBOX: "1",
      TMPDIR: dir,
      HOME: dir
    };

    return await new Promise<SandboxRunResult>((resolve) => {
      execFile(
        file,
        [...args],
        { timeout: timeoutMs, maxBuffer: maxOutputBytes, cwd: dir, env, killSignal: "SIGKILL" },
        (error, stdout, stderr) => {
          const elapsed = Date.now() - startedAt;
          const timedOut = Boolean(error && (error as any).killed && elapsed >= timeoutMs - 250);
          const logs = String(stdout || "").slice(0, LOG_SLICE);
          const errors = redactSecretsInText(String(stderr || error?.message || "")).slice(0, ERROR_SLICE);
          const success = !error;
          emitAudit({ success, denied: false, timedOut, codeBytes: code.length, isolation });
          resolve({
            success,
            logs,
            errors: success ? "" : errors || "Sandbox execution failed.",
            timedOut,
            isolation
          });
        }
      );
    });
  } catch (err: any) {
    emitAudit({ success: false, denied: false, timedOut: false, codeBytes: code.length, isolation });
    return {
      success: false,
      logs: "",
      errors: redactSecretsInText(String(err?.message || "Sandbox execution failed.")).slice(0, ERROR_SLICE),
      isolation
    };
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* best-effort cleanup; dir lives under os.tmpdir() */
    }
  }
}
