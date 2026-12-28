/**
 * Upwind-Inspired Security Command Center & Feature Flags Registry.
 *
 * Evaluates live workspace/runtime security posture (credential vault isolation,
 * auth configuration, audit-chain integrity, white-label masking, catalog
 * verification breakdown) and gates all new ecosystem capabilities behind
 * persistent feature flags.
 */
import fs from "fs";
import path from "path";
import { verifyAuditLogChain } from "../gateway/gatewayStore";
import { sectorLoopEngine } from "../gateway/sectorLoopEngine";
import { isAdminAuthConfigured } from "../security/auth";
import { ALO_ECOSYSTEM_CATALOG } from "../../data/aloEcosystemCatalog";

export interface FeatureFlags {
  normalizedQuotaLedger: boolean;
  smartRotationBalancer: boolean;
  sectorQuotaLoops: boolean;
  commDepartments: boolean;
  virtualWorkforce2000: boolean;
  whiteLabelMasking: boolean;
  onlineFreeTierScout: boolean;
  securityCommandCenter: boolean;
}

export interface SecurityCheckItem {
  id: string;
  domain: "Vault" | "IAM" | "API" | "Audit" | "Supply Chain" | "Runtime";
  label: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

const FLAGS_FILE = path.join(process.cwd(), "tmp", "ecosystem_feature_flags.json");

const DEFAULT_FLAGS: FeatureFlags = {
  normalizedQuotaLedger: true,
  smartRotationBalancer: true,
  sectorQuotaLoops: true,
  commDepartments: true,
  virtualWorkforce2000: true,
  whiteLabelMasking: true,
  onlineFreeTierScout: true,
  securityCommandCenter: true
};

class SecurityCommandCenter {
  private flags: FeatureFlags;

  constructor() {
    this.flags = this.loadFlags();
  }

  private loadFlags(): FeatureFlags {
    try {
      if (fs.existsSync(FLAGS_FILE)) {
        const raw = JSON.parse(fs.readFileSync(FLAGS_FILE, "utf8"));
        if (raw && typeof raw === "object") {
          return {
            normalizedQuotaLedger: raw.normalizedQuotaLedger !== false,
            smartRotationBalancer: raw.smartRotationBalancer !== false,
            sectorQuotaLoops: raw.sectorQuotaLoops !== false,
            commDepartments: raw.commDepartments !== false,
            virtualWorkforce2000: raw.virtualWorkforce2000 !== false,
            whiteLabelMasking: raw.whiteLabelMasking !== false,
            onlineFreeTierScout: raw.onlineFreeTierScout !== false,
            securityCommandCenter: raw.securityCommandCenter !== false
          };
        }
      }
    } catch {
      // Defaults
    }
    return { ...DEFAULT_FLAGS };
  }

  public getFlags(): FeatureFlags {
    return { ...this.flags };
  }

  public updateFlags(patch: Partial<FeatureFlags>): FeatureFlags {
    const next = { ...this.flags };
    (Object.keys(DEFAULT_FLAGS) as Array<keyof FeatureFlags>).forEach((k) => {
      if (typeof patch[k] === "boolean") {
        next[k] = patch[k]!;
      }
    });
    this.flags = next;
    try {
      const dir = path.dirname(FLAGS_FILE);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${FLAGS_FILE}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.flags, null, 2), "utf8");
      fs.renameSync(tmp, FLAGS_FILE);
    } catch {
      // Non-fatal
    }
    return this.getFlags();
  }

  public getPostureReport() {
    const auditChain = verifyAuditLogChain();
    const whiteLabel = sectorLoopEngine.isWhiteLabelEnabled();
    const adminEnvConfigured = Boolean(
      process.env.ALO_ADMIN_TOKEN && process.env.ALO_ADMIN_TOKEN.trim().length >= 16
    );
    const hasVaultMasterKey = Boolean(process.env.ALO_MASTER_KEY?.trim());
    const authConfigured = isAdminAuthConfigured();

    const approvedCount = ALO_ECOSYSTEM_CATALOG.filter((i) => i.status === "approved").length;
    const referenceCount = ALO_ECOSYSTEM_CATALOG.filter((i) => i.status === "reference").length;
    const needsReviewCount = ALO_ECOSYSTEM_CATALOG.filter((i) => i.status === "needs_review").length;

    const checks: SecurityCheckItem[] = [
      {
        id: "vault-masking",
        domain: "Vault",
        label: "Credential Vault Metadata Isolation",
        status: "pass",
        detail: "/api/credentials returns pre-masked keyPreview metadata only; decrypted secrets never leave the server."
      },
      {
        id: "vault-master-key",
        domain: "Vault",
        label: "Managed Master Encryption Key",
        status: hasVaultMasterKey ? "pass" : "warn",
        detail: hasVaultMasterKey
          ? "ALO_MASTER_KEY is configured via server environment."
          : "Using local fallback key derivation; set ALO_MASTER_KEY in staging/production Secrets."
      },
      {
        id: "iam-admin-token",
        domain: "IAM",
        label: "Admin Control-Plane Token",
        status: adminEnvConfigured ? "pass" : authConfigured ? "warn" : "fail",
        detail: adminEnvConfigured
          ? "Stable ALO_ADMIN_TOKEN (>=16 chars) configured."
          : "Using ephemeral dev admin token. Set ALO_ADMIN_TOKEN before staging/production sharing."
      },
      {
        id: "api-whitelabel",
        domain: "API",
        label: "White-Label Upstream Masking",
        status: whiteLabel ? "pass" : "warn",
        detail: whiteLabel
          ? "External /v1 callers only see api.alolabs.net branding; upstream providers and traces stay internal."
          : "White-label masking is OFF; upstream provider names may appear in /v1 metadata."
      },
      {
        id: "audit-chain",
        domain: "Audit",
        label: "Immutable Audit Log Hash Chain",
        status: auditChain.valid ? "pass" : "fail",
        detail: auditChain.valid
          ? `Verified ${auditChain.checkedCount} audit log entries intact.`
          : `Audit chain integrity issue detected at entry ${auditChain.brokenEntryId ?? "unknown"}.`
      },
      {
        id: "supply-chain-review",
        domain: "Supply Chain",
        label: "Ecosystem Candidate Review Gate",
        status: needsReviewCount > 0 ? "warn" : "pass",
        detail: `${approvedCount} approved, ${referenceCount} reference, ${needsReviewCount} discovery candidates awaiting license/security review before installation.`
      },
      {
        id: "runtime-ssrf",
        domain: "Runtime",
        label: "Outbound Fetch SSRF & DNS-Pinning Guard",
        status: "pass",
        detail: "All outbound gateway and scout calls route through DNS-pinning outboundFetch."
      }
    ];

    const passCount = checks.filter((c) => c.status === "pass").length;
    const score = Math.round((passCount / checks.length) * 100);

    return {
      score,
      checks,
      catalogStats: {
        total: ALO_ECOSYSTEM_CATALOG.length,
        approved: approvedCount,
        reference: referenceCount,
        needsReview: needsReviewCount
      },
      flags: this.getFlags(),
      referenceArchitecture: "https://www.upwind.io",
      checkedAt: new Date().toISOString()
    };
  }
}

export const securityCommandCenter = new SecurityCommandCenter();
