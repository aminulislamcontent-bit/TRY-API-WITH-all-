/**
 * Independent SMS & Email Resource Department Adapters.
 *
 * Strictly enforces consent verification, suppression/opt-out lists, segment
 * calculation (GSM-7 & UCS-2), and honest credential status reporting.
 * Never sends unsolicited messages or rotates providers to evade anti-spam limits.
 */
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { outboundFetch } from "../security/outboundTransport";
import { redactSecretsInText } from "../security/redact";

export interface SmsSegmentInfo {
  encoding: "GSM-7" | "UCS-2";
  characters: number;
  segments: number;
  perSegmentLimit: number;
}

export interface SmsProviderStatus {
  id: string;
  name: string;
  kind: "free_tier" | "trial" | "self_hosted" | "paid";
  status: "awaiting_credentials" | "ready" | "degraded";
  envVar?: string;
  supportedCountries: string;
  notes: string;
}

export interface EmailProviderStatus {
  id: string;
  name: string;
  kind: "free_tier" | "trial" | "self_hosted" | "paid";
  status: "awaiting_credentials" | "ready" | "degraded";
  envVar?: string;
  protocol: "rest_api" | "smtp";
  spfDkimDmarc: "unknown" | "configured" | "verified";
  notes: string;
}

export interface CommDispatchRecord {
  id: string;
  channel: "sms" | "email";
  providerId: string;
  recipientMasked: string;
  units: number;
  status: "sent" | "blocked_consent" | "blocked_suppressed" | "awaiting_credentials" | "failed";
  detail?: string;
  timestamp: string;
}

interface CommStoreFile {
  smsOptOuts: string[];
  emailSuppressions: string[];
  emailBounces: string[];
  records: CommDispatchRecord[];
}

const COMM_STORE_PATH = path.join(process.cwd(), "tmp", "comm_departments.json");
const GSM7_REGEX = /^[@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !"#¤%&'()*+,\-.\/0-9:;<=>?¡A-ZÄÖÑÜ§¿a-zäöñüà^{}\\[~\]|€]*$/;

export function normalizeE164(phone: string): string | null {
  const cleaned = String(phone || "").trim().replace(/[\s\-()]/g, "");
  if (!/^\+?[1-9]\d{6,14}$/.test(cleaned)) return null;
  return cleaned.startsWith("+") ? cleaned : `+${cleaned}`;
}

export function isValidEmail(email: string): boolean {
  const clean = String(email || "").trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean) && clean.length <= 254;
}

export function calculateSmsSegments(text: string): SmsSegmentInfo {
  const body = String(text || "");
  const isGsm = GSM7_REGEX.test(body);
  const chars = Array.from(body).length;
  if (isGsm) {
    const single = 160;
    const multi = 153;
    return {
      encoding: "GSM-7",
      characters: chars,
      segments: chars <= single ? (chars === 0 ? 0 : 1) : Math.ceil(chars / multi),
      perSegmentLimit: chars <= single ? single : multi
    };
  }
  const single = 70;
  const multi = 67;
  return {
    encoding: "UCS-2",
    characters: chars,
    segments: chars <= single ? (chars === 0 ? 0 : 1) : Math.ceil(chars / multi),
    perSegmentLimit: chars <= single ? single : multi
  };
}

function maskRecipient(channel: "sms" | "email", value: string): string {
  if (channel === "sms") {
    return value.length > 6 ? `${value.slice(0, 4)}****${value.slice(-2)}` : "****";
  }
  const [user, dom] = value.split("@");
  if (!dom) return "****";
  return `${(user || "").slice(0, 2)}***@${dom}`;
}

export class CommunicationDepartments {
  private state: CommStoreFile;
  private filePath: string;
  private persistEnabled: boolean;

  constructor(opts?: { filePath?: string; persist?: boolean }) {
    this.filePath = opts?.filePath || COMM_STORE_PATH;
    this.persistEnabled = opts?.persist !== false;
    this.state = this.load();
  }

  private load(): CommStoreFile {
    if (this.persistEnabled) {
      try {
        if (fs.existsSync(this.filePath)) {
          const parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
          return {
            smsOptOuts: Array.isArray(parsed.smsOptOuts) ? parsed.smsOptOuts : [],
            emailSuppressions: Array.isArray(parsed.emailSuppressions) ? parsed.emailSuppressions : [],
            emailBounces: Array.isArray(parsed.emailBounces) ? parsed.emailBounces : [],
            records: Array.isArray(parsed.records) ? parsed.records.slice(0, 200) : []
          };
        }
      } catch {
        // Fresh state
      }
    }
    return { smsOptOuts: [], emailSuppressions: [], emailBounces: [], records: [] };
  }

  private save(): void {
    if (!this.persistEnabled) return;
    try {
      const dir = path.dirname(this.filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.filePath}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), "utf8");
      fs.renameSync(tmp, this.filePath);
    } catch {
      // Non-fatal
    }
  }

  public getSmsProviders(): SmsProviderStatus[] {
    return [
      {
        id: "textbelt",
        name: "Textbelt",
        kind: "free_tier",
        status: process.env.TEXTBELT_API_KEY ? "ready" : "awaiting_credentials",
        envVar: "TEXTBELT_API_KEY",
        supportedCountries: "Global (keyed) / US-focused (free key)",
        notes: "REST SMS adapter; contract-tested locally. Provide TEXTBELT_API_KEY for live sending."
      },
      {
        id: "botsapp_relay",
        name: "BotsApp Self-Hosted Relay",
        kind: "self_hosted",
        status: process.env.BOTSAPP_RELAY_URL ? "ready" : "awaiting_credentials",
        envVar: "BOTSAPP_RELAY_URL",
        supportedCountries: "WhatsApp-reachable numbers",
        notes: "Self-hosted open-source messaging bridge (Prince-Mendiratta/BotsApp)."
      }
    ];
  }

  public getEmailProviders(): EmailProviderStatus[] {
    return [
      {
        id: "resend",
        name: "Resend",
        kind: "free_tier",
        status: process.env.RESEND_API_KEY ? "ready" : "awaiting_credentials",
        envVar: "RESEND_API_KEY",
        protocol: "rest_api",
        spfDkimDmarc: process.env.RESEND_DOMAIN_VERIFIED === "true" ? "verified" : "unknown",
        notes: "Transactional email API (free developer tier). Set RESEND_API_KEY for live sends."
      },
      {
        id: "brevo",
        name: "Brevo",
        kind: "free_tier",
        status: process.env.BREVO_API_KEY ? "ready" : "awaiting_credentials",
        envVar: "BREVO_API_KEY",
        protocol: "rest_api",
        spfDkimDmarc: process.env.BREVO_DOMAIN_VERIFIED === "true" ? "verified" : "unknown",
        notes: "Daily transactional email overflow adapter. Set BREVO_API_KEY for live sends."
      }
    ];
  }

  public addSmsOptOut(phone: string): boolean {
    const norm = normalizeE164(phone);
    if (!norm) return false;
    if (!this.state.smsOptOuts.includes(norm)) {
      this.state.smsOptOuts.push(norm);
      this.save();
    }
    return true;
  }

  public addEmailSuppression(email: string, bounce = false): boolean {
    const clean = String(email || "").trim().toLowerCase();
    if (!isValidEmail(clean)) return false;
    if (!this.state.emailSuppressions.includes(clean)) {
      this.state.emailSuppressions.push(clean);
    }
    if (bounce && !this.state.emailBounces.includes(clean)) {
      this.state.emailBounces.push(clean);
    }
    this.save();
    return true;
  }

  private pushRecord(rec: Omit<CommDispatchRecord, "id" | "timestamp">): CommDispatchRecord {
    const full: CommDispatchRecord = {
      id: `comm-${crypto.randomBytes(4).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...rec
    };
    this.state.records.unshift(full);
    if (this.state.records.length > 200) this.state.records = this.state.records.slice(0, 200);
    this.save();
    return full;
  }

  public async sendSms(params: {
    to: string;
    message: string;
    consentVerified: boolean;
    providerId?: string;
  }) {
    const e164 = normalizeE164(params.to);
    if (!e164) return { ok: false as const, error: "Invalid E.164 recipient phone number." };
    const segmentInfo = calculateSmsSegments(params.message);
    if (segmentInfo.segments === 0) return { ok: false as const, error: "Message body cannot be empty." };

    if (!params.consentVerified) {
      const rec = this.pushRecord({
        channel: "sms",
        providerId: params.providerId || "policy",
        recipientMasked: maskRecipient("sms", e164),
        units: segmentInfo.segments,
        status: "blocked_consent",
        detail: "Blocked: explicit recipient consent is required."
      });
      return { ok: false as const, error: "Explicit recipient consent is required.", segmentInfo, record: rec };
    }

    if (this.state.smsOptOuts.includes(e164)) {
      const rec = this.pushRecord({
        channel: "sms",
        providerId: params.providerId || "policy",
        recipientMasked: maskRecipient("sms", e164),
        units: segmentInfo.segments,
        status: "blocked_suppressed",
        detail: "Blocked: recipient is on the SMS opt-out list."
      });
      return { ok: false as const, error: "Recipient has opted out of SMS messages.", segmentInfo, record: rec };
    }

    const textbeltKey = process.env.TEXTBELT_API_KEY?.trim();
    if (!textbeltKey) {
      const rec = this.pushRecord({
        channel: "sms",
        providerId: "textbelt",
        recipientMasked: maskRecipient("sms", e164),
        units: segmentInfo.segments,
        status: "awaiting_credentials",
        detail: "No SMS provider credentials configured (TEXTBELT_API_KEY)."
      });
      return {
        ok: false as const,
        status: "awaiting_credentials",
        error: "SMS adapter contract verified, awaiting live provider credentials (TEXTBELT_API_KEY).",
        segmentInfo,
        record: rec
      };
    }

    try {
      const res = await outboundFetch("https://textbelt.com/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone: e164, message: params.message, key: textbeltKey }),
        signal: AbortSignal.timeout(10000)
      });
      const data = await res.json().catch(() => ({}));
      const ok = Boolean(res.ok && data?.success);
      const rec = this.pushRecord({
        channel: "sms",
        providerId: "textbelt",
        recipientMasked: maskRecipient("sms", e164),
        units: segmentInfo.segments,
        status: ok ? "sent" : "failed",
        detail: ok ? "Accepted by Textbelt" : redactSecretsInText(String(data?.error || `HTTP ${res.status}`))
      });
      return ok
        ? { ok: true as const, segmentInfo, record: rec }
        : { ok: false as const, error: rec.detail || "SMS dispatch failed.", segmentInfo, record: rec };
    } catch (err: any) {
      const clean = redactSecretsInText(err?.message || "SMS network error");
      const rec = this.pushRecord({
        channel: "sms",
        providerId: "textbelt",
        recipientMasked: maskRecipient("sms", e164),
        units: segmentInfo.segments,
        status: "failed",
        detail: clean
      });
      return { ok: false as const, error: clean, segmentInfo, record: rec };
    }
  }

  public async sendEmail(params: {
    to: string;
    subject: string;
    text: string;
    from?: string;
    consentVerified: boolean;
  }) {
    const recipient = String(params.to || "").trim().toLowerCase();
    if (!isValidEmail(recipient)) return { ok: false as const, error: "Invalid recipient email address." };
    if (!params.subject?.trim() || !params.text?.trim()) {
      return { ok: false as const, error: "Email subject and text body are required." };
    }

    if (!params.consentVerified) {
      const rec = this.pushRecord({
        channel: "email",
        providerId: "policy",
        recipientMasked: maskRecipient("email", recipient),
        units: 1,
        status: "blocked_consent",
        detail: "Blocked: explicit recipient consent is required."
      });
      return { ok: false as const, error: "Explicit recipient consent is required.", record: rec };
    }

    if (this.state.emailSuppressions.includes(recipient)) {
      const rec = this.pushRecord({
        channel: "email",
        providerId: "policy",
        recipientMasked: maskRecipient("email", recipient),
        units: 1,
        status: "blocked_suppressed",
        detail: "Blocked: recipient is on the suppression/bounce list."
      });
      return { ok: false as const, error: "Recipient is suppressed or previously bounced.", record: rec };
    }

    const resendKey = process.env.RESEND_API_KEY?.trim();
    const brevoKey = process.env.BREVO_API_KEY?.trim();

    if (!resendKey && !brevoKey) {
      const rec = this.pushRecord({
        channel: "email",
        providerId: "resend",
        recipientMasked: maskRecipient("email", recipient),
        units: 1,
        status: "awaiting_credentials",
        detail: "No email provider credentials configured (RESEND_API_KEY or BREVO_API_KEY)."
      });
      return {
        ok: false as const,
        status: "awaiting_credentials",
        error: "Email adapter contract verified, awaiting live provider credentials (RESEND_API_KEY or BREVO_API_KEY).",
        record: rec
      };
    }

    if (resendKey) {
      const fromAddr = params.from?.trim() || process.env.ALO_DEFAULT_FROM_EMAIL || "noreply@alolabs.net";
      try {
        const res = await outboundFetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${resendKey}`
          },
          body: JSON.stringify({
            from: fromAddr,
            to: [recipient],
            subject: params.subject.trim(),
            text: params.text
          }),
          signal: AbortSignal.timeout(10000)
        });
        if (res.ok) {
          const rec = this.pushRecord({
            channel: "email",
            providerId: "resend",
            recipientMasked: maskRecipient("email", recipient),
            units: 1,
            status: "sent",
            detail: "Accepted by Resend"
          });
          return { ok: true as const, providerId: "resend", record: rec };
        }
        const errText = redactSecretsInText(await res.text().catch(() => `HTTP ${res.status}`)).slice(0, 160);
        if (!brevoKey) {
          const rec = this.pushRecord({
            channel: "email",
            providerId: "resend",
            recipientMasked: maskRecipient("email", recipient),
            units: 1,
            status: "failed",
            detail: errText
          });
          return { ok: false as const, error: errText, record: rec };
        }
      } catch (err: any) {
        if (!brevoKey) {
          const clean = redactSecretsInText(err?.message || "Resend error");
          const rec = this.pushRecord({
            channel: "email",
            providerId: "resend",
            recipientMasked: maskRecipient("email", recipient),
            units: 1,
            status: "failed",
            detail: clean
          });
          return { ok: false as const, error: clean, record: rec };
        }
      }
    }

    if (brevoKey) {
      const fromAddr = params.from?.trim() || process.env.ALO_DEFAULT_FROM_EMAIL || "noreply@alolabs.net";
      try {
        const res = await outboundFetch("https://api.brevo.com/v3/smtp/email", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "api-key": brevoKey
          },
          body: JSON.stringify({
            sender: { email: fromAddr },
            to: [{ email: recipient }],
            subject: params.subject.trim(),
            textContent: params.text
          }),
          signal: AbortSignal.timeout(10000)
        });
        const ok = res.ok;
        const rec = this.pushRecord({
          channel: "email",
          providerId: "brevo",
          recipientMasked: maskRecipient("email", recipient),
          units: 1,
          status: ok ? "sent" : "failed",
          detail: ok ? "Accepted by Brevo" : `HTTP ${res.status}`
        });
        return ok
          ? { ok: true as const, providerId: "brevo", record: rec }
          : { ok: false as const, error: rec.detail || "Brevo dispatch failed.", record: rec };
      } catch (err: any) {
        const clean = redactSecretsInText(err?.message || "Brevo error");
        const rec = this.pushRecord({
          channel: "email",
          providerId: "brevo",
          recipientMasked: maskRecipient("email", recipient),
          units: 1,
          status: "failed",
          detail: clean
        });
        return { ok: false as const, error: clean, record: rec };
      }
    }

    return { ok: false as const, error: "Email dispatch failed." };
  }

  public getSnapshot() {
    return {
      sms: {
        providers: this.getSmsProviders(),
        optOutCount: this.state.smsOptOuts.length
      },
      email: {
        providers: this.getEmailProviders(),
        suppressionCount: this.state.emailSuppressions.length,
        bounceCount: this.state.emailBounces.length
      },
      recentRecords: this.state.records.slice(0, 50)
    };
  }
}

export const communicationDepartments = new CommunicationDepartments();
