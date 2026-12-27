/**
 * outboundFetch — the single SSRF-safe outbound HTTP transport for all
 * server-side provider/upstream calls (security remediation, P0).
 *
 * Guarantees (the contract gatewayEngine/gatewayRouter/systemUpgradeEndpoints
 * previously violated by validating and then calling global fetch()):
 * 1. The URL is validated before any socket is opened (ssrf.ts syntax rules).
 * 2. DNS is resolved ONCE per hop; every resolved address is classified;
 *    the validated address is PINNED for the connection (custom lookup +
 *    direct-IP dial). A rebinding answer between check and connect loses.
 * 3. Redirects are never followed by the HTTP client. Each Location is
 *    re-validated/re-resolved/re-pinned on the next hop; the hop count is
 *    capped (508 past the cap); Authorization/x-api-key/Cookie are stripped
 *    on cross-origin hops.
 * 4. TLS certificate verification is always on (rejectUnauthorized is never
 *    disabled); for DNS names the original hostname is sent as SNI while the
 *    socket dials the pinned IP.
 * 5. Timeout (overall, until the body is fully consumed), response-size cap,
 *    and caller cancellation are enforced.
 * 6. The response body is streamed (not buffered), so SSE/chat streaming
 *    callers keep their reader-based flow.
 *
 * Environment proxies (HTTP_PROXY/NODE_USE_ENV_PROXY) are intentionally not
 * honoured: the socket always dials the validated address directly.
 *
 * Bodies must be replayable values (string, Buffer, Uint8Array,
 * URLSearchParams) so redirect hops can resend them; streaming request
 * bodies are rejected rather than silently dropped.
 */
import http from "http";
import https from "https";
import net from "net";
import { Readable } from "stream";
import { checkUpstreamUrlSyntax, resolveAndValidateHost } from "./ssrf";
import { OUTBOUND_LIMITS } from "./securityPolicy";

export interface OutboundFetchOptions extends Omit<RequestInit, "body"> {
  body?: string | Buffer | Uint8Array | URLSearchParams | null;
  /** Allow loopback/RFC1918/ULA — local-AI integrations only. Default false. */
  allowPrivate?: boolean;
  /** Allow http:// targets. Default true (matches historical behaviour). */
  allowHttp?: boolean;
  /** Max redirect hops, each revalidated. Default 5. Past cap → 508. */
  maxRedirects?: number;
  /** Overall timeout in ms (connect + body). Default 30s. 0 disables. */
  timeoutMs?: number;
  /** Cap on response bytes streamed to the caller. Default 32 MB. */
  maxBytes?: number;
  /** Test hook: replace DNS resolution (answers are still validated + pinned). */
  resolver?: (host: string) => Promise<string[]>;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([204, 205, 304]);

function headersToRecord(headers: HeadersInit | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  if (headers instanceof Headers) {
    headers.forEach((v, k) => (out[k] = v));
  } else if (Array.isArray(headers)) {
    for (const [k, v] of headers) out[k] = v;
  } else {
    Object.assign(out, headers);
  }
  return out;
}

function bodyToBuffer(body: OutboundFetchOptions["body"]): Buffer | undefined {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return Buffer.from(body, "utf-8");
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), "utf-8");
  throw new TypeError("outboundFetch: unsupported request body type (expected string, Buffer, Uint8Array or URLSearchParams)");
}

function stripCredentialsForOrigin(
  headers: Record<string, string>,
  fromOrigin: string,
  toOrigin: string
): Record<string, string> {
  if (fromOrigin === toOrigin) return headers;
  const out = { ...headers };
  for (const key of Object.keys(out)) {
    const lk = key.toLowerCase();
    if (lk === "authorization" || lk === "x-api-key" || lk === "cookie") delete out[key];
  }
  return out;
}

interface HopResult {
  status: number;
  headers: Record<string, string>;
  stream: ReadableStream<Uint8Array>;
  abort: () => void;
}

async function requestOnce(
  target: URL,
  opts: {
    method: string;
    headers: Record<string, string>;
    body?: Buffer;
    allowPrivate: boolean;
    allowHttp: boolean;
    signal: AbortSignal;
    maxBytes: number;
    resolver?: (host: string) => Promise<string[]>;
  }
): Promise<HopResult> {
  // 1. Static validation of the URL itself.
  const pre = checkUpstreamUrlSyntax(target.toString(), {
    allowPrivate: opts.allowPrivate,
    allowHttp: opts.allowHttp
  });
  if (!pre.ok) throw new Error(`Refused url: ${pre.reason}`);

  // 2. Resolve + validate EVERY address, then pin for the connection.
  const resolved = await resolveAndValidateHost(target.hostname, opts, opts.resolver);
  if (resolved.ok === false) throw new Error(`Refused url: ${resolved.reason}`);
  const pinned = resolved.addresses;

  const lookup = (
    _hostname: string,
    options: any,
    callback: (err: NodeJS.ErrnoException | null, address?: any, family?: number) => void
  ) => {
    const entries = pinned.map((addr) => ({ address: addr, family: addr.includes(":") ? 6 : 4 }));
    if (options && options.all) callback(null, entries);
    else callback(null, entries[0].address, entries[0].family);
  };

  const isHttps = target.protocol === "https:";
  const lib = isHttps ? https : http;
  const pinnedIp = pinned[0].replace(/^\[|\]$/g, "");
  const cleanHost = target.hostname.replace(/^\[|\]$/g, "");
  const requestHeaders: Record<string, string> = { ...opts.headers };
  if (!Object.keys(requestHeaders).some((k) => k.toLowerCase() === "host")) {
    requestHeaders.host = target.host;
  }
  if (opts.body && opts.method !== "GET" && opts.method !== "HEAD") {
    if (!Object.keys(requestHeaders).some((k) => k.toLowerCase() === "content-length")) {
      requestHeaders["content-length"] = String(opts.body.length);
    }
  }
  const port = target.port ? Number(target.port) : isHttps ? 443 : 80;

  const reqOptions: https.RequestOptions = {
    protocol: target.protocol,
    hostname: pinnedIp,
    port,
    path: `${target.pathname || "/"}${target.search}`,
    method: opts.method,
    headers: requestHeaders,
    agent: false,
    lookup: lookup as any,
    signal: opts.signal
    // NOTE: rejectUnauthorized is deliberately never set false — TLS
    // hostname/certificate verification stays fully enabled.
  };
  if (isHttps && net.isIP(cleanHost) === 0) {
    reqOptions.servername = cleanHost;
  }

  return new Promise<HopResult>((resolve, reject) => {
    let settled = false;
    const req = lib.request(reqOptions, (res) => {
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.headers)) {
        if (typeof v === "string") headers[k] = v;
        else if (Array.isArray(v)) headers[k] = v.join(", ");
      }
      let bytes = 0;
      const counted = (Readable.toWeb(res) as ReadableStream<Uint8Array>).pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            bytes += chunk.byteLength;
            if (bytes > opts.maxBytes) {
              controller.error(new Error("Refused url: response exceeds size limit"));
              req.destroy(new Error("Refused url: response exceeds size limit"));
              return;
            }
            controller.enqueue(chunk);
          }
        })
      );
      settled = true;
      resolve({
        status: res.statusCode || 0,
        headers,
        stream: counted,
        abort: () => {
          try {
            req.destroy();
          } catch {
            /* already gone */
          }
        }
      });
    });
    req.on("error", (err: any) => {
      if (settled) return;
      settled = true;
      if (err?.name === "TimeoutError" || err?.code === "ERR_CANCELED" || err?.code === "ETIMEDOUT") {
        reject(new Error("Refused url: upstream timeout"));
        return;
      }
      reject(err);
    });
    if (opts.body && opts.method !== "GET" && opts.method !== "HEAD") {
      req.write(opts.body);
    }
    req.end();
  });
}

/**
 * SSRF-hardened fetch with streaming response bodies. Throws
 * `Error("Refused url: …")` on blocked targets; returns a 508 Response when
 * the redirect cap is exceeded. Compatible with the subset of the fetch
 * Response surface the gateway uses (status/ok/headers/text/json/body).
 */
export async function outboundFetch(url: string, init: OutboundFetchOptions = {}): Promise<Response> {
  const {
    allowPrivate = false,
    allowHttp = true,
    maxRedirects = OUTBOUND_LIMITS.defaultMaxRedirects,
    timeoutMs = OUTBOUND_LIMITS.defaultTimeoutMs,
    maxBytes = OUTBOUND_LIMITS.defaultMaxBytes,
    resolver,
    signal: callerSignal,
    headers: initHeaders,
    method: initMethod,
    body: initBody,
    ..._rest
  } = init;
  void _rest;

  let current = new URL(url);
  let method = (initMethod || "GET").toUpperCase();
  const bodyBuffer = bodyToBuffer(initBody);
  let body = bodyBuffer;
  let headers = headersToRecord(initHeaders);

  const ac = new AbortController();
  let timedOut = false;
  const timer =
    timeoutMs && timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          try {
            ac.abort(new DOMException("timeout", "TimeoutError"));
          } catch {
            ac.abort();
          }
        }, timeoutMs)
      : null;
  timer?.unref?.();
  if (callerSignal) {
    if (callerSignal.aborted) ac.abort((callerSignal as AbortSignal).reason);
    else callerSignal.addEventListener("abort", () => ac.abort((callerSignal as AbortSignal).reason), { once: true });
  }
  const clearTimer = () => {
    if (timer) clearTimeout(timer);
  };

  try {
    for (let hop = 0; hop <= maxRedirects; hop++) {
      const r = await requestOnce(current, {
        method,
        headers,
        body,
        allowPrivate,
        allowHttp,
        signal: ac.signal,
        maxBytes,
        resolver
      });

      if (REDIRECT_STATUSES.has(r.status) && r.headers.location) {
        if (hop === maxRedirects) {
          r.abort();
          clearTimer();
          return new Response("Redirect limit exceeded", { status: 508 });
        }
        let next: URL;
        try {
          next = new URL(r.headers.location, current);
        } catch {
          r.abort();
          throw new Error("Refused url: invalid redirect location");
        }
        headers = stripCredentialsForOrigin(headers, current.origin, next.origin);
        if (r.status === 303 || ((r.status === 301 || r.status === 302) && method === "POST")) {
          method = "GET";
          body = undefined;
          for (const k of Object.keys(headers)) {
            const lk = k.toLowerCase();
            if (lk === "content-type" || lk === "content-length") delete headers[k];
          }
        }
        r.abort(); // discard the redirect body; next hop re-validates from scratch
        current = next;
        continue;
      }

      if (NULL_BODY_STATUSES.has(r.status)) {
        r.abort();
        clearTimer();
        return new Response(null, { status: r.status, headers: r.headers });
      }

      // Keep the overall timeout armed until the body is fully consumed,
      // then disarm it on completion/error/cancellation.
      const guarded = r.stream.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            controller.enqueue(chunk);
          },
          flush() {
            clearTimer();
          }
          // If the caller abandons the body, the still-armed (unref'd)
          // overall timer aborts the request at the deadline, which tears
          // the stream down; completion disarms it via flush above.
        })
      );
      return new Response(guarded, { status: r.status, headers: r.headers });
    }
    clearTimer();
    return new Response("Redirect limit exceeded", { status: 508 });
  } catch (err) {
    clearTimer();
    if (timedOut) throw new Error("Upstream request timed out");
    throw err;
  }
}
