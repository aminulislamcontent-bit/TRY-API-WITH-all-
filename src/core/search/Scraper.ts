import * as cheerio from "cheerio";

export class Scraper {
  public static validateUrl(urlStr: string): void {
    let url: URL;
    try {
      url = new URL(urlStr);
    } catch {
      throw new Error("Invalid or restricted URL: malformed URL.");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error(`Invalid or restricted URL: protocol ${url.protocol} is blocked.`);
    }
    const hostname = url.hostname.toLowerCase();
    if (
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "0.0.0.0" ||
      hostname === "169.254.169.254" ||
      hostname.startsWith("10.") ||
      hostname.startsWith("192.168.") ||
      /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(hostname) ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal")
    ) {
      throw new Error("Invalid or restricted URL: access to local/private networks is restricted.");
    }
  }

  public static async scrape(urlStr: string, timeout = 8000): Promise<string> {
    try {
      this.validateUrl(urlStr);
      if (typeof window !== "undefined") {
        return "[Scraping unavailable in browser runtime; use server /v1/search or /v1/tools/web-fetch]";
      }
      const registeredFetch = (globalThis as Record<string, unknown>).__aloOutboundFetch as
        | ((url: string, init: Record<string, unknown>) => Promise<Response>)
        | undefined;
      if (!registeredFetch) {
        return "[Scraping unavailable: server outbound transport not initialized]";
      }

      const response = await registeredFetch(urlStr, {
        allowPrivate: false,
        allowHttp: true,
        timeoutMs: timeout,
        maxRedirects: 4,
        maxBytes: 2 * 1024 * 1024,
        headers: {
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
          "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
          "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
        }
      });

      if (!response.ok) return `[HTTP ${response.status}]`;

      const contentType = response.headers.get("content-type") || "";
      if (!contentType.includes("text/html") && !contentType.includes("text/plain")) {
        return `[Unsupported content type: ${contentType}]`;
      }

      const html = await response.text();
      const $ = cheerio.load(html);

      // Aggressive cleaning
      $("script, style, noscript, iframe, svg, header, footer, nav, aside, link, .ads, #ads, .advertisement, .newsletter, .popup, .sidebar, .comments, .social-share, .footer-links").remove();

      // Content area selection
      let container = $("article, main, [role='main'], .post-content, .article-content, .entry-content, #content, .content, .main-content");
      if (container.length === 0) container = $("body");

      let extractedText = "";
      container.find("h1, h2, h3, h4, h5, h6, p, li, pre, blockquote").each((_, el) => {
        const tag = el.tagName.toLowerCase();
        const text = $(el).text().trim().replace(/\s+/g, " ");
        
        if (text && text.length > 3) {
          if (tag.startsWith("h")) {
            extractedText += `\n\n### ${text}\n\n`;
          } else if (tag === "li") {
            extractedText += `\n* ${text}`;
          } else if (tag === "pre") {
            extractedText += `\n\`\`\`\n${text}\n\`\`\`\n`;
          } else {
            extractedText += `\n${text}\n`;
          }
        }
      });

      if (!extractedText.trim()) {
        extractedText = container.text().trim().replace(/\s+/g, " ");
      }

      return extractedText.trim().replace(/\n{3,}/g, "\n\n").substring(0, 5000);
    } catch (err: any) {
      console.error(`[Scraper] Error scraping ${urlStr}:`, err.message);
      return `[Scraping Error: ${err.message}]`;
    }
  }
}
