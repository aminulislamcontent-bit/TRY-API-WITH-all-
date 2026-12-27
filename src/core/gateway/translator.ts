import { NormalizedMessage } from "./compressor";

export interface UnifiedToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface UnifiedToolDefinition {
  name: string;
  description?: string;
  input_schema: Record<string, unknown>;
}

export interface UnifiedChatRequest {
  model: string;
  messages: NormalizedMessage[];
  temperature?: number;
  max_tokens?: number;
  stream?: boolean;
  compression?: string;
  tools?: UnifiedToolDefinition[];
  tool_choice?: unknown;
}

export function extractTextFromContent(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part: any) => {
        if (typeof part === "string") return part;
        if (part?.type === "text" && typeof part.text === "string") return part.text;
        if (part?.type === "input_text" && typeof part.text === "string") return part.text;
        if (part?.type === "tool_result") {
          return extractTextFromContent(part.content);
        }
        if (typeof part?.text === "string") return part.text;
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (content && typeof content === "object" && typeof (content as any).text === "string") {
    return (content as any).text;
  }
  return String(content ?? "");
}

function normalizeTools(rawTools: unknown): UnifiedToolDefinition[] | undefined {
  if (!Array.isArray(rawTools) || rawTools.length === 0) return undefined;
  const out: UnifiedToolDefinition[] = [];
  for (const t of rawTools as any[]) {
    if (t?.type === "function" && t.function?.name) {
      out.push({
        name: String(t.function.name),
        description: typeof t.function.description === "string" ? t.function.description : undefined,
        input_schema:
          t.function.parameters && typeof t.function.parameters === "object"
            ? t.function.parameters
            : { type: "object", properties: {} }
      });
    } else if (typeof t?.name === "string" && t.name.trim()) {
      out.push({
        name: t.name.trim(),
        description: typeof t.description === "string" ? t.description : undefined,
        input_schema:
          t.input_schema && typeof t.input_schema === "object"
            ? t.input_schema
            : { type: "object", properties: {} }
      });
    }
  }
  return out.length ? out : undefined;
}

export function normalizeOpenAiRequest(body: any): UnifiedChatRequest {
  const rawMessages = Array.isArray(body?.messages) ? body.messages : [];
  const messages: NormalizedMessage[] = rawMessages.map((m: any) => ({
    role:
      m.role === "system" || m.role === "developer"
        ? "system"
        : m.role === "assistant"
        ? "assistant"
        : m.role === "tool"
        ? "tool"
        : "user",
    content: m.content == null ? "" : extractTextFromContent(m.content),
    name: m.name,
    tool_call_id: m.tool_call_id,
    tool_calls: Array.isArray(m.tool_calls) ? m.tool_calls : undefined,
    rawContent: Array.isArray(m.content) ? m.content : undefined
  }));

  return {
    model: String(body?.model || "alo/coding-free-cascade"),
    messages,
    temperature: typeof body?.temperature === "number" ? body.temperature : undefined,
    max_tokens: typeof body?.max_tokens === "number" ? body.max_tokens : undefined,
    stream: Boolean(body?.stream),
    compression: typeof body?.compression === "string" ? body.compression : undefined,
    tools: normalizeTools(body?.tools),
    tool_choice: body?.tool_choice
  };
}

export function normalizeAnthropicRequest(body: any): UnifiedChatRequest {
  const messages: NormalizedMessage[] = [];
  if (body?.system) {
    messages.push({
      role: "system",
      content: extractTextFromContent(body.system)
    });
  }

  const rawMsgs = Array.isArray(body?.messages) ? body.messages : [];
  for (const m of rawMsgs) {
    if (m.role === "assistant" && Array.isArray(m.content)) {
      const textParts: string[] = [];
      const toolCalls: NonNullable<NormalizedMessage["tool_calls"]> = [];
      for (const block of m.content) {
        if (block?.type === "text" && typeof block.text === "string") {
          textParts.push(block.text);
        } else if (block?.type === "tool_use" && block.name) {
          toolCalls.push({
            id: String(block.id || `call_${Math.random().toString(36).slice(2, 10)}`),
            type: "function",
            function: {
              name: String(block.name),
              arguments: JSON.stringify(block.input ?? {})
            }
          });
        }
      }
      messages.push({
        role: "assistant",
        content: textParts.join("\n"),
        tool_calls: toolCalls.length ? toolCalls : undefined,
        rawContent: m.content
      });
      continue;
    }

    if (m.role === "user" && Array.isArray(m.content)) {
      const hasToolResult = m.content.some((b: any) => b?.type === "tool_result");
      if (hasToolResult) {
        const trailingText: string[] = [];
        for (const block of m.content) {
          if (block?.type === "tool_result") {
            messages.push({
              role: "tool",
              tool_call_id: String(block.tool_use_id || ""),
              content: extractTextFromContent(block.content),
              rawContent: [block]
            });
          } else if (block?.type === "text" && typeof block.text === "string") {
            trailingText.push(block.text);
          }
        }
        if (trailingText.length) {
          messages.push({ role: "user", content: trailingText.join("\n") });
        }
        continue;
      }
    }

    messages.push({
      role: m.role === "assistant" ? "assistant" : "user",
      content: extractTextFromContent(m.content),
      rawContent: Array.isArray(m.content) ? m.content : undefined
    });
  }

  return {
    model: String(body?.model || "alo/coding-free-cascade"),
    messages,
    temperature: typeof body?.temperature === "number" ? body.temperature : undefined,
    max_tokens: typeof body?.max_tokens === "number" ? body.max_tokens : 4096,
    stream: Boolean(body?.stream),
    tools: normalizeTools(body?.tools),
    tool_choice: body?.tool_choice
  };
}

export function normalizeGeminiRequest(modelFromParam: string, body: any): UnifiedChatRequest {
  const messages: NormalizedMessage[] = [];
  if (body?.systemInstruction || body?.system_instruction) {
    const sys = body.systemInstruction || body.system_instruction;
    const parts = Array.isArray(sys?.parts) ? sys.parts : [];
    const sysText = parts.map((p: any) => p.text || "").filter(Boolean).join("\n");
    if (sysText) {
      messages.push({ role: "system", content: sysText });
    }
  }

  const contents = Array.isArray(body?.contents) ? body.contents : [];
  for (const item of contents) {
    const text = Array.isArray(item?.parts)
      ? item.parts.map((p: any) => p.text || "").filter(Boolean).join("\n")
      : "";
    messages.push({
      role: item?.role === "model" ? "assistant" : "user",
      content: text
    });
  }

  return {
    model: modelFromParam || "alo/coding-free-cascade",
    messages,
    temperature: typeof body?.generationConfig?.temperature === "number" ? body.generationConfig.temperature : undefined,
    max_tokens: typeof body?.generationConfig?.maxOutputTokens === "number" ? body.generationConfig.maxOutputTokens : undefined,
    stream: false
  };
}

export function formatOpenAiResponse(params: {
  id: string;
  model: string;
  content: string;
  reasoning?: string;
  toolCalls?: UnifiedToolCall[];
  inputTokens: number;
  outputTokens: number;
  aloMeta?: Record<string, any>;
}) {
  const hasTools = Boolean(params.toolCalls && params.toolCalls.length > 0);
  return {
    id: params.id,
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: params.model,
    choices: [
      {
        index: 0,
        message: {
          role: "assistant",
          content: params.content || (hasTools ? null : ""),
          ...(params.reasoning ? { reasoning_content: params.reasoning } : {}),
          ...(hasTools
            ? {
                tool_calls: params.toolCalls!.map((tc) => ({
                  id: tc.id,
                  type: "function",
                  function: {
                    name: tc.name,
                    arguments: JSON.stringify(tc.arguments ?? {})
                  }
                }))
              }
            : {})
        },
        finish_reason: hasTools ? "tool_calls" : "stop"
      }
    ],
    usage: {
      prompt_tokens: params.inputTokens,
      completion_tokens: params.outputTokens,
      total_tokens: params.inputTokens + params.outputTokens
    },
    ...(params.aloMeta ? { alo_gateway: params.aloMeta } : {})
  };
}

export function formatAnthropicResponse(params: {
  id: string;
  model: string;
  content: string;
  toolCalls?: UnifiedToolCall[];
  inputTokens: number;
  outputTokens: number;
}) {
  const blocks: Array<Record<string, unknown>> = [];
  if (params.content) {
    blocks.push({ type: "text", text: params.content });
  }
  if (params.toolCalls && params.toolCalls.length > 0) {
    for (const tc of params.toolCalls) {
      blocks.push({
        type: "tool_use",
        id: tc.id,
        name: tc.name,
        input: tc.arguments ?? {}
      });
    }
  }
  if (blocks.length === 0) {
    blocks.push({ type: "text", text: "" });
  }

  return {
    id: params.id.replace(/^chatcmpl-/, "msg_"),
    type: "message",
    role: "assistant",
    model: params.model,
    content: blocks,
    stop_reason: params.toolCalls && params.toolCalls.length > 0 ? "tool_use" : "end_turn",
    stop_sequence: null,
    usage: {
      input_tokens: params.inputTokens,
      output_tokens: params.outputTokens
    }
  };
}

export function formatGeminiResponse(params: {
  content: string;
  inputTokens: number;
  outputTokens: number;
}) {
  return {
    candidates: [
      {
        content: {
          role: "model",
          parts: [{ text: params.content }]
        },
        finishReason: "STOP",
        index: 0
      }
    ],
    usageMetadata: {
      promptTokenCount: params.inputTokens,
      candidatesTokenCount: params.outputTokens,
      totalTokenCount: params.inputTokens + params.outputTokens
    }
  };
}
