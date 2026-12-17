import {
  createPinnedSafeFetch,
  type LlmNegotiationContext,
  type LlmNegotiationPort,
  type LlmNegotiationProposal,
} from "@openride/protocol";
import { z } from "zod";
import { DeterministicNegotiationAdapter } from "./deterministic-fallback-adapter.js";

const LlmJsonOutputSchema = z.object({
  decision: z.enum(["accept_proposed", "counter", "reject"]),
  proposedFareCents: z.number().int().positive(),
  rationale: z.string().min(2).max(240),
});

export interface OpenAiCompatibleLlmOptions {
  baseUrl: string;
  apiKey: string;
  model: string;
  timeoutMs?: number;
  maxTokensBudget?: number;
}

/**
 * Optional LLM adapter for exception negotiation.
 * Always falls back gracefully to DeterministicNegotiationAdapter on network/timeout/budget failure.
 * Its output is NEVER trusted directly — DriverAgentExecutor enforces PolicyGuard afterwards.
 */
export class OpenAiCompatibleLlmAdapter implements LlmNegotiationPort {
  private readonly fallback = new DeterministicNegotiationAdapter();
  private readonly options: Required<OpenAiCompatibleLlmOptions>;

  constructor(options: OpenAiCompatibleLlmOptions) {
    this.options = {
      timeoutMs: 4000,
      maxTokensBudget: 350,
      ...options,
    };
  }

  async evaluateException(ctx: LlmNegotiationContext): Promise<LlmNegotiationProposal> {
    if (!this.options.apiKey) {
      return this.fallback.evaluateException(ctx);
    }

    try {
      const endpoint = `${this.options.baseUrl.replace(/\/+$/, "")}/chat/completions`;
      const safeFetch = createPinnedSafeFetch({
        allowLoopback: false,
        timeoutMs: this.options.timeoutMs,
      });
      const response = await safeFetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.options.apiKey}`,
        },
        signal: AbortSignal.timeout(this.options.timeoutMs),
        body: JSON.stringify({
          model: this.options.model,
          max_tokens: this.options.maxTokensBudget,
          temperature: 0.1,
          response_format: { type: "json_object" },
          messages: [
            {
              role: "system",
              content:
                "You are a driver pricing assistant. Reply ONLY with JSON: { decision: 'accept_proposed'|'counter'|'reject', proposedFareCents: integer, rationale: string }. Never accept below driver minFareCents or minNetPerKmCents.",
            },
            {
              role: "user",
              content: JSON.stringify({
                minFareCents: ctx.policy.minFareCents,
                minNetPerKmCents: ctx.policy.minNetPerKmCents,
                currentOfferCents: ctx.currentOffer.fareCents,
                counterOfferCents: ctx.counterOffer.proposedFareCents,
                extraWaitMinutes: ctx.counterOffer.extraWaitMinutes,
                notes: ctx.counterOffer.notes,
              }),
            },
          ],
        }),
      });

      if (!response.ok) {
        return this.fallback.evaluateException(ctx);
      }

      const body = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
        usage?: { total_tokens?: number };
      };
      const rawContent = body.choices?.[0]?.message?.content;
      if (!rawContent) {
        return this.fallback.evaluateException(ctx);
      }

      const parsed = LlmJsonOutputSchema.safeParse(JSON.parse(rawContent));
      if (!parsed.success) {
        return this.fallback.evaluateException(ctx);
      }

      return {
        ...parsed.data,
        llmInvoked: true,
        tokensUsed: body.usage?.total_tokens ?? 0,
      };
    } catch {
      return this.fallback.evaluateException(ctx);
    }
  }
}
