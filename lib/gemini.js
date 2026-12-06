// Minimal Gemini REST client (no SDK, no client-side key exposure).
const BASE = 'https://generativelanguage.googleapis.com/v1beta/models';

export class ProviderError extends Error {
  constructor(message, status = 502) { super(message); this.status = status; }
}

export function geminiConfig(env = process.env) {
  return {
    apiKey: env.GEMINI_API_KEY || env.GOOGLE_API_KEY || '',
    model: env.GEMINI_MODEL || 'gemini-2.5-flash',
  };
}

export async function generateJSON({ system, parts, schema, maxTokens = 2048, timeoutMs = 11000, fetchImpl = fetch, env = process.env }) {
  const { apiKey, model } = geminiConfig(env);
  if (!apiKey) throw new ProviderError('Cloud AI is not configured', 503);
  const body = {
    systemInstruction: { parts: [{ text: system }] },
    contents: [{ role: 'user', parts }],
    generationConfig: {
      temperature: 0.2,
      maxOutputTokens: maxTokens,
      responseMimeType: 'application/json',
      responseSchema: schema,
      thinkingConfig: { thinkingBudget: 0 },
    },
    safetySettings: [
      // Scam content often mentions threats/fraud; analysis must not be blocked.
      { category: 'HARM_CATEGORY_DANGEROUS_CONTENT', threshold: 'BLOCK_ONLY_HIGH' },
      { category: 'HARM_CATEGORY_HARASSMENT', threshold: 'BLOCK_ONLY_HIGH' },
    ],
  };
  let res;
  try {
    res = await fetchImpl(`${BASE}/${encodeURIComponent(model)}:generateContent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new ProviderError(e?.name === 'TimeoutError' ? 'AI provider timed out' : 'AI provider unreachable', 504);
  }
  if (res.status === 429) throw new ProviderError('AI provider quota reached; try again shortly', 429);
  if (!res.ok) throw new ProviderError(`AI provider error (${res.status})`, 502);
  const data = await res.json().catch(() => null);
  const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') || '';
  if (!text) throw new ProviderError('AI provider returned no content', 502);
  try {
    return { json: JSON.parse(text), model };
  } catch {
    throw new ProviderError('AI provider returned malformed JSON', 502);
  }
}
