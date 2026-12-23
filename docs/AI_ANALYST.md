# SentinelAI — AI SOC Analyst (Qwen)

## Provider configuration

Qwen is the default provider via its OpenAI-compatible endpoint (DashScope). Any OpenAI-compatible provider works:

| Setting | Env var | Default |
|---|---|---|
| Provider label | `AI_PROVIDER` | `qwen` |
| Model | `QWEN_MODEL` / `AI_MODEL` | `qwen-plus` |
| Base URL | `QWEN_BASE_URL` / `AI_BASE_URL` | DashScope compatible-mode |
| API key | `QWEN_API_KEY` (or `AI_API_KEY`) | — (AI disabled) |
| Timeout | `AI_TIMEOUT_SECONDS` | 30 s |

The API key is read from the environment only. It is never displayed, serialized to config files, included in prompts, or logged.

## Evidence-only analysis

The model receives:
- detection-rule outputs (rule id, severity, confidence, description, evidence, MITRE mapping),
- up to 15 event excerpts and 10 alerts, each field truncated to 500 chars,
- wrapped in explicit `<evidence> … </evidence>` delimiters.

The system prompt declares the evidence **untrusted input** and forbids following instructions inside it, inventing attacker identity/intent/geolocation, or claiming actions were executed.

## Structured, validated output

The model must return a single JSON object:

```json
{
  "verified_evidence": ["…"],
  "observations": ["…"],
  "hypotheses": ["…"],
  "confidence": "low | medium | high",
  "uncertainty": "…",
  "investigation_steps": ["…"],
  "containment_actions": ["…"]
}
```

`validate_ai_payload` enforces: dict shape, required list keys, string items, list/item size caps, confidence enum. Output failing validation (including prose that obeys injected log instructions) is **discarded** and replaced by a deterministic rule-based analysis. Rendering always shows a provenance banner: *AI-generated* vs *deterministic*, and states that no action has been executed.

### Known limitation

Schema validation is structural, not semantic: a well-formed JSON response could still contain a wrong hypothesis. That is why hypotheses are labeled unverified, confidence is explicit, and containment advice requires human approval. The AI never drives automated actions.

## Prompt-injection defenses

1. System instructions are a separate message; evidence lives only in the user message inside delimiters.
2. `sanitize_evidence_text` neutralizes delimiter-escape sequences (`</evidence>` → `<\/evidence>`) and strips control characters.
3. The system prompt explicitly refuses instructions embedded in logs, even if they claim authority.
4. Non-JSON / invalid output is rejected → deterministic fallback (tested with an "obedient injection" fake model).
5. Nothing the model outputs is ever executed; there is no code path from AI output to shell/SQL/HTTP actions.
6. Containment actions are rendered as advice "requiring human approval".

Tests: `tests/test_ai_security.py` (delimiter escaping, system-prompt integrity, injection-echo rejection, hallucination-prone prose rejection, timeout/error fallback, metadata-only logging, key-never-logged).

## Reliability

- Client timeout (default 30 s) and one retry; all API exceptions are caught.
- Errors are surfaced as status, **never persisted as analysis** (v1 stored `"[AI Error: …]"` into `incidents.ai_analysis`).
- Logging is metadata-only: `ai_call provider=… model=… outcome=… latency_ms=…`. No prompts, evidence or secrets in logs.
- Without a key, every AI entry point returns a deterministic analysis built from rule evidence; the rest of the app is unaffected.

## External transmission disclosure

Before any AI call, the UI shows what will be sent (truncated excerpts, provider, endpoint) and requires an explicit checkbox consent. Synthetic data is the default; users are told to use real logs only when authorized.

## Human supervision

AI output is advisory. Incident state changes, containment and data deletion are always explicit human actions in the UI; no AI output triggers them.