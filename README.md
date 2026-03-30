# QuantamWard SecOps Copilot

**AI-assisted security operations copilot** for **alert triage**, **incident briefing**, and **structured handoff** to analysts. Built for environments where **defensive cyber operations**, **auditability**, and **optional on-premises LLMs** matter: enterprise SOCs, **defense**, **national security**, and **law enforcement** cyber units operating under lawful authority and organizational policy.

This is **not** an offensive weapon. It **does not** exploit systems, bypass authentication, or conduct unauthorized access. It helps human analysts **prioritize**, **summarize**, and **document** defensive telemetry faster.

## What it does

- Accepts **SIEM / EDR / IDS-style alert text** (title + raw details you paste or forward from your toolchain).
- Returns a **structured triage package**: severity suggestion, likely categories, immediate containment ideas, MITRE ATT&CK–style tags (heuristic), and **questions for the analyst**.
- Supports **mock mode** (no external AI) for demos and air-gapped dry runs.
- Optional **Ollama** (local) or **OpenAI-compatible** API for production-style summarization.
- Writes an **append-only JSON audit line** per request (configurable) for governance workflows.

## Quick start (Docker)

```bash
git clone https://github.com/QuantamWard/QuantamWard-SecOpsCopilot.git
cd QuantamWard-SecOpsCopilot
cp .env.example .env
docker compose up --build
```

- **API:** http://localhost:8000  
- **Docs:** http://localhost:8000/docs  
- **Health:** http://localhost:8000/healthz  

## Configuration

See `.env.example`. Key variables:

| Variable | Purpose |
|----------|--------|
| `LLM_MODE` | `mock` \| `ollama` \| `openai` |
| `OLLAMA_BASE_URL` | Default `http://host.docker.internal:11434` |
| `OLLAMA_MODEL` | e.g. `llama3.2` |
| `OPENAI_API_KEY` | If using OpenAI |
| `OPENAI_MODEL` | Default `gpt-4o-mini` |
| `AUDIT_LOG_PATH` | Path for JSONL audit (empty to disable) |

## API sketch

`POST /api/v1/triage`

```json
{
  "alert_title": "Possible lateral movement",
  "alert_body": "Multiple failed logons followed by successful RDP from unusual subnet ...",
  "source_system": "SIEM-PROD",
  "case_id": "INC-2026-0142"
}
```

Response: structured JSON with `summary`, `suggested_severity`, `mitre_guesses`, `recommended_next_steps`, `audit_id`.

## Repository layout

```
src/secops_copilot/   Application package
docker-compose.yml
Dockerfile
.env.example
DISCLAIMER.md
```

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md). Use only on **authorized** networks and data. Comply with **export controls**, **classification**, and **local law**.

## License

MIT License. See [LICENSE](LICENSE).
