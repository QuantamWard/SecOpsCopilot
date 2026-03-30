import json
import re
from typing import Any, Dict, List, Tuple

import httpx

from secops_copilot.config import settings


def _mock_triage(alert_title: str, alert_body: str) -> Dict[str, Any]:
    text = (alert_title + " " + alert_body).lower()
    mitre: List[str] = []
    if any(k in text for k in ("rdp", "remote desktop", "lateral")):
        mitre.append("T1021 (Remote Services)")
    if any(k in text for k in ("powershell", "encoded", "base64")):
        mitre.append("T1059 (Command and Scripting Interpreter)")
    if any(k in text for k in ("failed logon", "bruteforce", "brute force")):
        mitre.append("T1110 (Brute Force)")
    if not mitre:
        mitre.append("T1078 (Valid Accounts) — verify context")

    sev = "medium"
    if any(k in text for k in ("critical", "ransom", "domain admin", "exfil")):
        sev = "high"
    if any(k in text for k in ("benign", "known good", "authorized change")):
        sev = "low"

    summary = (
        "Mock triage: prioritize authentication and remote session evidence. "
        "Correlate source IP, user accounts, and time window with change tickets."
    )

    return {
        "suggested_severity": sev,
        "summary": summary,
        "mitre_guesses": mitre,
        "recommended_next_steps": [
            "Isolate affected hosts if active C2 is suspected.",
            "Pull auth logs for the same user and source IPs ±24h.",
            "Validate asset ownership and expected admin behavior.",
        ],
        "analyst_questions": [
            "Was any maintenance or red-team activity scheduled?",
            "Is the source subnet in the approved remote-access VPN range?",
        ],
    }


async def _ollama_generate(prompt: str) -> str:
    url = f"{settings.ollama_base_url.rstrip('/')}/api/generate"
    payload = {
        "model": settings.ollama_model,
        "prompt": prompt,
        "stream": False,
    }
    async with httpx.AsyncClient(timeout=120.0) as client:
        r = await client.post(url, json=payload)
        r.raise_for_status()
        data = r.json()
        return data.get("response", "")


async def _openai_generate(prompt: str) -> str:
    if not settings.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY not set")
    url = f"{settings.openai_base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.openai_api_key}",
        "Content-Type": "application/json",
    }
    body = {
        "model": settings.openai_model,
        "messages": [
            {
                "role": "system",
                "content": "You are a defensive SOC assistant. Output valid JSON only, no markdown.",
            },
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    async with httpx.AsyncClient(timeout=120.0) as client:
        r = await client.post(url, json=body, headers=headers)
        r.raise_for_status()
        data = r.json()
        return data["choices"][0]["message"]["content"]


_JSON_BLOCK = re.compile(r"\{[\s\S]*\}")


def _parse_json_block(text: str) -> Dict[str, Any]:
    m = _JSON_BLOCK.search(text)
    if not m:
        raise ValueError("No JSON in model output")
    return json.loads(m.group(0))


def _build_prompt(title: str, body: str) -> str:
    return f"""Analyze this DEFENSIVE security alert and return JSON with keys:
suggested_severity (low|medium|high|critical),
summary (one short paragraph),
mitre_guesses (array of short strings like MITRE technique references),
recommended_next_steps (array of strings),
analyst_questions (array of strings).

Alert title: {title}
Alert body:
{body}
"""


async def run_triage(alert_title: str, alert_body: str) -> Tuple[str, Dict[str, Any]]:
    mode = settings.llm_mode.lower().strip()

    if mode == "mock":
        return "mock", _mock_triage(alert_title, alert_body)

    prompt = _build_prompt(alert_title, alert_body)

    if mode == "ollama":
        raw = await _ollama_generate(prompt)
        try:
            return "ollama", _parse_json_block(raw)
        except Exception:
            merged = _mock_triage(alert_title, alert_body)
            merged["summary"] = (
                f"Ollama output could not be parsed as JSON. Raw excerpt: {raw[:400].strip()}"
            )
            return "ollama", merged

    if mode == "openai":
        raw = await _openai_generate(prompt)
        try:
            return "openai", _parse_json_block(raw)
        except Exception:
            merged = _mock_triage(alert_title, alert_body)
            merged["summary"] = (
                f"OpenAI output could not be parsed as JSON. Raw excerpt: {raw[:400].strip()}"
            )
            return "openai", merged

    return "mock", _mock_triage(alert_title, alert_body)
