"""Optional AI advisory boundary for AEGIS intelligence.

The AI layer is advisory only. It may enrich an existing deterministic
analysis, but it cannot create approvals, execute commands, or bypass the
existing remediation safety checks. When no provider is configured, AEGIS
continues to operate entirely with its local deterministic intelligence.
"""

import json
import os
from dataclasses import dataclass
from typing import Any, Mapping, Optional
from urllib import request


@dataclass(frozen=True)
class Advisory:
    summary: str
    hypotheses: tuple[Mapping[str, Any], ...] = ()
    confidence: str = "UNKNOWN"
    provider: str = "deterministic"

    def as_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "hypotheses": list(self.hypotheses),
            "confidence": self.confidence,
            "provider": self.provider,
        }


class AIAdvisor:
    """Call an OpenAI-compatible JSON endpoint only when explicitly enabled."""

    def __init__(self, endpoint: Optional[str] = None, api_key: Optional[str] = None):
        self.endpoint = endpoint or os.getenv("AEGIS_AI_ENDPOINT")
        self.api_key = api_key or os.getenv("AEGIS_AI_API_KEY") or os.getenv("OPENAI_API_KEY")
        self.model = os.getenv("AEGIS_AI_MODEL", "aegis-advisor")
        self.timeout = float(os.getenv("AEGIS_AI_TIMEOUT_SECONDS", "10"))

    @property
    def enabled(self) -> bool:
        return os.getenv("AEGIS_AI_ENABLED", "0").lower() in {"1", "true", "yes"}

    def advise(self, incident: Mapping[str, Any], analysis: Mapping[str, Any]) -> Advisory:
        """Return a safe advisory; fall back to the local analysis on any failure."""

        fallback = Advisory(
            summary="Deterministic AEGIS analysis retained; no external AI advisory was used.",
            hypotheses=tuple(analysis.get("hypotheses", ())),
            confidence="LOCAL",
        )
        if not self.enabled or not self.endpoint or not self.api_key:
            return fallback

        prompt = {
            "incident": dict(incident),
            "deterministic_analysis": dict(analysis),
            "instruction": (
                "Return JSON only with keys summary, hypotheses, confidence. "
                "Do not propose destructive actions, credentials, shell commands, "
                "or approvals. This is advisory evidence only."
            ),
        }
        body = json.dumps({"model": self.model, "input": prompt}).encode("utf-8")
        req = request.Request(
            self.endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
            if not isinstance(result, dict):
                return fallback
            summary = result.get("summary")
            hypotheses = result.get("hypotheses", [])
            confidence = result.get("confidence", "UNKNOWN")
            if not isinstance(summary, str) or not isinstance(hypotheses, list):
                return fallback
            safe_hypotheses = tuple(item for item in hypotheses if isinstance(item, dict))
            return Advisory(summary=summary[:4000], hypotheses=safe_hypotheses, confidence=str(confidence), provider="external-ai")
        except Exception:
            return fallback
