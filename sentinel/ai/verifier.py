"""AI verifier — local Laya ranks each finding by true-positive likelihood.

Open-source replacement for the old Jev API call. Laya
(convaiinnovations/laya-multilingual, 322M mmBERT + decision head) is
non-generative: text state + typed questions -> typed answers in one
forward pass. Here: one ``noul`` question (is this a real vulnerability?)
plus one ``score`` question (how strong is the evidence?).

Honesty: the checkpoint is uncalibrated/over-confident, so this is triage
ranking, not verification in the proof sense — confirm every finding by
hand, on in-scope targets only. If Laya is unavailable, findings are left
``unverified`` and kept (never silently dropped as false positives).
No API key; model runs locally, first run downloads weights once (~1.3 GB).
"""
from __future__ import annotations

import asyncio
import inspect
import os

os.environ.setdefault("USE_TF", "0")

from ..models import Finding

DEFAULT_MODEL_ID = "convaiinnovations/laya-multilingual"
EVIDENCE_LEVELS = ["weak", "moderate", "strong", "very_strong"]

QUESTIONS: dict = {
    "true_positive": {"type": "noul", "instructions":
        "The vulnerability scan finding in `body`, with its evidence, is a "
        "TRUE POSITIVE — a real vulnerability, not a false alarm."},
    "evidence_strength": {"type": "score", "instructions":
        "How strong is the evidence in `body` that this finding is real?",
        "criteria": EVIDENCE_LEVELS},
}


def _noul_prob(ans) -> float | None:
    if isinstance(ans, (int, float)):
        return float(ans)
    if not isinstance(ans, dict):
        return None
    for k in ("noul", "probability", "p_true", "value"):
        v = ans.get(k)
        if isinstance(v, (int, float)):
            return float(v)
    return None


def _score_expected(ans, levels) -> float | None:
    """Expected level in 0..1. Real Laya format: probabilities keyed by
    index strings, `score` = expected index in [0, n-1]."""
    if not isinstance(ans, dict):
        return None
    probs = ans.get("probabilities") or ans.get("probs") or {}
    if isinstance(probs, dict) and probs:
        tot = exp = 0.0
        for i, lv in enumerate(levels):
            p = probs.get(lv, probs.get(str(i), probs.get(i)))
            if isinstance(p, (int, float)):
                exp += i * float(p); tot += float(p)
        if tot > 0:
            return exp / tot / max(1, len(levels) - 1)
    v = ans.get("score", ans.get("value"))
    if isinstance(v, (int, float)):
        return max(0.0, min(1.0, float(v) / max(1, len(levels) - 1)))
    return None


def _detect_device() -> str:
    try:
        import torch  # type: ignore
        return "cuda" if torch.cuda.is_available() else "cpu"
    except Exception:
        return "cpu"


def _default_loader(model_id: str, device: str):
    import laya  # type: ignore
    try:
        if "device" in inspect.signature(laya.load).parameters:
            return laya.load(model_id, device=device)
        return laya.load(model_id)
    except Exception:
        from laya import Router  # documented alternative entry point
        return Router(default="multilingual")


def finding_text(f: Finding) -> str:
    s = f.to_state()
    return "\n".join([
        f"Template: {s['template']}",
        f"Severity: {s['severity']}",
        f"URL: {s['url']}",
        f"Description: {s['description'] or 'none'}",
        f"Evidence: {s['evidence'] or 'none'}",
    ])


class AIVerifier:
    def __init__(self, threshold: float = 0.6, model_id: str | None = None,
                 agent=None, loader=None):
        self.threshold = threshold
        self.model_id = model_id or os.environ.get("LAYA_MODEL_ID", DEFAULT_MODEL_ID)
        self._agent = agent
        self._loader = loader or _default_loader
        self._load_attempted = agent is not None
        self.device = "injected" if agent is not None else None
        self.error: str | None = None
        self.enabled = True  # flips False only if Laya proves unavailable

    def load(self) -> bool:
        if self._agent is not None:
            return True
        if self._load_attempted:
            return False
        self._load_attempted = True
        if os.environ.get("SENTINEL_LAYA", "1") in ("0", "false", "False"):
            self.error = "SENTINEL_LAYA=0"; self.enabled = False; return False
        self.device = _detect_device()
        try:
            self._agent = self._loader(self.model_id, self.device)
        except Exception as e:
            self._agent = None; self.enabled = False
            self.error = f"{type(e).__name__}: {str(e)[:300]}"
            return False
        return True

    def _verify_one(self, f: Finding) -> Finding:
        try:
            try:
                result = self._agent.predict({"body": finding_text(f)},
                                             QUESTIONS, max_len=512)
            except TypeError:
                result = self._agent.predict({"body": finding_text(f)}, QUESTIONS)
            answers = result.get("answers", result) if isinstance(result, dict) else {}
        except Exception as e:
            self.error = f"predict failed: {type(e).__name__}: {str(e)[:200]}"
            return f  # stays unverified, never dropped on an error
        p = _noul_prob(answers.get("true_positive"))
        if p is None:
            return f
        ev = _score_expected(answers.get("evidence_strength"), EVIDENCE_LEVELS)
        p = max(0.0, min(1.0, p))
        f.ai_probability = round(0.7 * p + 0.3 * ev, 4) if ev is not None else p
        f.ai_verdict = ("true_positive" if f.ai_probability >= self.threshold
                        else "false_positive")
        return f

    async def verify(self, findings: list[Finding]) -> list[Finding]:
        if not findings or not await asyncio.to_thread(self.load):
            return findings  # unverified, kept
        out = []
        for f in findings:  # one predict at a time on one device
            out.append(await asyncio.to_thread(self._verify_one, f))
        return out

    def filter(self, findings: list[Finding]) -> list[Finding]:
        """Keep likely true positives; keep unverified too (AI off/failed)."""
        if not self.enabled:
            return findings
        return [f for f in findings if f.ai_verdict != "false_positive"]
