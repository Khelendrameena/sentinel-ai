"""Laya verifier tests with a mocked agent (real predict() shape)."""
import asyncio

from sentinel.ai.verifier import QUESTIONS, AIVerifier
from sentinel.models import Finding


class FakeAgent:
    def __init__(self, p=0.9, fail=False):
        self.p, self.fail, self.calls = p, fail, []

    def predict(self, state, questions, max_len=None):
        self.calls.append((state, questions))
        if self.fail:
            raise RuntimeError("boom")
        return {"answers": {
            "true_positive": {"type": "noul", "noul": self.p},
            # real Laya score format: index-string probabilities
            "evidence_strength": {"type": "score", "score": 2.5,
                                  "probabilities": {"0": 0.0, "1": 0.0,
                                                    "2": 0.5, "3": 0.5}},
        }}


def f():
    return Finding("git-exposed", "high", "https://t.com/.git/HEAD",
                   evidence="ref: refs/heads/main", description="git exposed")


def test_questions_typed():
    assert QUESTIONS["true_positive"]["type"] == "noul"
    assert QUESTIONS["evidence_strength"]["type"] == "score"


def test_true_positive_blend():
    v = AIVerifier(agent=FakeAgent(p=0.9))
    out = asyncio.run(v.verify([f()]))[0]
    # evidence expected = 2.5/3 = 0.8333; 0.7*0.9 + 0.3*0.8333
    assert out.ai_probability == round(0.7 * 0.9 + 0.3 * (2.5 / 3), 4)
    assert out.ai_verdict == "true_positive"
    assert "body" in v._agent.calls[0][0]


def test_false_positive_filtered_unverified_kept():
    v = AIVerifier(agent=FakeAgent(p=0.05))
    out = asyncio.run(v.verify([f()]))
    assert out[0].ai_verdict == "false_positive"
    assert v.filter(out) == []
    assert v.filter([f()]) != []          # unverified is never dropped


def test_load_failure_keeps_findings_unverified():
    def loader(model_id, device):
        raise ImportError("No module named 'laya'")
    v = AIVerifier(loader=loader)
    out = asyncio.run(v.verify([f()]))
    assert out[0].ai_verdict == "unverified" and not v.enabled
    assert v.filter(out) == out


def test_predict_failure_keeps_unverified():
    v = AIVerifier(agent=FakeAgent(fail=True))
    out = asyncio.run(v.verify([f()]))
    assert out[0].ai_verdict == "unverified"
    assert v.filter(out) == out


def test_model_loaded_once():
    loads = []
    v = AIVerifier(loader=lambda m, d: loads.append(m) or FakeAgent())
    asyncio.run(v.verify([f(), f()]))
    asyncio.run(v.verify([f()]))
    assert len(loads) == 1
