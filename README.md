# Sentinel AI

Automated vulnerability scanner for bug bounty. Maps the full attack surface,
matches Nuclei-style vulnerability templates, then uses AI to filter false
positives — so every finding is worth investigating.

## Pipeline

1. **Attack Surface**: subdomain enum (CT logs + DNS) → port scan → service detection
2. **Template Scan**: YAML vulnerability templates (XSS, SQLi, CVEs, misconfigs)
3. **AI Verify**: local open-source **Laya** decision model ranks each finding by true-positive likelihood (triage, not proof)
4. **Report**: Ranked findings with evidence, severity, and reproduction steps

## Quick start

```bash
pip install -r requirements.txt
python -m sentinel.cli scan example.com -o report.json
```

With local Laya AI verification (no API key; Python 3.10+, first run
downloads the ~1.3 GB model once, then fully offline, CUDA if available
else CPU):
```bash
python -m sentinel.cli scan example.com --ai-verify
```

> **Authorized use only** — in-scope targets only. Laya's checkpoint is
> uncalibrated, so `ai_probability` is a triage ranking: confirm every
> finding by hand. If Laya is unavailable, findings stay `unverified`
> and are kept, never silently dropped. `SENTINEL_LAYA=0` disables it,
> `LAYA_MODEL_ID` overrides the model. Originally this used the Jev API;
> replaced Dec 2026 with local Laya.

## Templates

Add YAML templates in `templates/`:
```yaml
id: xss-reflected
severity: high
match:
  type: reflect
  param: q
payload: "<script>alert(1)</script>"
```
