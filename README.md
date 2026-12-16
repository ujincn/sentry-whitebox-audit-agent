# Sentry-Instrumented Whitebox Security Audit Agent

A minimal, reproducible AI security-auditing harness instrumented with **Sentry Agent Tracing** (`sentry-sdk` `gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, token accounting, `gen_ai.conversation.id`, and tool-error capture) running on open-weight LLMs (tested with `qwen3.8-flash-next-iq3_s`).

## Why This Exists

When running multi-file smart-contract audits on quantized local/open-weight models, two silent failures dominate real-world runs:
1. **Context-Bloat Repetition Loops**: Concatenating an entire repository into a growing multi-turn chat history without `frequency_penalty` causes massive input-token waste and degenerate repetition loops.
2. **Cold-Cache Verifier Timeouts**: Invoking downstream compilation/test tools (`forge test`) without pre-warming or timeout guards triggers `TimeoutExpired` crashes mid-agent-loop.

This repo provides both `--mode broken` (to reproduce and inspect both failure modes in Sentry) and `--mode fixed` (stateless 180-line chunk slicing, `frequency_penalty=0.25`, pre-warmed verifier, clean spans).

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Add your free Sentry Developer DSN to .env (SENTRY_DSN=...)
```

### Run Offline Mock (no GPU/API key needed)

```bash
python auditor_agent.py --mode broken --provider mock
python auditor_agent.py --mode fixed --provider mock
```

### Run Against Live OpenAI-Compatible / Local Open-Weight Endpoint

```bash
export LLM_BASE_URL=http://127.0.0.1:8080/v1
export LLM_API_KEY=your-key
export LLM_MODEL=qwen3.8-flash-next-iq3_s

python auditor_agent.py --mode broken --provider live
python auditor_agent.py --mode fixed --provider live
```

## What Shows Up in Sentry

- **Dashboards → AI Agents (Overview / Models / Tools)**: Compare token consumption, latency, and tool error rate between `agent.mode:broken` and `agent.mode:fixed`.
- **AI Spans**: Hierarchical trace `gen_ai.invoke_agent` → `gen_ai.execute_tool` (`slice_contracts`, `prewarm_verifier`, `run_poc_verifier`) + `gen_ai.chat`.
- **Conversations**: Grouped by `gen_ai.conversation.id` across every LLM turn and tool invocation.
- **Issues**: Captures `subprocess.TimeoutExpired` on `execute_tool run_poc_verifier` in `--mode broken`.
