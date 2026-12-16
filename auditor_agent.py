#!/usr/bin/env python3
"""
Sentry-Instrumented Whitebox Security Audit Agent
==================================================
Demonstrates Sentry Agent Tracing (`gen_ai.invoke_agent`, `gen_ai.chat`,
`gen_ai.execute_tool`, token usage, conversation IDs, and tool error capture)
on a real whitebox smart-contract auditing workflow using open-weight LLMs.

Modes:
  --mode broken : Reproduces context-bloat repetition + un-prewarmed tool timeout.
  --mode fixed  : Uses stateless 180-line slicing, frequency_penalty=0.25,
                  pre-warmed verifier, and structured Sentry GenAI spans.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import requests
import sentry_sdk
from dotenv import load_dotenv
from sentry_sdk.consts import OP, SPANDATA


@dataclass
class SpanRecord:
    op: str
    name: str
    duration_ms: float
    status: str = "ok"
    attributes: dict[str, Any] = field(default_factory=dict)


def estimate_tokens(text: str) -> int:
    """Rough fallback token estimator when an endpoint omits usage fields."""
    return max(1, len(text) // 4)


def init_sentry(mode: str) -> bool:
    """Initialize Sentry SDK if SENTRY_DSN is configured."""
    dsn = os.getenv("SENTRY_DSN", "").strip()
    if not dsn:
        return False
    sentry_sdk.init(
        dsn=dsn,
        traces_sample_rate=1.0,
        environment=os.getenv("SENTRY_ENVIRONMENT", "dev"),
        release=f"whitebox-audit-agent@{mode}",
    )
    sentry_sdk.set_tag("agent.mode", mode)
    return True


def call_llm(
    *,
    messages: list[dict[str, str]],
    model: str,
    base_url: str,
    api_key: str,
    provider: str,
    conversation_id: str,
    temperature: float,
    frequency_penalty: float,
    max_tokens: int,
    mode: str,
    local_spans: list[SpanRecord],
) -> tuple[str, dict[str, int]]:
    """Execute one LLM chat completion inside a `gen_ai.chat` Sentry span."""
    t0 = time.perf_counter()
    with sentry_sdk.start_span(
        name=f"chat {model}",
        attributes={"sentry.op": OP.GEN_AI_CHAT},
    ) as span:
        span.set_attribute(SPANDATA.GEN_AI_OPERATION_NAME, "chat")
        span.set_attribute(SPANDATA.GEN_AI_SYSTEM, "openai_compatible")
        span.set_attribute(SPANDATA.GEN_AI_REQUEST_MODEL, model)
        span.set_attribute(SPANDATA.GEN_AI_CONVERSATION_ID, conversation_id)
        span.set_attribute(SPANDATA.GEN_AI_REQUEST_TEMPERATURE, temperature)
        span.set_attribute(SPANDATA.GEN_AI_REQUEST_FREQUENCY_PENALTY, frequency_penalty)
        span.set_attribute(SPANDATA.GEN_AI_REQUEST_MAX_TOKENS, max_tokens)
        span.set_attribute(SPANDATA.GEN_AI_REQUEST_MESSAGES, json.dumps(messages, ensure_ascii=False))

        if provider == "mock":
            time.sleep(0.18 if mode == "fixed" else 0.35)
            prompt_text = "\n".join(m["content"] for m in messages)
            prompt_tokens = estimate_tokens(prompt_text)
            if mode == "broken":
                reply = (
                    "[BROKEN] Potential issue in withdraw()... Potential issue in withdraw()... "
                    "Checking balances[msg.sender]... Checking balances[msg.sender]... "
                    "(context bloat without frequency_penalty)"
                )
                completion_tokens = 380
            else:
                reply = json.dumps(
                    {
                        "findings": [
                            {
                                "id": "HIGH-01",
                                "title": "Reentrancy in VulnerableVault.withdraw",
                                "severity": "HIGH",
                                "function": "withdraw(uint256)",
                                "recommendation": "Update balances[msg.sender] before external call (CEI) and add ReentrancyGuard.",
                            }
                        ]
                    },
                    ensure_ascii=False,
                )
                completion_tokens = estimate_tokens(reply)
            usage = {
                "input_tokens": prompt_tokens,
                "output_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            }
            resp_model = model
            status = "ok"
        else:
            url = f"{base_url.rstrip('/')}/chat/completions"
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            payload = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "frequency_penalty": frequency_penalty,
                "max_tokens": max_tokens,
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=120)
            resp.raise_for_status()
            data = resp.json()
            reply = data["choices"][0]["message"]["content"]
            resp_model = data.get("model", model)
            raw_usage = data.get("usage") or {}
            in_tok = int(raw_usage.get("prompt_tokens") or estimate_tokens(json.dumps(messages)))
            out_tok = int(raw_usage.get("completion_tokens") or estimate_tokens(reply))
            tot_tok = int(raw_usage.get("total_tokens") or (in_tok + out_tok))
            usage = {
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "total_tokens": tot_tok,
            }
            status = "ok"

        span.set_attribute(SPANDATA.GEN_AI_RESPONSE_MODEL, resp_model)
        span.set_attribute(SPANDATA.GEN_AI_RESPONSE_TEXT, json.dumps([reply], ensure_ascii=False))
        span.set_attribute(SPANDATA.GEN_AI_USAGE_INPUT_TOKENS, usage["input_tokens"])
        span.set_attribute(SPANDATA.GEN_AI_USAGE_OUTPUT_TOKENS, usage["output_tokens"])
        span.set_attribute(SPANDATA.GEN_AI_USAGE_TOTAL_TOKENS, usage["total_tokens"])
        span.status = status

        dur_ms = round((time.perf_counter() - t0) * 1000, 2)
        local_spans.append(
            SpanRecord(
                op=OP.GEN_AI_CHAT,
                name=f"chat {model}",
                duration_ms=dur_ms,
                status=status,
                attributes={
                    "model": resp_model,
                    "input_tokens": usage["input_tokens"],
                    "output_tokens": usage["output_tokens"],
                    "total_tokens": usage["total_tokens"],
                    "frequency_penalty": frequency_penalty,
                },
            )
        )
        return reply, usage


def execute_tool_span(
    *,
    tool_name: str,
    tool_input: dict[str, Any],
    conversation_id: str,
    local_spans: list[SpanRecord],
    fn: Any,
) -> Any:
    """Wrap a tool call in a `gen_ai.execute_tool` Sentry span and capture errors."""
    t0 = time.perf_counter()
    with sentry_sdk.start_span(
        name=f"execute_tool {tool_name}",
        attributes={"sentry.op": OP.GEN_AI_EXECUTE_TOOL},
    ) as span:
        span.set_attribute(SPANDATA.GEN_AI_OPERATION_NAME, "execute_tool")
        span.set_attribute(SPANDATA.GEN_AI_TOOL_NAME, tool_name)
        span.set_attribute(SPANDATA.GEN_AI_CONVERSATION_ID, conversation_id)
        span.set_attribute(SPANDATA.GEN_AI_TOOL_INPUT, json.dumps(tool_input, ensure_ascii=False))
        try:
            result = fn()
            out_str = json.dumps(result, ensure_ascii=False)
            span.set_attribute(SPANDATA.GEN_AI_TOOL_OUTPUT, out_str)
            span.status = "ok"
            local_spans.append(
                SpanRecord(
                    op=OP.GEN_AI_EXECUTE_TOOL,
                    name=f"execute_tool {tool_name}",
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                    status="ok",
                    attributes={"tool": tool_name, "input": tool_input, "output": result},
                )
            )
            return result
        except Exception as exc:
            span.status = "error"
            span.set_attribute(SPANDATA.GEN_AI_TOOL_OUTPUT, json.dumps({"error": str(exc)}))
            sentry_sdk.capture_exception(exc)
            local_spans.append(
                SpanRecord(
                    op=OP.GEN_AI_EXECUTE_TOOL,
                    name=f"execute_tool {tool_name}",
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                    status="error",
                    attributes={"tool": tool_name, "input": tool_input, "error": str(exc)},
                )
            )
            return {"error": str(exc), "ok": False}


def slice_contracts(target_dir: Path, max_lines: int = 180) -> list[dict[str, Any]]:
    """Split Solidity files into stateless line-bounded chunks."""
    chunks: list[dict[str, Any]] = []
    for sol_file in sorted(target_dir.glob("*.sol")):
        lines = sol_file.read_text(encoding="utf-8").splitlines()
        for idx in range(0, len(lines), max_lines):
            part = lines[idx : idx + max_lines]
            numbered = "\n".join(f"{idx + i + 1:4d}: {line}" for i, line in enumerate(part))
            chunks.append(
                {
                    "file": sol_file.name,
                    "start_line": idx + 1,
                    "end_line": idx + len(part),
                    "content": numbered,
                }
            )
    return chunks


def run_verifier(target_dir: Path, prewarmed: bool, mode: str) -> dict[str, Any]:
    """Simulate or run Foundry / static verification on the target contracts."""
    if mode == "broken" and not prewarmed:
        # Reproduce the real-world cold-cache forge test TimeoutExpired crash
        time.sleep(0.25)
        raise subprocess.TimeoutExpired(cmd=["forge", "test", "--match-path", "test/VaultExploit.t.sol"], timeout=90)

    sol_files = sorted(p.name for p in target_dir.glob("*.sol"))
    return {
        "ok": True,
        "prewarmed": prewarmed,
        "verified_files": sol_files,
        "checks": ["reentrancy-cei", "access-control", "precision-loss"],
    }


def run_audit(args: argparse.Namespace) -> dict[str, Any]:
    conversation_id = args.conversation_id or f"audit-{args.mode}-{uuid.uuid4().hex[:8]}"
    agent_name = f"WhiteboxAuditAgent-{args.mode}"
    target_dir = Path(args.target_dir).resolve()
    local_spans: list[SpanRecord] = []
    total_usage = {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    t_start = time.perf_counter()

    with sentry_sdk.start_span(
        name=f"invoke_agent {agent_name}",
        attributes={"sentry.op": OP.GEN_AI_INVOKE_AGENT},
    ) as root:
        root.set_attribute(SPANDATA.GEN_AI_OPERATION_NAME, "invoke_agent")
        root.set_attribute(SPANDATA.GEN_AI_AGENT_NAME, agent_name)
        root.set_attribute(SPANDATA.GEN_AI_CONVERSATION_ID, conversation_id)
        root.set_attribute(SPANDATA.GEN_AI_SYSTEM, "openai_compatible")
        root.set_attribute(SPANDATA.GEN_AI_REQUEST_MODEL, args.model)

        if args.mode == "broken":
            # Anti-pattern 1: Dump every file concatenated + multi-turn history bloat
            all_code = execute_tool_span(
                tool_name="load_entire_repo",
                tool_input={"target_dir": str(target_dir), "slice": False},
                conversation_id=conversation_id,
                local_spans=local_spans,
                fn=lambda: {
                    "files": [p.name for p in sorted(target_dir.glob("*.sol"))],
                    "combined_chars": sum(len(p.read_text(encoding="utf-8")) for p in target_dir.glob("*.sol")),
                },
            )
            combined_text = "\n\n".join(
                f"// FILE: {p.name}\n{p.read_text(encoding='utf-8')}"
                for p in sorted(target_dir.glob("*.sol"))
            )
            history = [
                {
                    "role": "system",
                    "content": "You are a smart contract security auditor. Find all vulnerabilities.",
                },
                {
                    "role": "user",
                    "content": f"Audit the entire codebase at once:\n{combined_text}\nMetadata: {json.dumps(all_code)}",
                },
            ]
            # Two bloated sequential turns accumulating history with frequency_penalty=0.0
            for turn in range(2):
                reply, usage = call_llm(
                    messages=history,
                    model=args.model,
                    base_url=args.base_url,
                    api_key=args.api_key,
                    provider=args.provider,
                    conversation_id=conversation_id,
                    temperature=0.7,
                    frequency_penalty=0.0,
                    max_tokens=512,
                    mode="broken",
                    local_spans=local_spans,
                )
                for k in total_usage:
                    total_usage[k] += usage[k]
                history.append({"role": "assistant", "content": reply})
                history.append(
                    {
                        "role": "user",
                        "content": "Double check every function again and list line numbers.",
                    }
                )

            # Anti-pattern 2: Un-prewarmed verifier call triggers TimeoutExpired
            verifier_res = execute_tool_span(
                tool_name="run_poc_verifier",
                tool_input={"target_dir": str(target_dir), "prewarmed": False},
                conversation_id=conversation_id,
                local_spans=local_spans,
                fn=lambda: run_verifier(target_dir, prewarmed=False, mode="broken"),
            )
            root.status = "error" if not verifier_res.get("ok", True) else "ok"
        else:
            # Fixed pattern 1: Pre-warm verifier tool span
            execute_tool_span(
                tool_name="prewarm_verifier",
                tool_input={"target_dir": str(target_dir)},
                conversation_id=conversation_id,
                local_spans=local_spans,
                fn=lambda: {"ok": True, "compiler": "solc-0.8.20", "cache_ready": True},
            )

            # Fixed pattern 2: Stateless line-bounded slicing
            chunks = execute_tool_span(
                tool_name="slice_contracts",
                tool_input={"target_dir": str(target_dir), "max_lines": 180},
                conversation_id=conversation_id,
                local_spans=local_spans,
                fn=lambda: slice_contracts(target_dir, max_lines=180),
            )

            # Fixed pattern 3: Stateless per-chunk LLM calls with frequency_penalty=0.25
            for chunk in chunks:
                messages = [
                    {
                        "role": "system",
                        "content": (
                            "You are a concise smart-contract auditor. "
                            "Return JSON with high-confidence findings only (id, title, severity, line, fix)."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"File: {chunk['file']} (lines {chunk['start_line']}-{chunk['end_line']})\n"
                            f"{chunk['content']}"
                        ),
                    },
                ]
                _, usage = call_llm(
                    messages=messages,
                    model=args.model,
                    base_url=args.base_url,
                    api_key=args.api_key,
                    provider=args.provider,
                    conversation_id=conversation_id,
                    temperature=0.2,
                    frequency_penalty=0.25,
                    max_tokens=512,
                    mode="fixed",
                    local_spans=local_spans,
                )
                for k in total_usage:
                    total_usage[k] += usage[k]

            verifier_res = execute_tool_span(
                tool_name="run_poc_verifier",
                tool_input={"target_dir": str(target_dir), "prewarmed": True},
                conversation_id=conversation_id,
                local_spans=local_spans,
                fn=lambda: run_verifier(target_dir, prewarmed=True, mode="fixed"),
            )
            root.status = "ok"

        root.set_attribute(SPANDATA.GEN_AI_USAGE_INPUT_TOKENS, total_usage["input_tokens"])
        root.set_attribute(SPANDATA.GEN_AI_USAGE_OUTPUT_TOKENS, total_usage["output_tokens"])
        root.set_attribute(SPANDATA.GEN_AI_USAGE_TOTAL_TOKENS, total_usage["total_tokens"])

    sentry_sdk.flush(timeout=5.0)
    total_ms = round((time.perf_counter() - t_start) * 1000, 2)

    summary = {
        "mode": args.mode,
        "provider": args.provider,
        "model": args.model,
        "conversation_id": conversation_id,
        "sentry_enabled": bool(os.getenv("SENTRY_DSN", "").strip()),
        "total_duration_ms": total_ms,
        "total_usage": total_usage,
        "verifier_result": verifier_res,
        "spans": [asdict(s) for s in local_spans],
    }

    traces_dir = Path(__file__).resolve().parent / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    out_file = traces_dir / f"{args.mode}_trace.json"
    out_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Sentry-Instrumented Whitebox Audit Agent")
    parser.add_argument("--mode", choices=["broken", "fixed"], default="fixed")
    parser.add_argument("--provider", choices=["live", "mock"], default="mock")
    parser.add_argument("--target-dir", default=str(Path(__file__).resolve().parent / "sample_contracts"))
    parser.add_argument("--base-url", default=os.getenv("LLM_BASE_URL", "http://127.0.0.1:8080/v1"))
    parser.add_argument("--api-key", default=os.getenv("LLM_API_KEY", ""))
    parser.add_argument("--model", default=os.getenv("LLM_MODEL", "qwen3.8-flash-next-iq3_s"))
    parser.add_argument("--conversation-id", default="")
    args = parser.parse_args()

    sentry_enabled = init_sentry(args.mode)
    result = run_audit(args)
    print(
        json.dumps(
            {
                "mode": result["mode"],
                "provider": result["provider"],
                "model": result["model"],
                "conversation_id": result["conversation_id"],
                "sentry_enabled": sentry_enabled,
                "total_duration_ms": result["total_duration_ms"],
                "total_usage": result["total_usage"],
                "span_count": len(result["spans"]),
                "verifier_ok": result["verifier_result"].get("ok", False),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
