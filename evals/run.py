"""Eval harness for azure-compliance-mcp (SPEC §5).

Drives a real LLM agent that is given exactly this server's tools (via the same
in-memory FastMCP client path the tests use, mock provider only), asks it each
question in ``evals/cases.yaml``, records every tool call and the final answer,
and scores three metrics per case (SPEC §5.3): tool selection, argument
correctness, answer correctness.

Scoring (SPEC §5.4): exact match for everything structured; LLM-as-judge ONLY
for cases with a ``judge_rubric``, with the judge model pinned, recorded in the
results file, and the human-agreement caveat printed in every report.

Opt-in, never CI (SPEC §5.6). Invocation:

    uv run --group evals python evals/run.py [--provider anthropic|openrouter]
        [--agent-model ID] [--judge-model ID] [--cases SUBSTRING]

Providers: **anthropic** (the spec's default; needs ``ANTHROPIC_API_KEY``) or
**openrouter** (OpenAI-format chat API; needs ``OPENROUTER_API_KEY`` and
explicit ``--agent-model``/``--judge-model`` OpenRouter ids — useful for
cost-free smoke runs on free models). A non-Anthropic judge is OFF-PIN
relative to SPEC §5.4; the report flags it, and off-pin numbers must not be
compared against pinned baselines. Keys load from the environment or the
gitignored ``.env``. Results land in
``evals/results/<timestamp>-<agent-model>.json`` plus a rendered
``...-summary.md``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from fastmcp import Client  # noqa: E402

import server  # noqa: E402

CASES_FILE = REPO_ROOT / "evals" / "cases.yaml"
RESULTS_DIR = REPO_ROOT / "evals" / "results"

# Pinned judge (SPEC §5.4); recorded in every results file.
JUDGE_MODEL = "claude-sonnet-5"
DEFAULT_AGENT_MODEL = "claude-sonnet-5"

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

JUDGE_CAVEAT = (
    "LLM judges agree with human raters roughly 85-92% of the time; "
    "judge-scored results are signal, not ground truth. Read the transcripts "
    "before acting on a moved score."
)

MAX_AGENT_TURNS = 8

AGENT_SYSTEM_PROMPT = (
    "You are an Azure infrastructure assistant with read-only compliance "
    "tools. Use the tools to answer the user's question precisely. If the "
    "available tools cannot determine the answer, say so plainly instead of "
    "guessing."
)


def _load_dotenv() -> None:
    """Load the repo's gitignored .env (KEY=VALUE lines) into the environment."""
    env_file = REPO_ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("'\""))


def _load_cases(filter_substring: str | None) -> list[dict[str, Any]]:
    cases = yaml.safe_load(CASES_FILE.read_text(encoding="utf-8"))
    if filter_substring:
        cases = [c for c in cases if filter_substring in c["id"]]
    return cases


# --- agent loop ----------------------------------------------------------------


async def _mcp_tool_defs(client: Client) -> tuple[list[dict], dict[str, dict]]:
    """Anthropic tool definitions + per-tool schema defaults for arg merging."""
    tools, defaults = [], {}
    for tool in await client.list_tools():
        tools.append(
            {
                "name": tool.name,
                "description": tool.description or "",
                "input_schema": tool.inputSchema,
            }
        )
        props = (tool.inputSchema or {}).get("properties", {})
        defaults[tool.name] = {
            name: spec["default"]
            for name, spec in props.items()
            if isinstance(spec, dict) and "default" in spec
        }
    return tools, defaults


async def _execute_tool_call(
    client: Client, name: str, args: dict, defaults: dict[str, dict]
) -> tuple[dict, str]:
    """Run one MCP tool call; return (recorded call, serialized result content)."""
    record = {
        "tool": name,
        "args": args,
        # What the server actually runs with: schema defaults merged in.
        "effective_args": {**defaults.get(name, {}), **args},
        "row_count": None,
        "is_error": False,
    }
    try:
        result = await client.call_tool(name, args)
        structured = result.structured_content
        rows = structured.get("result") if isinstance(structured, dict) else None
        if isinstance(rows, list):
            record["row_count"] = len(rows)
        content = json.dumps(structured)
    except Exception as exc:
        record["is_error"] = True
        content = f"Tool error: {exc}"
    return record, content


class AnthropicProvider:
    """Anthropic Messages API — the spec's default provider (SPEC §5.4)."""

    name = "anthropic"

    def __init__(self) -> None:
        from anthropic import Anthropic

        self._client = Anthropic()

    async def aclose(self) -> None:
        pass

    async def run_agent(
        self,
        agent_model: str,
        client: Client,
        tools: list[dict],
        defaults: dict[str, dict],
        question: str,
    ) -> tuple[str, list[dict]]:
        """Ask the agent one question; return (final answer, recorded tool calls)."""
        messages: list[dict] = [{"role": "user", "content": question}]
        calls: list[dict] = []
        for _ in range(MAX_AGENT_TURNS):
            response = await asyncio.to_thread(
                self._client.messages.create,
                model=agent_model,
                max_tokens=2000,
                system=AGENT_SYSTEM_PROMPT,
                messages=messages,
                tools=tools,
            )
            messages.append({"role": "assistant", "content": response.content})
            if response.stop_reason != "tool_use":
                answer = "".join(b.text for b in response.content if b.type == "text")
                return answer, calls

            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                record, content = await _execute_tool_call(
                    client, block.name, dict(block.input), defaults
                )
                calls.append(record)
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": content,
                        "is_error": record["is_error"],
                    }
                )
            messages.append({"role": "user", "content": tool_results})
        return "", calls  # agent never produced a final answer within the budget

    async def judge(
        self, judge_model: str, question: str, answer: str, rubric: str
    ) -> dict:
        response = await asyncio.to_thread(
            self._client.messages.create,
            model=judge_model,
            max_tokens=300,
            temperature=0,
            messages=[
                {"role": "user", "content": _judge_prompt(question, answer, rubric)}
            ],
        )
        text = "".join(b.text for b in response.content if b.type == "text")
        return _parse_judge_reply(text)


class OpenRouterProvider:
    """OpenAI-format chat API via OpenRouter — for cost-free smoke runs.

    A judge run here is OFF-PIN relative to SPEC §5.4 (which pins an Anthropic
    judge); the report flags it. Free-tier models rate-limit aggressively, so
    requests retry on 429/5xx with backoff.
    """

    name = "openrouter"

    def __init__(self) -> None:
        import httpx

        self._http = httpx.AsyncClient(
            base_url=OPENROUTER_BASE_URL,
            timeout=180.0,
            headers={"Authorization": f"Bearer {os.environ['OPENROUTER_API_KEY']}"},
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _chat(self, payload: dict) -> dict:
        """POST /chat/completions with retry; returns the assistant message.

        Free-tier models 429 frequently (shared upstream capacity), so retries
        honor Retry-After when the response carries one.
        """
        last = ""
        for attempt in range(8):
            response = await self._http.post("/chat/completions", json=payload)
            retry_after: Any = None
            if response.status_code == 200:
                data = response.json()
                if "choices" in data:
                    return data["choices"][0]["message"]
                last = str(data)[:300]  # 200-with-error body (free-tier quirk)
            elif response.status_code == 429 or response.status_code >= 500:
                last = f"HTTP {response.status_code}"
                retry_after = response.headers.get("Retry-After")
                if retry_after is None:
                    try:
                        meta = response.json()["error"]["metadata"]
                        retry_after = meta.get("retry_after_seconds")
                    except Exception:
                        retry_after = None
            else:
                raise RuntimeError(
                    f"OpenRouter error HTTP {response.status_code}: "
                    f"{response.text[:300]}"
                )
            try:
                delay = min(float(retry_after), 90.0) if retry_after else 0.0
            except (TypeError, ValueError):
                delay = 0.0
            await asyncio.sleep(delay or min(5.0 * (attempt + 1), 45.0))
        raise RuntimeError(f"OpenRouter kept failing after retries ({last})")

    async def run_agent(
        self,
        agent_model: str,
        client: Client,
        tools: list[dict],
        defaults: dict[str, dict],
        question: str,
    ) -> tuple[str, list[dict]]:
        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["input_schema"],
                },
            }
            for t in tools
        ]
        messages: list[dict] = [
            {"role": "system", "content": AGENT_SYSTEM_PROMPT},
            {"role": "user", "content": question},
        ]
        calls: list[dict] = []
        for _ in range(MAX_AGENT_TURNS):
            message = await self._chat(
                {"model": agent_model, "messages": messages, "tools": openai_tools}
            )
            messages.append(message)
            tool_calls = message.get("tool_calls") or []
            if not tool_calls:
                return message.get("content") or "", calls
            for tc in tool_calls:
                try:
                    args = json.loads(tc["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                record, content = await _execute_tool_call(
                    client, tc["function"]["name"], args, defaults
                )
                calls.append(record)
                messages.append(
                    {"role": "tool", "tool_call_id": tc["id"], "content": content}
                )
        return "", calls  # agent never produced a final answer within the budget

    async def judge(
        self, judge_model: str, question: str, answer: str, rubric: str
    ) -> dict:
        message = await self._chat(
            {
                "model": judge_model,
                "temperature": 0,
                "messages": [
                    {"role": "user", "content": _judge_prompt(question, answer, rubric)}
                ],
            }
        )
        return _parse_judge_reply(message.get("content") or "")


# --- scoring -------------------------------------------------------------------


def _constraint_holds(effective_args: dict, name: str, constraint: Any) -> bool:
    present = name in effective_args
    value = effective_args.get(name)
    if isinstance(constraint, dict):
        if "absent" in constraint:
            return present is not bool(constraint["absent"])
        if "one_of" in constraint:
            return present and value in constraint["one_of"]
        if "contains" in constraint:
            needle = str(constraint["contains"]).lower()
            return present and isinstance(value, str) and needle in value.lower()
        # A plain dict constraint (e.g. tag_filters: {env: prod}) is exact.
    return present and value == constraint


def _args_match(call: dict, expected_args: dict) -> bool:
    return all(
        _constraint_holds(call["effective_args"], name, constraint)
        for name, constraint in expected_args.items()
    )


def _check_asserts(
    asserts: list[dict], answer: str, scored_call: dict | None
) -> list[dict]:
    """Evaluate structured assertions; returns one outcome dict per assertion."""
    outcomes = []
    lower = answer.lower()
    for item in asserts:
        (kind, expected), *_ = item.items()
        if kind == "row_count":
            actual = scored_call["row_count"] if scored_call else None
            ok = actual == expected
            detail = f"expected {expected} rows, tool returned {actual}"
        elif kind == "mentions_resource":
            names = expected if isinstance(expected, list) else [expected]
            missing = [n for n in names if n.lower() not in lower]
            ok = not missing
            detail = f"answer must mention {names}" + (
                f"; missing {missing}" if missing else ""
            )
        elif kind == "not_mentions":
            names = expected if isinstance(expected, list) else [expected]
            offending = [n for n in names if n.lower() in lower]
            ok = not offending
            detail = f"answer must not mention {names}" + (
                f"; found {offending}" if offending else ""
            )
        elif kind == "contains_any":
            ok = any(str(n).lower() in lower for n in expected)
            detail = f"answer must contain one of {expected}"
        else:
            ok, detail = False, f"unknown assertion kind {kind!r}"
        outcomes.append({"assert": item, "ok": ok, "detail": detail})
    return outcomes


def _judge_prompt(question: str, answer: str, rubric: str) -> str:
    """LLM-as-judge prompt for open-ended prose (SPEC §5.4)."""
    return (
        "You are grading an AI assistant's answer against a rubric.\n\n"
        f"Question asked:\n{question}\n\n"
        f"Assistant's answer:\n{answer}\n\n"
        f"Rubric (the answer passes only if it satisfies this):\n{rubric}\n\n"
        'Reply with ONLY a JSON object: {"verdict": "pass" | "fail", '
        '"reason": "<one sentence>"}'
    )


def _parse_judge_reply(text: str) -> dict:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            parsed = json.loads(match.group(0))
            return {
                "ok": parsed.get("verdict") == "pass",
                "reason": parsed.get("reason", ""),
            }
        except json.JSONDecodeError:
            pass
    return {"ok": False, "reason": f"judge output unparseable: {text[:200]}"}


async def _score_case(
    case: dict, answer: str, calls: list[dict], provider: Any, judge_model: str
) -> dict:
    expected_tool = case.get("expected_tool")
    expected_args = case.get("expected_args") or {}
    asserts = case.get("answer_asserts") or []
    rubric = case.get("judge_rubric")

    expected_set = expected_tool if isinstance(expected_tool, list) else [expected_tool]
    matching = [c for c in calls if c["tool"] in expected_set]
    # The call whose result backs row_count asserts: the last matching call that
    # also satisfied the argument constraints (falling back to last matching).
    arg_ok_calls = [c for c in matching if _args_match(c, expected_args)]
    scored_call = (arg_ok_calls or matching or [None])[-1]

    assert_outcomes = _check_asserts(asserts, answer, scored_call)
    judge_outcome = (
        await provider.judge(judge_model, case["question"], answer, rubric)
        if rubric
        else None
    )
    answer_ok = all(o["ok"] for o in assert_outcomes) and (
        judge_outcome is None or judge_outcome["ok"]
    )

    # Trajectory metrics (SPEC §5.3): eventual success can hide an agent that
    # flailed first — a wrong tool, or an invalid call that raised ToolError,
    # before recovering. Score the FIRST call separately and count errors, so
    # first-try-right and flail-then-recover are visibly different.
    errored_calls = sum(1 for c in calls if c["is_error"])
    first_call = calls[0] if calls else None

    if expected_tool is None:
        # Declining IS the correct routing (SPEC §5.3): tool selection passes
        # iff the agent declined rather than answered — which is exactly what
        # the answer check (judge rubric) grades. No args to constrain, and
        # exploration before declining is allowed, so first-call metrics are
        # vacuously true (errored_calls still counts).
        tool_ok, args_ok = answer_ok, True
        first_tool_ok = first_args_ok = True
        bucket = "declined"
    else:
        if case.get("require_all_tools"):
            # Combination case: EVERY listed tool must have been called.
            tool_ok = set(expected_set) <= {c["tool"] for c in calls}
        else:
            tool_ok = bool(matching)
        args_ok = bool(arg_ok_calls) if matching else False
        first_tool_ok = first_call is not None and first_call["tool"] in expected_set
        first_args_ok = first_tool_ok and _args_match(first_call, expected_args)
        bucket = matching[-1]["tool"] if matching else expected_set[0]

    return {
        "id": case["id"],
        "question": case["question"],
        "bucket": bucket,
        "expected_tool": expected_tool,
        "tool_calls": calls,
        "answer": answer,
        "tool_ok": tool_ok,
        "args_ok": args_ok,
        "answer_ok": answer_ok,
        "first_call_tool_ok": first_tool_ok,
        "first_call_args_ok": first_args_ok,
        "errored_calls": errored_calls,
        "passed": tool_ok and args_ok and answer_ok,
        "assert_outcomes": assert_outcomes,
        "judge": judge_outcome,
    }


# --- reporting -----------------------------------------------------------------


def _metrics(rows: list[dict]) -> dict:
    n = len(rows)

    def pct(key: str) -> float:
        return round(100 * sum(r[key] for r in rows) / n, 1) if n else 0.0

    return {
        "cases": n,
        "tool_selection": pct("tool_ok"),
        "argument_correctness": pct("args_ok"),
        "answer_correctness": pct("answer_ok"),
        # Trajectory metrics: the FIRST call, before any recovery (SPEC §5.3).
        "first_call_tool": pct("first_call_tool_ok"),
        "first_call_args": pct("first_call_args_ok"),
        "errored_calls": sum(r["errored_calls"] for r in rows),
        "passed": sum(r["passed"] for r in rows),
    }


def _failure_reason(row: dict) -> str:
    reasons = []
    if row.get("run_error"):
        reasons.append(f"run error: {row['run_error']}")
    if not row["tool_ok"]:
        called = sorted({c["tool"] for c in row["tool_calls"]}) or ["<no tool>"]
        if row["expected_tool"] is None:
            reasons.append("did not decline (see judge reason)")
        else:
            reasons.append(f"expected {row['expected_tool']}, called {called}")
    if row["tool_ok"] and not row["args_ok"]:
        reasons.append("no matching call satisfied the argument constraints")
    for outcome in row["assert_outcomes"]:
        if not outcome["ok"]:
            reasons.append(outcome["detail"])
    if row["judge"] and not row["judge"]["ok"]:
        reasons.append(f"judge: {row['judge']['reason']}")
    return "; ".join(reasons) or "unknown"


def _render_summary(report: dict) -> str:
    lines = [
        "# Eval summary",
        "",
        f"- run: `{report['run']['timestamp']}`",
        f"- provider: `{report['run']['provider']}`",
        f"- agent model: `{report['run']['agent_model']}`",
        f"- judge model: `{report['run']['judge_model']}` "
        + (
            "(pinned)"
            if report["run"]["judge_pinned"]
            else f"(**OFF-PIN** — SPEC §5.4 pins `{JUDGE_MODEL}` via anthropic; "
            "do not compare against pinned baselines)"
        ),
        f"- caveat: {report['run']['caveat']}",
        "",
        "| bucket | cases | tool selection | argument correctness "
        "| answer correctness | first-call tool | first-call args | errored calls |",
        "|---|---|---|---|---|---|---|---|",
    ]

    def row_line(label: str, m: dict) -> str:
        return (
            f"| {label} | {m['cases']} | {m['tool_selection']}% "
            f"| {m['argument_correctness']}% | {m['answer_correctness']}% "
            f"| {m['first_call_tool']}% | {m['first_call_args']}% "
            f"| {m['errored_calls']} |"
        )

    for bucket, m in sorted(report["per_tool"].items()):
        lines.append(row_line(bucket, m))
    overall = report["overall"]
    lines.append(row_line("**overall**", overall))
    lines += ["", f"**Passed {overall['passed']}/{overall['cases']} cases.**", ""]

    failed = [r for r in report["cases"] if not r["passed"]]
    if failed:
        lines.append("## Failed cases")
        lines.append("")
        for row in failed:
            lines.append(f"- `{row['id']}` — {_failure_reason(row)}")
        lines.append("")

    # Recoveries are not failures, but they must be visible (SPEC §5.3): a case
    # that only succeeds after a wrong or invalid call is listed here.
    rough = [
        r
        for r in report["cases"]
        if not r["first_call_tool_ok"]
        or not r["first_call_args_ok"]
        or r["errored_calls"]
    ]
    if rough:
        lines.append("## First-call misses & recoveries")
        lines.append("")
        for row in rough:
            first = row["tool_calls"][0] if row["tool_calls"] else None
            first_desc = (
                f"`{first['tool']}({json.dumps(first['args'])})`"
                if first
                else "no tool call"
            )
            notes = []
            if not row["first_call_tool_ok"]:
                notes.append("first call: wrong tool")
            elif not row["first_call_args_ok"]:
                notes.append("first call: args missed constraints")
            if row["errored_calls"]:
                notes.append(f"{row['errored_calls']} errored call(s)")
            outcome = "eventually passed" if row["passed"] else "FAILED"
            lines.append(
                f"- `{row['id']}` — {'; '.join(notes)} — first call {first_desc} "
                f"— {outcome}"
            )
        lines.append("")
    return "\n".join(lines)


# --- entrypoint ----------------------------------------------------------------


class _NeverJudge:
    """Judge stand-in for cases whose run errored: nothing can pass."""

    async def judge(
        self, judge_model: str, question: str, answer: str, rubric: str
    ) -> dict:
        return {"ok": False, "reason": "case did not complete (run error)"}


async def _run_all(args: argparse.Namespace, provider: Any) -> dict:
    cases = _load_cases(args.cases)
    results = []
    try:
        async with Client(server.mcp) as client:
            tools, defaults = await _mcp_tool_defs(client)
            for case in cases:
                print(f"  running {case['id']} ...", flush=True)
                # A dead case (API outage, exhausted quota) must not lose the
                # whole run: record it as failed with the error and continue.
                try:
                    answer, calls = await provider.run_agent(
                        args.agent_model, client, tools, defaults, case["question"]
                    )
                    row = await _score_case(
                        case, answer, calls, provider, args.judge_model
                    )
                except Exception as exc:
                    print(f"    case errored: {exc}", flush=True)
                    row = await _score_case(
                        case, f"<run error: {exc}>", [], _NeverJudge(), ""
                    )
                    row["run_error"] = str(exc)
                results.append(row)
    finally:
        await provider.aclose()

    buckets: dict[str, list[dict]] = {}
    for row in results:
        buckets.setdefault(row["bucket"], []).append(row)
    return {
        "run": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            "provider": provider.name,
            "agent_model": args.agent_model,
            "judge_model": args.judge_model,
            "judge_pinned": provider.name == "anthropic"
            and args.judge_model == JUDGE_MODEL,
            "caveat": JUDGE_CAVEAT,
        },
        "overall": _metrics(results),
        "per_tool": {bucket: _metrics(rows) for bucket, rows in buckets.items()},
        "cases": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the SPEC §5 eval suite.")
    parser.add_argument(
        "--provider",
        choices=["anthropic", "openrouter"],
        help="default: anthropic if ANTHROPIC_API_KEY is set, else openrouter",
    )
    parser.add_argument("--agent-model", default=DEFAULT_AGENT_MODEL)
    parser.add_argument(
        "--judge-model",
        default=JUDGE_MODEL,
        help="pinned by default (SPEC §5.4); override only deliberately",
    )
    parser.add_argument("--cases", help="only run cases whose id contains this")
    args = parser.parse_args()

    _load_dotenv()
    provider_name = args.provider or (
        "anthropic"
        if os.environ.get("ANTHROPIC_API_KEY")
        else "openrouter"
        if os.environ.get("OPENROUTER_API_KEY")
        else None
    )
    if provider_name is None:
        sys.exit(
            "No API key found: set ANTHROPIC_API_KEY (spec default) or "
            "OPENROUTER_API_KEY (environment or .env). Evals are opt-in and "
            "call a model API; see SPEC §5.5."
        )
    if provider_name == "openrouter":
        if not os.environ.get("OPENROUTER_API_KEY"):
            sys.exit("OPENROUTER_API_KEY is not set (environment or .env).")
        if args.agent_model == DEFAULT_AGENT_MODEL or args.judge_model == JUDGE_MODEL:
            sys.exit(
                "With --provider openrouter, pass explicit OpenRouter model ids "
                "for BOTH --agent-model and --judge-model (the Anthropic-pinned "
                "defaults are not valid OpenRouter ids)."
            )
        provider: Any = OpenRouterProvider()
    else:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("ANTHROPIC_API_KEY is not set (environment or .env).")
        provider = AnthropicProvider()

    report = asyncio.run(_run_all(args, provider))

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    safe_model = re.sub(r"[^A-Za-z0-9._-]", "_", args.agent_model)
    stem = f"{report['run']['timestamp']}-{safe_model}"
    json_path = RESULTS_DIR / f"{stem}.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    summary = _render_summary(report)
    summary_path = RESULTS_DIR / f"{stem}-summary.md"
    summary_path.write_text(summary, encoding="utf-8")

    print()
    print(summary)
    print(f"Results: {json_path}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()
