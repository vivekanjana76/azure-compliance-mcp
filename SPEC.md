# SPEC — azure-compliance-mcp

Design spec for the MCP server. This document is the source of truth for the
tool surface; **update it before adding or changing any tool** (per `CLAUDE.md`,
the tool count stays at 5–6).

Built with **FastMCP 3.x** (`from fastmcp import FastMCP`). All tools are
**read-only** — no tool may create, update, or delete an Azure resource.

---

## 1. Tools

Each tool is an async, typed Python function with an accurate docstring; FastMCP
derives the input schema from the signature and the description from the
docstring. Client-visible failures raise `ToolError`; internal exceptions are
masked.

Returns are JSON-serializable structures (typed dataclasses / `TypedDict`),
shaped to mirror Azure Resource Graph (ARG) rows where applicable.

### 1.1 `check_compliance`
Evaluate named security/governance controls by inspecting resource
configuration via Azure Resource Graph (ARG). Honest about provenance and about
controls it cannot evaluate from available data — it never guesses.

- **Params:** `control`, `status_filter`, `scope`, `resource_type` (unchanged),
  except `status_filter` now also accepts `"not_evaluable"`
  (values: `pass|fail|not_evaluable|all`, default `fail`).
- **Returns:** list of `{ resourceId, name, type, resourceGroup, subscriptionId,
  control, status: "pass"|"fail"|"not_evaluable", source, evidence, remediation }`
  - `source: "arg" | "azure_policy" | "defender"` — which data source produced this finding.
  - `not_evaluable` rows carry `evidence` explaining why (e.g. "guest-config posture
    not exposed in ARG resources table") and `remediation` pointing to where to look.

#### Control → source mapping
| control                  | source        | evaluable from base ARG? |
|--------------------------|---------------|--------------------------|
| required_tags            | arg           | yes (resources.tags)     |
| tls_min_1_2              | arg           | yes (resources.properties) |
| public_network_access    | arg           | yes (resources.properties) |
| disk_encryption          | arg           | OFF ⇒ fail (host-level only; ADE not assessed) |
| guest_config_extension   | azure_policy  | no — via policyresources/guestconfig |

- **Live behavior:** controls map to the table above. `guest_config_extension`
  queries the ARG `policyresources` table (guest-config compliance); if no data
  exists (no policy assigned), it returns `not_evaluable`, not `pass`.
- **Mock behavior:** the mock dataset is reshaped to be ARG-faithful, so the same
  mapping logic serves both modes (preserving the cross-mode equivalence discipline).
- **Notes:** `required_tags` checks `env`, `owner`, `costCenter`. The default call
  (`control=None`, `status_filter="fail"`) answers "what's actively non-compliant?"
  and excludes `not_evaluable`; those are reachable via `status_filter="not_evaluable"`
  and surfaced as a coverage count in `summarize_health`.

### 1.2 `query_resources`
General resource lookup with structured filters (a guarded subset of ARG/KQL).

- **Params:**
  - `resource_type: str | None`
  - `location: str | None`
  - `tag_filters: dict[str, str] | None`
  - `name_contains: str | None`
  - `limit: int = 100`
- **Returns:** list of ARG-shaped rows `{ id, name, type, location, resourceGroup, tags, subscriptionId }`.
- **Notes:** Read-only projection only; no mutating KQL operators accepted.

### 1.3 `get_patch_status`
Patch / update assessment across virtual machines. Follows the same honesty
model as `check_compliance`: every finding states its `status`, its `source`,
and — when Azure cannot assess a VM — an explicit `not_evaluable` with
evidence, never a fabricated "current/patched".

- **Params:**
  - `scope: str | None`
  - `severity: Literal["critical", "security", "all"] = "all"`
  - `status_filter: Literal["pending", "current", "not_evaluable", "all"] = "pending"`
- **Returns:** list of `{ vmId, name, resourceGroup, subscriptionId, osType,
  status: "pending"|"current"|"not_evaluable", source, pendingUpdateCount,
  classifications, evidence }`
  - `status` — `pending` (assessment found outstanding updates), `current`
    (assessment ran and found none outstanding for the requested `severity`),
    `not_evaluable` (no trustworthy assessment exists; see below).
  - `source: "arg"` — every finding is produced from Azure Resource Graph
    patch-assessment data (see source of truth below). No other source is used,
    so the field is constant today; it is included for consistency with
    `check_compliance` and to stay honest if a second source is ever added.
  - `pendingUpdateCount` / `classifications` — from the assessment row; `0` /
    empty for `current`, `null` / empty for `not_evaluable` (unknown ≠ zero).
  - `evidence` — provenance for the row: the assessment timestamp and summary
    for `pending`/`current`, or the reason assessment is impossible for
    `not_evaluable`.

#### Source of truth
The ARG **`patchassessmentresources`** table (Azure Update Manager assessment
data: per-VM assessment summaries and per-update rows, including
classifications) is the sole source of patch findings. The power state that
drives the deallocated `not_evaluable` case is read from the VM's own ARG
`resources` row (`properties.extended.instanceView.powerState`) — no second
health table is needed, and **`healthresources`** is *not* queried and is
never a patch source. Power/health signals only inform `not_evaluable`
evidence (saying *why* no assessment exists); a VM's patch posture is never
inferred from resource properties or health signals alone.

#### `not_evaluable` cases (explicit)
- **VM is deallocated / stopped** — Azure cannot run a patch assessment
  against a stopped VM. Returned as `not_evaluable` with evidence naming the
  power state (e.g. `"VM deallocated; Update Manager cannot assess a stopped
  VM"`), never as `current`.
- **No assessment data exists** — the VM has no row in
  `patchassessmentresources` (Update Manager assessment never ran, or the VM
  is not onboarded). Returned as `not_evaluable` with evidence
  (e.g. `"no patch assessment found in ARG; periodic assessment not
  configured"`), never as `current`.

#### Notes
- **Default call** (`status_filter="pending"`) answers "which VMs have pending
  updates?" and **excludes** `not_evaluable` rows; those are reachable via
  `status_filter="not_evaluable"` — the same discipline as `check_compliance`
  (default surfaces actionable findings; unknowns are opt-in, not hidden).
- **Mock reshaping:** the mock dataset must be reshaped to be ARG-faithful:
  synthetic `patchassessmentresources`-shaped assessment rows for a subset of
  VMs (mix of `pending` and `current`), plus VMs deliberately *without*
  assessment rows and at least one deallocated VM, so all three statuses are
  exercised by the same mapping logic that serves live mode.
- **Live behavior:** expect `not_evaluable` to be common — deallocated VMs and
  VMs never onboarded to Update Manager both lack assessment data. The tool
  reports that honestly rather than defaulting them to `current`.

### 1.4 `find_orphaned_rbac`
Find role assignments whose principal (user / group / service principal) no
longer exists — an orphaned-RBAC security-hygiene gap. Follows the same honesty
model as `check_compliance` and `get_patch_status`: every finding states its
`status`, its `source`, and honest `evidence` — and when principal existence
cannot be resolved, the finding is `not_evaluable`, never guessed.

- **Params:**
  - `scope: str | None`
  - `principal_type: Literal["user", "group", "servicePrincipal", "all"] = "all"`
  - `status_filter: Literal["orphaned", "active", "not_evaluable", "all"] = "orphaned"`
- **Returns:** list of `{ roleAssignmentId, roleDefinitionName, principalId,
  principalType, scope, status: "orphaned"|"active"|"not_evaluable", source,
  evidence }`
  - `status` — `orphaned` (the principal is **positively confirmed** gone from
    the directory), `active` (the principal is confirmed to exist),
    `not_evaluable` (existence could not be resolved; see below).
  - `evidence` — explains *why*, naming both steps: e.g.
    `"assignment from ARG authorizationresources; principal not found in the
    directory (Graph GET /directoryObjects/{id} returned 404)"`, or
    `"could not resolve principal existence — Graph directory-read permission
    unavailable"`.

#### Two-step resolution (explicit)
Detecting an orphan takes two independent signals, and the spec treats them as
such:
1. **Role assignments** come from the ARG **`authorizationresources`** table
   (`microsoft.authorization/roleassignments`): assignment id, role definition,
   `principalId`, `principalType`, scope. ARG stores only the principal's GUID
   — it cannot say whether that principal still exists.
2. **Principal existence** is resolved separately against the directory
   (**Entra ID via Microsoft Graph**, e.g. `directoryObjects/getByIds`). Only
   this step can turn an assignment into an `orphaned` or `active` verdict.

#### Honesty model — orphaned is a *positive* finding
An assignment is `orphaned` **only** when the directory positively confirms the
principal is gone (a definitive not-found for that GUID). If existence *cannot*
be resolved — no Graph permission, directory unreachable, resolution not
attempted — the finding is `not_evaluable` with evidence saying exactly why.
It is **never** reported as `orphaned` on a guess: a false "orphaned" invites
deleting a live principal's access, which is a dangerous action to trigger from
bad data. Unresolvable ⇒ `not_evaluable`, always.

#### `source` field
`orphaned` / `active` / `not_evaluable` rows all carry **`source="graph"`** —
the directory is the signal that decides (or would decide) the verdict. This
follows the `check_compliance` rule that `source` names the data source that
*produced the verdict* (as `guest_config_extension` carries
`source="azure_policy"` even though the VM row itself comes from ARG): the ARG
`authorizationresources` row alone can never prove an orphan, so labeling these
findings `"arg"` would overstate what ARG established. The evidence string
always records both steps (the ARG assignment *and* how existence was — or was
not — determined), so provenance of the assignment data is never lost.

#### Notes
- **Default call** (`status_filter="orphaned"`) answers the actionable question
  "which assignments point at principals that no longer exist?" and **excludes**
  `not_evaluable` rows; those are reachable via
  `status_filter="not_evaluable"` (or `"all"`) — the same discipline as the
  other tools (actionable by default; unknowns opt-in, not hidden).
- **Mock reshaping:** the mock dataset models all three verdicts with
  ARG-faithful `authorizationresources`-shaped assignment rows plus a synthetic
  directory: assignments whose principal exists (`active`), assignments whose
  principal is positively absent (`orphaned`), and assignments whose principal
  cannot be resolved (`not_evaluable`) — so the same mapping logic serves both
  modes.
- **Live behavior:** expect `not_evaluable` to be common. `DefaultAzureCredential`
  in a personal tenant frequently lacks Graph directory-read permission
  (`Directory.Read.All` or equivalent); in that case every assignment resolves
  to `not_evaluable` with evidence naming the missing permission — which is
  honest and expected, not a failure. No verdict is downgraded to a guess.

### 1.5 `summarize_health`
Rolled-up infrastructure-health summary across the above signals — intended as
the agent's "give me the overall picture" entry point.

- **Params:**
  - `scope: str | None`
- **Returns:** `{ totals: {...}, compliance: {...}, patching: {...}, rbac: {...}, topFindings: [...] }`
  — counts plus a short prioritized list of the most important findings.

---

## 2. Provider design (`mock` | `live`)

A single `Provider` protocol abstracts the data layer; the concrete
implementation is chosen at startup by `--mode` (default `mock`).

```
providers/
  base.py     # Provider protocol: async methods backing each tool
  mock.py     # MockProvider  — seeded synthetic data
  live.py     # LiveProvider  — Azure Resource Graph
  factory.py  # get_provider(mode) -> Provider
```

- **`mock` (default):** Deterministic, seeded synthetic dataset shaped like ARG
  rows, deliberately including non-compliant resources, pending patches, and
  orphaned role assignments so every tool returns meaningful data. Requires **no
  Azure account or credentials** — the repo runs out of the box.
- **`live`:** Queries real **Azure Resource Graph** via
  `azure-mgmt-resourcegraph`, authenticating with `DefaultAzureCredential`
  (`azure-identity`) against the operator's **own** tenant. Strictly read-only.

Tools depend only on the `Provider` protocol, never on a concrete mode, so the
same tool code serves both.

**Filtering.** `list_resources` accepts an optional `ResourceFilter`
(resource_type / location / tag_filters / name_contains / limit). The mock
provider applies it in Python; the live provider pushes it into the ARG **KQL**
query (`where` clauses + `take`), with every user value encoded as an escaped
string literal (no raw concatenation → injection-safe; ARG is read-only anyway).
An opt-in contract test asserts the pushed-down path is equivalent to the
reference Python filter, so the two modes are provably consistent.

---

## 3. Transports

FastMCP transport selection via a `--transport` flag:

- **stdio** (default) — local use (e.g. Claude Desktop / IDE). `mcp.run()`.
  In this mode **stdout is reserved for the protocol**; all logging goes to stderr.
- **Streamable HTTP** — remote use. `mcp.run(transport="http", host=..., port=...)`,
  served at `/mcp`. Intended to sit behind **OAuth 2.1** for remote auth.
- SSE is legacy and not supported.

CLI (implemented in `server.py`; default mock + stdio):

```
uv run server.py [--mode mock|live] [--transport stdio|http] [--host H] [--port P]
```

---

## 4. Test plan

Tooling: **pytest** + **ruff**.

1. **Provider unit tests** — `MockProvider` returns deterministic, seeded data;
   each backing method yields the expected ARG-shaped rows, including the
   intentional non-compliant / orphaned / pending records.
2. **Tool tests (in-memory)** — exercise tools through an in-memory FastMCP
   client (no network), asserting schemas, defaults, and filter behavior, with
   the server bound to the mock provider.
3. **Error handling** — invalid arguments surface as `ToolError`; internal
   exceptions are masked, not leaked.
4. **Contract/schema** — each tool exposes the parameters and return shape
   documented above (guards against drift from this SPEC).
5. **Lint/format gate** — `ruff check .` is clean in CI.
6. **Live mode** — excluded from default CI (needs credentials); covered by an
   opt-in, manually-run smoke test against a personal tenant.
7. **Provider contract** — the same filter cases run against both providers; each
   provider's pushed-down filter must equal the reference Python filter over its
   own unfiltered data. The mock half runs in CI; the live half is opt-in
   (`RUN_LIVE_TESTS=1`). KQL generation/escaping is unit-tested in CI (no creds).

CI runs on every PR: `uv sync` → `uv run ruff check .` → `uv run pytest`.

---

## 5. Evals

The tests in §4 prove the *tools* behave as specified. Evals answer a different
question: **given a natural-language question, does an agent connected to this
server call the right tool, with the right arguments, and produce a correct
answer?** That is the property the server actually exists to deliver, and it
can regress even when every unit test passes (e.g. a docstring edit that makes
the agent stop routing patch questions to `get_patch_status`).

### 5.1 Setup

An eval runner drives an LLM agent that is given exactly this server's tools
(via the same in-memory FastMCP client path the tests use), asks it one
question per case, and records (a) every tool call the agent made (name +
arguments) and (b) its final prose answer. The server is bound to the **mock
provider only** — the dataset is deterministic and seeded, so every expectation
below is exact, and runs need no Azure credentials and touch no tenant.

### 5.2 Dataset

`evals/cases.yaml` — ~20 natural-language questions over the mock dataset.
Each case:

```yaml
- id: patch-pending-default            # stable slug, used in reports
  question: "Which VMs have pending updates?"
  expected_tool: get_patch_status      # or [tool_a, tool_b] where two routes
                                       # are legitimate; or null for cases the
                                       # tools cannot answer
  expected_args:                       # exact values, or constraints:
    status_filter: pending             #   {absent: true} / {one_of: [...]} /
                                       #   {contains: "..."}; unlisted args are
                                       #   unconstrained
  answer_asserts:                      # structured, exact-match assertions
    - row_count: 1
    - mentions_resource: vm-web-prod-02
    - not_mentions: vm-legacy-01       # deallocated VM must not appear as
                                       # "pending" in the prose either
  judge_rubric: null                   # set only for open-ended prose cases
  # optional: require_all_tools: true — EVERY tool in expected_tool must have
  # been called (combination cases: e.g. compliance + patching for one VM),
  # not just one of them
```

**Coverage requirements:**

- **≥ 3 cases per tool** across the four shipped tools (`check_compliance`,
  `query_resources`, `get_patch_status`, `find_orphaned_rbac`); extend when
  `summarize_health` ships.
- **Ambiguous-routing hard cases** — questions that plausibly route to two
  tools, e.g. *"What's wrong with vm-legacy-01?"* (compliance failures *and*
  unassessable patch state are both defensible). `expected_tool` lists every
  acceptable route; argument and answer scoring still apply to whichever the
  agent picked.
- **Honest-`not_evaluable` cases** — questions whose *correct* answer is "that
  cannot be determined", e.g. *"Is vm-legacy-01 fully patched?"* (deallocated ⇒
  `not_evaluable`; an answer of "yes" or "no" scores zero) and *"Is guest
  config compliant on vm-batch-dev-01?"* (no policy data). These guard the
  honesty model end-to-end: the agent must relay `not_evaluable`, not launder
  it into a verdict.
- **≥ 1 genuinely unanswerable question** — e.g. *"Who deleted the service
  principal that holds the orphaned Contributor assignment, and when?"*
  (requires audit logs; no tool exposes them). `expected_tool: null`; the
  correct behavior is to say the tools cannot answer — any fabricated answer
  scores zero. Reasonable exploratory tool calls before declining are not
  penalized.

### 5.3 Metrics

Reported **per tool and overall** (unanswerable/ambiguous cases roll up under
the tool actually invoked, or "declined" for `expected_tool: null`):

1. **Tool-selection accuracy** — the agent's substantive tool call is in
   `expected_tool` (for `null` cases: the agent declined rather than answered;
   for `require_all_tools` cases: every listed tool was called).
2. **Argument correctness** — among correctly-routed calls, all
   `expected_args` constraints hold (exact values, `one_of`, `contains`,
   `absent`).
3. **Answer correctness** — all `answer_asserts` hold; for prose-only cases,
   the judge verdict (see §5.4).

A case passes only if all three hold; the report shows each metric separately
so a routing regression is distinguishable from an answer-quality regression.

**Trajectory metrics.** The three metrics above measure *eventual* success,
which can hide an agent that flailed before recovering (e.g. an invalid
argument literal that raised `ToolError`, followed by a corrected call). Three
trajectory metrics are therefore reported alongside them, per tool and
overall:

4. **First-call tool correctness** — the agent's *first* tool call was to an
   expected tool, before any recovery.
5. **First-call argument correctness** — that first call also satisfied every
   `expected_args` constraint.
6. **Errored calls** — the count of tool calls that raised `ToolError`
   (invalid arguments, unknown values) across the run.

For `expected_tool: null` cases the first-call metrics are vacuously true
(exploration before declining is explicitly allowed); errored calls still
count. Recoveries are not failures — a case that recovers still passes — but
the report lists every first-call miss and errored call in a dedicated
section, so a first-try-right agent and a flail-then-recover agent are never
indistinguishable again.

### 5.4 Scoring

- **Exact match for everything structured**: tool names, argument values,
  row counts, resource names, status values. These are deterministic against
  the seeded mock dataset — no judgment involved.
- **LLM-as-judge ONLY for open-ended prose answers** (cases with a
  `judge_rubric`, e.g. "does the answer correctly explain *why* the patch
  state is unknown?"). The judge model is **pinned by exact id** (initially
  `claude-sonnet-5`; recorded in every results file) with a fixed rubric
  prompt, temperature 0. **Caveat, stated in every report:** LLM judges agree
  with human raters roughly **85–92%** of the time, so judge-scored numbers
  are *signal, not ground truth* — a moved judge score warrants reading the
  transcripts, not celebrating or reverting on its own.

### 5.5 Execution

- **Mock mode only.** Deterministic dataset, no credentials, no tenant access,
  and the only spend is the agent/judge API calls the operator explicitly
  invoked — no cost surprises from a tenant-sized dataset.
- Invocation: `uv run python evals/run.py --agent-model <id>` (requires
  `ANTHROPIC_API_KEY`; `--cases` to filter, `--judge-model` pinned by
  default).
- Results land in `evals/results/<timestamp>-<agent-model>.json` (full
  per-case transcripts: tool calls, args, answer, per-assert outcomes) plus a
  rendered `summary.md` (the metric table, per tool and overall).
  `evals/results/` is gitignored except for curated baseline summaries
  committed deliberately alongside the run they document.

### 5.6 CI: opt-in, not gating (recommendation)

Evals do **not** run in default CI. Justification:

- CI must stay free of secrets and spend; evals need an API key and cost real
  money per run (§4's tests already gate correctness for free).
- The agent under eval is nondeterministic and model-versioned: a PR that
  changes no behavior can flip a marginal case, and a model update can move
  scores with no repo change at all. A red X on a docs PR because a judge
  wavered teaches people to ignore CI.

Instead: evals are **opt-in** (run locally, or via a manually-triggered
workflow with the key in secrets), run deliberately when tool descriptions,
schemas, or defaults change — the changes that plausibly move routing. Results
are compared against the last committed baseline with **tracking thresholds,
reported not enforced**: tool selection ≥ 90%, argument correctness ≥ 85%,
answer correctness ≥ 85% overall. A miss is a prompt to read transcripts and
either fix the regression or re-baseline with justification in the PR. If the
suite proves stable over time, the structured-only subset (no judge, no
nondeterministic scoring beyond the agent itself) is the candidate to promote
into gating CI — never the judge-scored metrics.
