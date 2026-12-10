# Candidate release: guided setup and dashboard control

Status: proposal for separate evaluation. Most of M0.1 and M0.2 is implemented
as a fix: the database, token hashes and secrets live outside the project, and
configuration and validator scripts are pinned. M0.3 is implemented with Docker
containers, with network limits enforced by an allow-list proxy. Not yet done:
moving logs and evidence copies out of the project, pinning the bridge files,
two-person approval for changes that widen agent permissions, and isolating
deployment commands. Nothing else here is implemented.

**Security is the first priority.** Where security and convenience conflict,
this proposal chooses security and lists the cost. Every part below is
designed against the threat model in section 1, and the first milestone (M0)
fixes exposures that exist today, before anything new is added.

## Summary

| Part | What | Depends on |
|---|---|---|
| **M0. Security baseline** | Keep the agent away from the orchestrator's state, tokens, configuration and validators. Run agents isolated. Pin configuration. | Nothing; recommended even if A–C are rejected |
| **A. Guided setup** | `sdlc setup <step>` commands, in Python, from a bare machine to a running dashboard, secure by default | M0 |
| **B. Decisions view** | Approval state of every stage, checkpoint and approval-required task in one place, with inline decisions bound to what the reviewer saw | M0 |
| **C. Start from the dashboard** | Release the next stage and queue its tasks for a separate, isolated runner. The web server never runs anything. | M0, A |

## 1. Threat model

### What is protected

| Asset | Why it matters |
|---|---|
| Approval decisions and stage gates | They are the human control over what gets built and shipped |
| Orchestrator state (`state.db`), the audit chain | They are the record of what was decided and verified |
| API tokens | They grant the right to approve, release and deploy |
| Configuration: `agent.toml`, `quality.toml`, `registry.toml`, `environments.toml`, `notifications.toml`, and validator scripts | They decide what agents may do and what counts as passing |
| Agent and deployment credentials | API keys, `SDLC_<ENV>_*` secrets |
| The source code and the machine it runs on | Agents execute code there |

### Who might attack, and how

| Threat | Example |
|---|---|
| **The coding agent itself**, through a mistake or prompt injection in requirements, documents or dependencies | Edits `quality.toml` so a failing check passes; writes `state.db` to approve its own task; adds a token hash to `api-tokens.json`; sends secrets to the network |
| **A token holder acting beyond their role** | An operator tries to approve, or to start work in production stages |
| **A stolen or leaked token** | Used from another machine to approve or start runs |
| **Another website open in the reviewer's browser** | Tries to post to the local dashboard |
| **Another local user or process** | Talks to a `--no-auth` dashboard on loopback |
| **A reviewer approving something other than what they saw** | Documents change between loading the page and clicking Approve |

### Where today's system stands

| Control | Today | Gap |
|---|---|---|
| Token storage | Only SHA-256 hashes stored; shown once | Tokens never expire |
| Cross-site requests | Writes must be `application/json` and carry a bearer header (no cookies); `Host` checked on loopback | None found |
| Actor identity | Taken from the token, not the request body | None found |
| Audit | Hash-chained log, `sdlc audit-verify` | Not checked automatically |
| Secrets | `SDLC_<ENV>_*` stripped from agent, validator and check environments | None found |
| Deployments | Refused if the artifact or configuration changed after approval | None found |
| **Agent's reach** | **The agent works in the project folder, where `state.db`, `api-tokens.json`, configuration and validator scripts also live, all writable by it.** | **An agent can grant itself a token, approve its own work, weaken its validators or change its own permissions. This is the most serious exposure.** |
| **Agent isolation** | None: the agent runs as the user, with the user's files and network | A prompt-injected agent can read anything the user can and send it anywhere |
| **Agent permissions** | Passed through an environment variable outside the project; not checked | Permissive settings (for example, bypassing permission prompts, or allowing any interpreter) go unnoticed |
| **Verification records** | Written by the agent | They are the agent's own claims, not proof |
| `--no-auth` | Allowed on loopback, including for state changes | Any local process can approve and release |

## 2. Security principles for this release

1. **The agent is untrusted.** Treat agent output like code from an unknown
   contributor. Nothing the agent can write may decide whether its own work
   passes.
2. **Separate the orchestrator from the workspace.** State, tokens, pinned
   configuration and evidence copies live outside anything the agent can
   write.
3. **Isolation by default.** Agents run in a container or as a dedicated
   unprivileged OS user. Running without isolation needs an explicit,
   audited exception.
4. **Least privilege everywhere.** Agent tools are denied by default and
   allowed by profile. A new `runner` role can only claim and report work.
   Every role gets only what it needs.
5. **The web server never executes anything.** It records requests; an
   isolated runner acts on them.
6. **Configuration is code that needs approval.** Changes to protected
   configuration are pinned by hash, approved by an admin, and checked before
   every run.
7. **Decide what you saw.** A decision is bound to the versions of the
   documents the reviewer was shown.
8. **Everything is attributable.** Every new action goes into the
   hash-chained audit log with the actor from the token.
9. **Fail closed.** If a pin, a runner check or an isolation check fails, work
   stops and the dashboard says why.

## 3. M0: security baseline

These fix today's exposures. They are worth shipping even if A–C are not
accepted.

### M0.1 Move orchestrator state out of the workspace

- **What moves:** `state.db`, `api-tokens.json`, configuration pins, logs and
  evidence copies go to a state folder outside the project. The default is
  `~/.local/state/sdlc/<project-id>/` (platform equivalents on macOS and
  Windows). The folder is created with owner-only permissions (`0700`), its
  files `0600`.
- **What stays:** only the configuration files the team reviews in version
  control (`*.toml`) stay in `.specify/orchestrator/`.
- **Migration:** `sdlc migrate-state` moves an existing project's state and
  verifies the audit chain before and after.
- **Isolation:** with M0.3, the agent's user or container has no access to the
  state folder at all.

### M0.2 Protected configuration and validators

- **What is protected:**
  - `agent.toml`, `quality.toml`, `registry.toml`, `environments.toml` and
    `notifications.toml`;
  - every validator script they reference;
  - `--validate` commands.
- **Pinning:** each has a pinned SHA-256 in the state folder. A pin is set by
  `sdlc config approve` (admin) after showing the diff.
- **Before each run:** the runner or worker checks the pins. On a mismatch it
  refuses to claim work, emits `security.config_changed`, and the dashboard
  shows a banner.
- **After each execution:** the pins are checked again. If the agent changed a
  protected file, the task fails, the change is reported, and the run stops.
- **Widening permissions needs two people.** A change that widens agent
  permissions must be approved by an admin other than the person who made the
  change.

### M0.3 Agent isolation

- **Container (Docker, decided for this release).** The working tree is
  mounted read-write. The state folder is not mounted. The home directory is
  not mounted. The only credential passed in is the agent's API key.
- **Dedicated OS user (deferred).** The user owns only the working tree and
  cannot read the orchestrator's state folder. Not built in this release.
  Isolation is a named mode (`isolation = "container"`), so this can be added
  later as `isolation = "user"` without changing the rest.
- **Network.** Egress is limited to the model API and, when the profile needs
  it, a package index. This is documented per platform; enforcement depends on
  the container or OS firewall.
- **No isolation** is allowed only with `--accept-unisolated "<reason>"`,
  recorded as an audited exception and shown on the dashboard. `sdlc doctor`
  reports it as a failure, not a warning.

### M0.4 Agent permission profiles

- **Location.** Permissions move from an environment variable into
  `agent.toml`, which is protected configuration under M0.2.
- **Deny by default.** Profiles allow only what they list.
- **Refused settings:**
  - modes that bypass permission prompts;
  - wildcard shell access (`Bash(*)`);
  - access to paths outside the working tree.
- **Interpreters are flagged.** Allowing an interpreter (`python3`, `node`,
  `.venv/bin/python`) lets the agent run arbitrary code. Setup says so, and
  requires isolation for such profiles.
- **Deny rules where supported.** Where the agent supports them, profiles also
  deny edits to `.specify/**`, except the evidence folder. The pin check in
  M0.2 is the control that does not depend on the agent.

### M0.5 Evidence the agent cannot rewrite

- **Copied out.** Right after an execution, the runner copies the verification
  record into the state folder and stores its hash with the execution. Later
  edits in the workspace change nothing.
- **Labelled as claims.** Verification records are labelled on the dashboard
  as *agent-reported*. Where a check can be expressed as a command (tests,
  quickstart scenarios with expected exit codes), the profile defines it as a
  quality check that the runner runs itself, so it no longer depends on the
  agent's word.

### M0.6 Authentication hardening

- **Tokens expire** (default 30 days), can be rotated, and record when they
  were last used.
- **`--no-auth` is read-only.** It can show the dashboard but accepts no state
  change. Setup creates an owner-only admin token for local use instead.
- **`sdlc doctor` checks more:**
  - the audit chain;
  - file permissions on the state folder;
  - configuration pins;
  - isolation and permission profile;
  - tokens near expiry.

### Cost of M0

- **Breaking change.** Existing projects must run `sdlc migrate-state`.
- **Isolation needs set-up.** It needs a container runtime or a second OS
  user. That is more setup, and harder on Windows.
- **Local use needs a token.** The local dashboard can no longer make changes
  without one.
- **Configuration changes need approval.** Editing protected configuration
  takes an approval step.

## 4. Part A: guided setup

### Steps

| # | Step | What it does | Security controls | Skipped when |
|---|---|---|---|---|
| 0 | `check` | Checks Python ≥ 3.11, `specify` and its version, git, the agent CLI, a container runtime or the dedicated user | Installs nothing; downloads nothing; reports the resolved path of each tool, so a look-alike earlier in `PATH` is visible | never (read-only) |
| 1 | `project` | `specify init <dir> --integration … --script sh\|ps --non-interactive` | Refuses a world-writable target folder; never passes `--force` unless asked | `.specify/` exists |
| 2 | `register` | Registers the project and creates the state folder (M0.1) | Owner-only permissions, verified | registered |
| 3 | `isolation` | Configures the container image or dedicated user (M0.3) and tests that the agent cannot read the state folder | Fails closed if the test can read it | verified |
| 4 | `agent` | Writes `agent.toml` from a deny-by-default profile (M0.4) and pins it | Refuses bypass modes and wildcards; flags interpreters | pinned and unchanged |
| 5 | `environment` | Optional: creates the project's `.venv` and installs test dependencies, inside the isolation boundary | Dependencies come from the project's own files; hashes required where the format supports them | `.venv` works |
| 6 | `bridge` | `sdlc install-bridge` | Bridge files are pinned like configuration | current |
| 7 | `quality` | Writes `quality.toml` from the profile: checks the runner runs itself (M0.5) | Pinned (M0.2) | pinned and unchanged |
| 8 | `access` | Creates tokens per person and role, with expiry | Printed once to the terminal, never written to `setup.toml`, `setup.json` or logs | tokens exist |
| 9 | `doctor` | `sdlc doctor` with the M0.6 checks | Any failure stops setup | never |
| 10 | `start` | Optional: `sdlc start` with the requirements | Requirements are treated as untrusted input to the agent (isolation applies) | no requirements |
| 11 | `serve` | Optional: dashboard and runner (Part C) | Starts the runner only inside the isolation boundary | `--no-serve` |

`sdlc setup run --config setup.toml` runs the steps in order and resumes from
the first one that did not succeed. Results are recorded in the state folder
(`setup.json`, without secrets). From step 2 on, each step is also an audited
event.

```toml
# setup.toml: reviewed in version control; holds no secrets
name = "Tip splitter"
actor = "marcus"
directory = "~/Development/tipsplit"
integration = "claude"
profile = "python"                  # agent permissions, environment, quality checks
isolation = "container"             # or "user"; "none" needs accept_unisolated
requirements_file = "requirements.md"

[access]                            # tokens are created, printed once, never stored here
admins = ["marcus"]
approvers = ["rita"]
operators = ["sam"]
token_days = 30
```

### How to build it: options, weighed for security first

| Option | Security | Other pros | Other cons |
|---|---|---|---|
| **1. Standalone Python scripts** in `orchestrator/scripts/` | Weak: copies of the checks in each script drift apart; scripts outside the package are easy to modify unnoticed | Easy to read | Duplicated logic; hard to test |
| **2. `sdlc setup <step>` subcommands** in a `setup.py` module | Strong: one implementation of each check, tested; installed and versioned with the package | Same JSON output and error codes as other commands | More package code |
| **3. Shell scripts** | Weak: quoting and `PATH` pitfalls; two versions (Bash, PowerShell 5.1) to keep equally safe | Familiar | Parity burden required by AGENTS.md |

**Recommendation: option 2**, with `scripts/new_project.py` only as a short
example of calling the steps from Python.

**Out of scope:**
- installing Python, `specify`, a container runtime or the agent CLI (the
  `check` step explains how);
- deployment secrets.

## 5. Part B: decisions view

### What changes

1. **API.** `GET /api/v1/decisions?stage=&state=&kind=` returns one row per
   decision point:
   - **Row kinds:**
     - document checkpoints and their re-approvals;
     - tasks that require approval;
     - deployment approvals, shown read-only.
   - **Fields on each row:**
     - stage, reference, round and state;
     - when approval was requested;
     - the latest decision, who made it, when, and their comment;
     - the number of change requests;
     - how long it has been waiting;
     - for checkpoints, each document's approval state and fingerprint.
   - **Where the data comes from:** the existing tables. No new state, no
     migration.
2. **Stage strip.** Each document stage gets an approval badge.
3. **Decisions tab.** A new tab, grouped by stage, with filters and inline
   approve, request changes and reject.
4. **Stage drawer.** A "Decisions" section for that stage.
5. **Task list.** An approval badge on tasks that require approval.

### Security controls

- **Decide what you saw.** The page sends the fingerprints of the documents it
  showed along with the decision. If any document changed since, the server
  refuses with `409 documents_changed` and shows what changed. This closes the
  gap between viewing and clicking.
- **Roles unchanged.** Viewers see decisions; only approvers decide; the actor
  always comes from the token.
- **Separation of duties.** These are configurable, on by default for the
  first two:
  - a protected-configuration change cannot be approved by the person who made
    it;
  - staging and production releases need a different approver than the one
    who requested them;
  - a checkpoint revised through *request changes* can require an approver
    other than the one who asked for the change.
- **Untrusted text.** Agent-written text (task titles from `tasks.md`,
  documents, verification records) is untrusted. It is escaped as today,
  never rendered as HTML, and the strict Content Security Policy stays.
- **Deployment approvals stay in the deployment flow.** That flow checks that
  the artifact and configuration are unchanged; the Decisions tab only links
  to it.

## 6. Part C: start the next stage from the dashboard

"Start" means releasing the gate, which exists today, and running the stage's
ready tasks, which needs something to run agents.

### Options, weighed for security first

| Option | Security | Verdict |
|---|---|---|
| **C1. Release only, and show the command to copy** | No new attack surface | Kept as the fallback when no runner is configured |
| **C2. The web server runs `sdlc work`** | The web server would gain the power to run agents. A stolen operator token, or a server bug, becomes code execution. The server would also need access to the agent credentials. | **Rejected** |
| **C3. Run requests and an isolated runner** | The server only records a request. The runner, inside the isolation boundary, checks pins, roles and project state before acting. Requests are audited and expire. | **Recommended** |
| **C4. Automatic release and run when a gate passes** | Removes the human release decision, so gates could be passed silently | **Rejected** |

### How C3 works

1. **Request.** An operator clicks "Run ready tasks", or an approver clicks
   "Start next stage", which releases the stage (approver role, as today) and
   then requests the run. The server records a run request:
   - the stage or task references;
   - the maximum number of tasks;
   - a profile *name*;
   - the requester, taken from the token;
   - an expiry, 15 minutes by default.
2. **Runner checks.** The runner holds the new `runner` role, which can only
   claim and report. Before claiming a request it checks that:
   - the project is not paused;
   - the configuration pins match (M0.2);
   - the profile exists in the pinned configuration;
   - the request has not expired;
   - the requester still holds a token with the needed role.

   If any check fails, the request is refused and the reason is shown on the
   dashboard.
3. **Execution and reporting.**
   - The runner executes tasks one at a time by default.
   - It checks the pins after each task (M0.2) and copies evidence out
     (M0.5).
   - It emits `run.started`, `run.task_finished`, and `run.finished` or
     `run.refused`.
4. **Stopping.** The dashboard can cancel a run. Pausing the project stops the
   runner before its next claim. That is the kill switch.
5. **Limits.**
   - **Per request:** a cap on tasks.
   - **Per project:** one active run in this release.
   - **Requests:** a rate limit per actor.

If no runner has reported in the last minute, the start buttons are disabled
and explain how to start one. A "Next action" panel names the most useful next
step (approve a checkpoint, start a stage, run ready tasks, restart a failed
task), offering only the actions the viewer's role allows.

### Roles

| Action | Role |
|---|---|
| See decisions, runs and the runner | viewer |
| Queue a run request; cancel a run | operator |
| Release a stage | approver (admin for staging and production), as today |
| Run requests for staging or production stages | admin, and a second admin to approve |
| Claim and report work | runner (new; held only by the runner) |
| Approve protected configuration | admin, other than the person who changed it |

## 7. Data and API changes

- **State location:** moved out of the workspace (M0.1), with `sdlc migrate-state`.
- **Migration 7:**
  - `config_pin`: path, sha256, approved by and at;
  - `run_request`;
  - `runner`: id, host, last seen, isolation mode;
  - token expiry and last use;
  - evidence copies.
- **Endpoints:**
  - `GET /decisions`;
  - `GET` and `POST /runs`;
  - `POST /runs/{id}/cancel`;
  - `GET /runner`;
  - `POST /stages/{key}/start`;
  - the decision endpoint gains document fingerprints.
- **Commands:**
  - `sdlc setup …`;
  - `sdlc config diff|approve`;
  - `sdlc runner`;
  - `sdlc migrate-state`;
  - `sdlc token rotate`.
- **Events:** `setup.step_completed`, `security.config_changed`,
  `security.isolation_exception`, `run.*`.

## 8. Testing

Following CONTRIBUTING: positive and negative cases, and before-and-after
evidence for each fix. Security tests come first and must fail on today's
code where they cover an existing gap:

- **Agent reach.** An agent that writes `api-tokens.json`, `state.db`,
  `quality.toml` or a validator script:
  - today it succeeds;
  - after M0 the write either has no effect or fails the task, raising
    `security.config_changed`.
- **Pins.** A changed configuration stops the runner before it claims work.
  Approving a change needs a second admin when it widens permissions.
- **Isolation.** The setup isolation test cannot read the state folder.
  Without isolation, nothing runs unless the exception is recorded.
- **Profiles.** Bypass modes, wildcards and paths outside the tree are
  refused; interpreters are flagged.
- **Decisions.** A stale fingerprint gets `409`. A self-approval of
  configuration is refused. An operator cannot approve. The actor always comes
  from the token.
- **Runner.**
  - Expired, cancelled and paused requests are refused.
  - The runner role cannot approve or release.
  - A runner crash returns the task to the queue.
  - Only one run is active at a time.
- **Authentication.**
  - Expired tokens are refused.
  - `--no-auth` refuses every state change.
  - Cross-site requests without `application/json` are refused (regression).
- **End to end.** Rebuild the tipsplit sample with `sdlc setup run` in a
  permanent folder, in a container, and drive it to completion from the
  dashboard alone.
- **Windows.** Python only; `--script ps`. Dedicated-user isolation on Windows
  needs separate evidence; no Windows machine is available here.

A security review of each milestone is done before it is merged, with
findings fixed or recorded.

## 9. Delivery

| Milestone | Contents | Gate to proceed |
|---|---|---|
| **M0** | State out of the workspace, protected configuration, isolation, permission profiles, evidence copies, token expiry, read-only `--no-auth` | Security tests pass; a security review finds no open high-severity issue |
| M1 | Guided setup steps 0–9 | M0 merged |
| M2 | Decisions API and views, with fingerprint-bound decisions | M0 merged |
| M3 | Runner role, run requests, start buttons, Next action panel | M0 and M1 merged |
| M4 | Setup steps 10–11, rebuild of the sample, README, VALIDATION.md, threat model kept up to date | M1–M3 merged |

## 10. Acceptance criteria

1. **No agent can affect its own result.** An agent, even one with an
   interpreter allowed, cannot change orchestrator state, tokens, protected
   configuration or validators in a way that changes the outcome of its own
   task. The tests in section 8 demonstrate it.
2. **Isolation by default.** Agents run isolated unless an audited exception
   exists, and the dashboard shows that exception.
3. **The web server runs nothing.** The web server process never starts an
   agent, validator or quality check.
4. **Decisions are bound to documents.** Every decision is bound to the
   document versions shown. Every new action is in the audit chain, and
   `sdlc audit-verify` passes.
5. **Safe setup.** `sdlc setup run --config setup.toml` reaches a running,
   authenticated dashboard. A second run changes nothing. No secret appears in
   any file setup writes.
6. **The dashboard is enough.** A reviewer can take a feature from documents
   to completed implementation using only the dashboard, with each action
   limited by role.

## 11. Decisions taken for security, and open questions

Decided:

- **No auto-approval** of documents, even for trials.
- **Setup does not install software.**
- **One runner per project** in this release.
- **Deployment approvals** stay in the deployment flow.
- **The web server never executes work** (C2 rejected).
- **No automatic stage advance** (C4 rejected).
- **Isolation uses Docker containers** (decided 2026-12-10). A dedicated OS
  user is recorded as a possible later option, not built now. Without Docker,
  agents do not run unless the `--accept-unisolated` exception is recorded.
- **Network limits are enforced by the orchestrator** (decided 2026-12-10).
  Agent containers join a Docker network with no route out; an allow-list
  proxy is the only way out.

Open:

1. **Validators per task.** Should test-first tasks be handled in this release
   through profile-defined checks per task kind, or separately?
2. **Signed audit exports.** Should audit exports be signed for evidence kept
   outside the machine?
