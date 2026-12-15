# stolos-bot-instance

Shared runner image and instance definitions for Stolostron agents. This repository is the runner build context; `dev-bot/` is the framework submodule, and `instance/` contains agent profiles.

The CVE profile is **dispatcher-managed**: the Rehor agent dispatcher discovers the profile from this repository, runs its registered TypeScript preflights, and launches a per-run OpenShell sandbox only when work is actionable. No per-profile Deployment, SandboxTemplate, or KEDA scaler is created for it.

## Build

Run from the repository root:

```bash
git submodule update --init --recursive
podman build -f dev-bot/Dockerfile.runner -t stolos-bot-instance:local .
```

Konflux builds the same image on merge to `main` (component `stolostron/stolos-bot-instance-public` in the `crt-redhat-acm-tenant` tenant) and pushes it to `quay.io/redhat-user-workloads/crt-redhat-acm-tenant/stolos-bot-instance-public`. A Konflux release promotes builds to `quay.io/redhat-services-prod/crt-redhat-acm-tenant/stolos-bot-instance-public`, the repository the profile's `image:` reference points at.

The image includes every `instance/<profile>/` directory. The framework unions the profiles' `envs` selections when installing presets. Optional `instance/<profile>/setup.sh` hooks run as root during the image build; keep the root `setup.sh` generic and put profile-only build dependencies in the corresponding profile hook.

## The CVE profile

The included profile is `instance/cve-config/agent/`. It processes Jira CVE tickets using the built-in `jira-sprint` workflow, OpenCode, and the `rehor-openai` provider with `gpt-6.1-sol`.

| File | Purpose |
|---|---|
| `agent/instance.yaml` | Workflow, runtime, provider/model, `envs`, runner `image`, registered `preflights`, non-secret `env`, and the dispatch `schedule`. |
| `agent/AGENTS.md` | Native OpenCode instance guidance loaded alongside core/workflow instructions. |
| `agent/mcp.json` | Jira MCP endpoint reference; shared memory and other servers come from the runner. |
| `agent/project-repos.json` | Repositories the bot may work on. |
| `agent/.opencode/agents/*.md` | Native OpenCode subagents mirroring the persona roles: backend, config, tooling. |
| `opencode-deployment.json` | Deployment-owned OpenCode provider declaration (Responses route, Sol/Luna/Terra models, approved external directories). |

Profile facts (authoritative source: `agent/instance.yaml`):

- Jira label: `stolostron-cve-bot`; backlog tickets are included in the candidate search because CVE tickets are not guaranteed to be in the active sprint.
- Instance ID: `cve-bot-instance`.
- Preflights: `gh-pr-status`, `gl-mr-status`, and `jira-sprint` with the label above — the dispatcher runs these registered checks and only launches a sandbox when one returns actionable work.
- Schedule: weekdays 09:00–17:00 `America/New_York`; in-flight sessions drain outside the window.
- No `sandbox.env` secrets are declared; Slack notifications are intentionally omitted for this instance.

## Dispatcher enrollment

The dispatcher reads `instance/<name>/agent/instance.yaml` from every repository listed in `AGENT_DISPATCHER_CONFIG_REPOS` on its deployment (stage target of the `platform-frontend-ai-dev-agent-dispatcher` resourceTemplate in app-interface). Enrollment is one app-interface change: append `https://github.com/stolostron/stolos-bot-instance.git` to that parameter. Keep the profile dispatcher-launchable before enrolling — see `dev-bot/docs/onboarding-new-instance.md`, `dev-bot/docs/presets/instance-config.md`, and `dev-bot/docs/dispatcher-secrets.md` for the contract.

Rollout dependencies:

- A Konflux ReleasePlan for `stolos-bot-instance-public` and the first promoted build, so the `image:` reference resolves. Until then the dispatcher fails closed at sandbox launch; preflights still run and report candidates.
- Deployment-provided values (memory route, Jira identity, gateway credentials) come from the dispatcher deployment, not from this repository.

## Legacy deploy template

`deploy/template.yaml` is the retained self-deployed fallback wiring (SandboxTemplate + SandboxWarmPool + KEDA cron) from before the dispatcher-managed migration. It is not the active path for the CVE profile; do not deploy it in parallel with dispatcher enrollment — a profile must run in only one path at a time. See ACM-49489 for the superseded app-interface draft that used it.

## Verify the profile and template

```bash
uv run --project dev-bot --extra dev pytest tests/
```

## Update dev-bot

`dev-bot` is pinned by this repository's gitlink. Initialize that exact commit rather than following the remote branch:

```bash
git submodule update --init --recursive dev-bot
git -C dev-bot rev-parse HEAD
```

Review gitlink updates with matching profile/configuration and image changes before recording a new pin; never use `git submodule update --remote` for a production pin.
