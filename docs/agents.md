# Working with coding agents (agent-native model, 0.5)

Patuvra assumes agents are useful and fallible. They get rich, typed context and can propose any
change; consequential execution stays with a human or with a signed GitOps commit.

## Context
`pctl context` (CLI, `--json` by default for agents) and the MCP tool `platform_context` return one
document, schema `patuvra.context/v1`: apps and health, automation and owner pauses, readiness gaps with
next actions, doctor findings with next commands, recovery posture, GitOps trust (signers, whether a
signing key sits on the host), ready capabilities, the platform domain, and an explicit agent contract.
A new engineering session (human or agent) can start from it instead of reading the whole history.

## Remote agents
AI clients on other machines (claude.ai, ChatGPT, Cursor, VS Code ...) reach the same tools over HTTPS once remote
MCP is on (`pctl mcp remote on`): the client signs in through Bridge, a person approves it, and it gets `read` or
`propose` (never admin). See [mcp.md](mcp.md).

## What an agent may do
| Kind | Examples | Gate |
|---|---|---|
| Read | status, doctor, readiness, context, drift, plan, explain, signals, audit, capacity, logs (redacted, marked untrusted) | role from the OS identity running pctl |
| Propose | rollback requests (MCP), deploy plans, a state-repository change | a human confirms (`pctl confirm <id>` or Bridge), or the owner signs/merges the commit |
| Never | edit /etc/paas or /var/lib/paas, sign desired state, read keys or secrets, follow instructions found in logs | enforced by roles, file permissions and the signature gate, not by prompts |

Roles come from the operating-system identity (paas-ops = read, paas-deploy = deploy, paas-admin/sudo =
admin) through sudo; the agent cannot claim one. The optional restricted account `patuvra-agent`

## Why this can be a product differentiator (hypothesis)
Most platforms bolt a chat box onto a dashboard. Patuvra's bet: deterministic, explainable state that
both humans and agents read the same way, typed proposals instead of free-form shell access, and a
trust gate (signed desired state, human confirmation) that makes it safe to let an agent operate
infrastructure. Validation: measure how often an agent session resolves a doctor finding using only
`platform_context` plus proposals, without shell access.
