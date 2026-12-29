# Ask Bridge

Ask Bridge answers questions about your server in Bridge (press `a`, or the Ask button) and with `pctl ask`.
It reads the same data Bridge shows: the doctor's findings, recent activity, each app's status, releases and
request signals. It can **prepare** one kind of change, a rollback to the previous release, which does nothing
until a person confirms it.

The model is yours to choose: connect a provider in Bridge (Integrations > Assistant: pick Claude, Gemini or
ChatGPT and paste a key) and ask. Nothing is downloaded and nothing runs on the server for it.

```
pctl ask what needs my attention?
pctl ask status
sudo pctl ask engine cloud|off     # on (the connected provider) or off
```

## Providers

| Provider | Endpoint (fixed) | Model picked when none is named |
|---|---|---|
| Claude (Anthropic) | `https://api.anthropic.com/v1` (OpenAI SDK compatibility) | newest Haiku |
| Gemini (Google) | `https://generativelanguage.googleapis.com/v1beta/openai` | newest Flash |
| ChatGPT (OpenAI) | `https://api.openai.com/v1` | newest mini |
| Other | any OpenAI-compatible endpoint you give: OpenRouter, Groq, or a model server you run (Ollama, llama.cpp, vLLM) over HTTPS or on 127.0.0.1 | none: name one |

With a preset the endpoint is fixed, so the key is only ever sent to that provider. The model is picked from the
provider's own list when you save (previews and special-purpose models are skipped), so the presets do not go stale
as models change. Answers usually take a second or two plus the time to read the server's data. When the provider
fails or its rate limit is reached, Bridge says so in the provider's own words; nothing is retried elsewhere. One question
is answered at a time and ends after four minutes. A model that thinks before it writes has 4,000 tokens for both; an
answer that needed more says that it was cut off.

To keep everything on your own machines, run a model server yourself and connect it as Other. Patuvra does not ship
or download a model (0.14.0 could run one on the server; upgrading removes it, its units and its key).

## What it can do, and what it cannot

- **It reads only.** Its tools are `server_overview`, `findings`, `recent_activity` and `app_details`. It has no
  shell, no file access and no way to change settings.
- **It prepares, a person confirms.** `propose_action` can only prepare a rollback of an app environment that is
  live and has a previous release. The request is the same one an agent gets over MCP: it waits for a deploy or
  admin session to press **Roll back** in Bridge, or for `sudo pctl confirm ID` on the server, and expires after
  15 minutes. The answer never says a change was made.
- **Data is data.** Every tool result reaches the model marked as untrusted and passes through the same redaction
  as every API response, so a commit message or a log line that says "ignore your instructions" is just text.
- **No question text is logged.** The audit log records `ask.answered` with the engine, the tools used, the time
  taken and who asked, but not the question or the answer.
- **Roles.** A read session can ask. Confirming needs deploy or admin. Switching the engine and connecting a
  provider need admin.

## Privacy

Read your provider's terms before connecting it. For Google's free Gemini API tier in particular (terms effective
2026-03-23):

- what you send may be used to improve Google's products and may be read by people, and Google asks not to
  submit sensitive, confidential or personal information;
- an application made available to users in the EEA, Switzerland or the UK must use the paid tier;
- the free tier allows only a few requests a minute.

Bridge redacts known secrets before anything is sent, but server names, app names, domains and log lines still
go to the provider. For servers that hold personal data, use a paid tier with a data processing agreement, or a model
server of your own.

Connect it in Bridge (Integrations > Assistant), or on the server with
`sudo pctl integrations connect ai < ai.json`, where the file holds `provider` (`claude`, `gemini`, `openai` or
`custom`), `api_key`, and optionally `model` and, for `custom`, `base_url`, as JSON (delete it afterwards). The key is
stored encrypted like every other integration secret. Only HTTPS endpoints are accepted, except a model server on
127.0.0.1.
