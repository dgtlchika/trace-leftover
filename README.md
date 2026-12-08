# trace-leftover

A read-only scanner that finds secret-like leftovers in AI agent session records.

AI coding agents keep full session records on your disk — prompts, tool calls, everything you pasted into them. If a secret (an API key, a token, a password) ever went through one of those sessions, it may still be sitting there in plaintext, long after you deleted the session from the UI.

**trace-leftover scans those records and shows you what is left behind — masked, offline, and read-only.**

## Why this exists

On 2026-11-29, I measured this on two machines (a Linux VM running Codex CLI 0.164.0-alpha.9, and a Windows PC running Codex CLI 0.172.0) with dummy marker strings:

- A marker pasted into a Codex CLI session remained in plaintext in the session records under `~/.codex/sessions` **and** in the SQLite databases.
- The marker **survived `codex delete`** — the rollout file was deleted, but the marker was still present in both SQLite databases (including WAL).
- With `--ephemeral`, the marker did **not** remain.
- The same pattern reproduced identically on both versions and both operating systems.

In other words: "deleted" sessions can leave secrets behind. This tool exists to make those leftovers visible.

## Scope

- **Codex CLI** — scan `~/.codex` session records, SQLite databases and top-level records (including `auth.json`, the plaintext credential store), plus the `log/` and `shell_snapshots/` stores.
- **Claude Code** — scan `~/.claude` session records the same way, including the `sessions/`, `shell-snapshots/`, `backups/`, `session-env/`, `state/` and `telemetry/` stores, plus the main config `~/.claude.json` in the home root (user-scope and per-project `mcpServers`, whose `env` blocks commonly hold plaintext API keys) and top-level timestamped backups and stale temp copies of JSON records (e.g. `settings.json.bak-<timestamp>` and `.credentials.json.tmp.<hash>`, which carry the same `env` / credential content as the live file), plus the MCP server logs under `~/.cache/claude-cli-nodejs` (per-project `mcp-logs-<server>` JSONL records of live-session MCP traffic, outside `~/.claude`).
- **Gemini CLI** — scan `~/.gemini` session records the same way, including the `history/` store and top-level backup/temp copies of its JSON records (e.g. `state.json.bak`, `projects.json.<uuid>.tmp`). *(v0.2)*
- **Antigravity CLI** — scan `~/.gemini/antigravity-cli`: the `conversations/` databases, `log/` and `brain/` stores, and every top-level record file, including the plaintext OAuth token file (its name has no suffix). *(Unreleased)*
- **Grok Build** — scan `~/.grok`: the `sessions/`, `logs/`, `memtrace/` and `memory-v2/` stores plus top-level records, including `auth.json`, the plaintext credential store, and `config.toml`. *(Unreleased)*
- **Cursor** — scan `~/.cursor`: the `projects/` records (agent transcripts and the per-project `mcp-auth.json`), the `chats/` records, and top-level JSON state/config files such as `cli-config.json`; plus `~/.config/cursor`, where the agent CLI keeps its plaintext login (`auth.json`). *(Unreleased)*
- **Aider** — scan the `~/.aider*` files in the home root: the config (`~/.aider.conf.yml`), model settings, and the chat/input histories (`~/.aider.chat.history.md`, `~/.aider.input.history`). *(Unreleased)*
- **Mem0** — scan `~/.mem0`, the Mem0 memory layer's local state (outside every agent directory): the top-level databases and text records, including `history.db`, the SQLite log of memory mutations holding the old/new memory text, and `config.json`. *(Unreleased)*
- **OpenCode** — scan the data directory `~/.local/share/opencode` (top-level databases and text records, including `auth.json`, the plaintext provider credential store, and `opencode.db`, the SQLite session/message store; plus `log/`, `storage/` and `project/`) and the global config under `~/.config/opencode` (`opencode.json` / `opencode.jsonc`, whose provider entries can carry an `apiKey`). `snapshot/` (git snapshots of project code) stays out of scope. *(Unreleased)*
- **Kilo Code** — scan the data directory `~/.local/share/kilo` (top-level databases and text records, including `auth.json`, the plaintext provider credential store written by `/connect`, and `kilo.db`, the SQLite session/message store; plus `log/` and `storage/`) and the global config under `~/.config/kilo` (`kilo.json` / `kilo.jsonc`, whose provider and MCP entries can carry plaintext API keys, plus the legacy `opencode.json` name read in this directory). `worktree/` (agent worktrees of project code) stays out of scope. *(Unreleased)*
- **Augment Code (Auggie CLI)** — scan `~/.augment`: the top-level records, including `settings.json` (user settings whose `mcpServers` entries can carry plaintext secrets in `env` blocks and remote-server headers) and `session.json` (the authentication session store written by `auggie login`, holding the access token), plus the saved-session and task-state subtrees under the same directory. The `rules/`, `commands/` and `skills/` definition trees stay out of scope. *(Unreleased)*
- **Modal** — scan `~/.modal.toml`, the Modal CLI's plaintext credential file in the home root (workspace `token_id` / `token_secret` entries), which no other target reaches. *(Unreleased)*
- **Hugging Face** — scan `~/.cache/huggingface/token` (the active access token, stored in plaintext by the hub library / CLI) and `~/.cache/huggingface/stored_tokens` (named tokens) beside it, which no other target reaches. The rest of the cache (models, datasets, `xet/` transfer state) is bulk data and stays out of scope. *(Unreleased)*
- **Muse CLI** — scan `~/.copilot`: the top-level records (including `config.json`, the automatically managed state that holds authentication, `mcp-config.json`, whose MCP server `env` blocks can hold plaintext secrets, and `session-store.db`, the SQLite cross-session store), plus the `session-state/` session event logs, the `logs/` process logs and the `command-history-state/` store. The `agents/` and `installed-plugins/` definition trees stay out of scope. *(Unreleased)*
- **Kiro CLI** — scan `~/.kiro`: the session records under `sessions/` (the CLI store `sessions/cli/` and the v3 per-session directories) and the global settings under `settings/` (including `mcp.json`, whose MCP server `env` blocks can hold plaintext secrets). The `agents/`, `hooks/`, `powers/`, `steering/` and `skills/` definition trees and the encrypted `secrets/` store stay out of scope. *(Unreleased)*
- **Amazon Q Developer CLI (legacy)** — scan `~/.aws/amazonq`: `db.sqlite` (the SQLite store whose conversations table holds chat history and whose `auth_kv` table holds OAuth tokens, plus its `-wal`/`-shm` sidecars), `settings.json`, `mcp.json` (whose MCP server `env` blocks can hold plaintext secrets), the other top-level text records, and `.cli_bash_history`, the shell history written by releases 1.16.0–1.19.x. The `shadow/` checkpoint repositories and the `agents/` / `cli-agents/` definition trees stay out of scope. *(Unreleased)*
- **Shell GPT** — scan `~/.config/shell_gpt`: `.sgptrc`, the runtime configuration file that stores the prompted-for `OPENAI_API_KEY` in plaintext (a suffix-less name, so it is named explicitly), and the other top-level text records. The `roles/` and `functions/` definition trees stay out of scope, and the chat cache defaults to `/tmp/shell_gpt/chat_cache`, outside the home tree. *(Unreleased)*
- **gptme** — scan `~/.config/gptme` (`config.toml`, whose `[env]` section can hold plaintext provider API keys, `config.local.toml`, the file the documentation directs users to keep secrets in, and `config.runtime.toml`) and `~/.local/share/gptme` (the conversation transcripts under `logs/<conversation-id>/` — `conversation.jsonl`, `branches/*.jsonl` and `events.jsonl` — plus the top-level text records). The `plugins/` definition tree stays out of scope. *(Unreleased)*
- **Fabric** — scan `~/.config/fabric`: the plaintext `.env` file (provider API keys stored there by `fabric --setup`), `config.yaml`, and the saved conversation records under `contexts/` and `sessions/`. The `patterns/` and `strategies/` definition trees stay out of scope. *(Unreleased)*
- **Mods** — scan `~/.config/mods` (`mods.yml`, whose `apis` entries can carry a plaintext `api-key` per provider, plus the other top-level text records) and `~/.cache/mods` (the saved conversation message arrays under `conversations/` as JSON files, beside the `mods.db` SQLite metadata store). *(Unreleased)*
- **Windsurf** — scan `~/.codeium/windsurf`: the Cascade conversation history under `cascade/` (protobuf `.pb` files), the auto-generated memories and global rules under `memories/`, and `mcp_config.json` (whose MCP server `env` blocks can hold plaintext secrets). The `skills/`, `global_workflows/` and hooks definition trees stay out of scope. *(Unreleased)*
- **Goose** — scan `~/.config/goose` (the global `config.yaml`, whose extension `env` blocks can hold plaintext secrets, the plaintext `secrets.yaml` fallback Goose uses when no OS keyring is available, and the `chatgpt_codex/` OAuth tokens) and `~/.local/share/goose` (the `sessions/` store, including the SQLite `sessions.db`, and the `logs/`). The `scheduled_recipes/` definition tree stays out of scope. *(Unreleased)*
- **Amp** — scan `~/.config/amp` (the user `settings.json` / `settings.jsonc`, whose `amp.mcpServers` `env` blocks and remote-server headers can hold plaintext secrets) and `~/.local/share/amp` (the plaintext `secrets.json` saved sign-in written by `amp login`, and the `threads/` session records). The `skills/` definition tree stays out of scope. *(Unreleased)*
- **Qwen Code** — scan `~/.qwen`: the user `settings.json` (whose `modelProviders`, `env` and `mcpServers` entries can hold plaintext API keys), the `oauth_creds.json` saved OAuth sign-in, the `.env` API-key file, and the per-project session / memory records under `projects/`. The `agents/`, `commands/` and `skills/` definition trees stay out of scope. *(Unreleased)*
- **Crush** — scan `~/.config/crush` (the global `crushrc` and deprecated `crush.json`, whose provider entries can carry plaintext API keys) and `~/.local/share/crush` (the plaintext `crush.json` state file where `crush login` saves its sign-in tokens). Per-project session databases live in each project's `.crush/` directory, outside the home tree, so they stay out of scope. *(Unreleased)*
- **llm CLI** — scan `~/.config/io.datasette.llm`: `keys.json` (the provider API keys saved by `llm keys set`, in plaintext) and `logs.db` (the SQLite prompt/response log, which can contain secrets pasted into a prompt), plus the embeddings database and template / extra-model config files in the same directory. *(Unreleased)*
- **Factory Droid** — scan `~/.factory`: the top-level records (including `config.json`, the bring-your-own-key model configuration that can carry plaintext provider API keys, `settings.json` / `settings.local.json`, and `mcp.json`, whose MCP server `env` blocks can hold plaintext secrets), plus the `sessions/` session records (`<uuid>.settings.json` / `<uuid>.jsonl` pairs) and the `logs/`. The `droids/`, `commands/` and `skills/` definition trees stay out of scope. *(Unreleased)*
- **Cline** — scan `~/.cline/data`: `settings/providers.json` (the provider API keys saved by `cline auth`, in plaintext), `settings/cline_mcp_settings.json` (whose MCP server `env` blocks can hold plaintext secrets), the session transcripts and checkpoints under `sessions/`, and the SQLite session store under `db/`. The `rules/`, `hooks/`, `skills/` and `workflows/` definition trees and the `worktrees/` scratch tree stay out of scope. *(Unreleased)*
- **aichat** — scan `~/.config/aichat`: `config.yaml` (whose client entries carry plaintext `api_key` values), `messages.md` (the saved message history), the session records under `sessions/`, and the RAG definitions under `rags/`. The `roles/` and `agents/` definition trees stay out of scope. *(Unreleased)*
- **Mistral Vibe** — scan `~/.vibe`: `config.toml` (the user config, whose provider entries can carry plaintext API keys), the `.env` file, the OIDC and MCP OAuth token stores (`oidc_tokens.json` / `mcp_oauth_tokens.json`), `auth_mechanism.json`, the `vibehistory` prompt history, and the session logs under `logs/`. The `worktrees/`, `scratch/`, `plugin-data/` and `plugin-staging/` trees and the `skills/` / `tools/` / `plugins/` / `agents/` definition trees stay out of scope. *(Unreleased)*
- **Pi** — scan `~/.pi/agent`: `auth.json` (the credential store written by `/login`, holding plaintext provider API keys and OAuth tokens), `settings.json`, `models.json` / `models-store.json` (whose custom provider entries can carry an `apiKey`), `mcp.json`, `trust.json`, the `pi-debug.log` diagnostics log, and the JSONL session transcripts under `sessions/`. The `extensions/` / `skills/` / `prompts/` / `themes/` / `packages/` / `hooks/` / `tools/` / `commands/` definition trees and the `bin/` tree stay out of scope. *(Unreleased)*
- **Kimi Code** — scan `~/.kimi-code`: `config.toml` (the user config, whose provider entries can carry plaintext API keys), `tui.toml`, `mcp.json`, `session_index.jsonl`, the OAuth credential stores under `credentials/`, the session records under `sessions/` (including `agents/*/wire.jsonl` transcripts), the global log under `logs/`, the input histories under `user-history/`, and the SQLite session index under `database/`. The `skills/` / `plugins/` definition trees, the `worktrees/` working copies, the `bin/` managed binaries and the `locks/` / `updates/` runtime state stay out of scope. *(Unreleased)*
- **OpenHands** — scan `~/.openhands`: `agent_settings.json` (the persisted agent settings, whose LLM block can carry a plaintext API key), `cli_config.json`, `mcp.json` (whose MCP server `env` blocks can hold plaintext secrets), the legacy `settings.json`, and the conversation history under `conversations/`. *(Unreleased)*
- **Open Interpreter** — scan `~/.openinterpreter` (the current Rust tool's home: the Codex-style session rollouts under `sessions/` and `archived_sessions/`, the `log/`, `shell_snapshots/` and `cache/` stores, and top-level records including `auth.json`, the plaintext credential store used when file storage is chosen, and `config.toml`), plus the legacy Python tool's `~/.config/open-interpreter` (the `profiles/` files, whose llm section can carry an inline `api_key`, and the saved `conversations/`). *(Unreleased)*
- **Zed** — scan `~/.local/share/zed` (the editor's Linux data directory: the native agent's conversation threads in `threads/threads.db`, the historical text threads under `conversations/`, and the `logs/`), plus the user settings under `~/.config/zed` (`settings.json`, whose `context_servers` entries can carry plaintext secrets in env blocks). Threads stored zstd-compressed may not expose their text to a byte scan. *(Unreleased)*
- **Tabby (TabbyML)** — scan `~/.tabby` (the self-hosted coding assistant's server root: `config.toml`, whose http model blocks can carry a plaintext `api_key` and whose repository `git_url` values can embed credentials, plus the daily event logs under `events/`, which record completion and chat events with their full prompts). The `models/` weight cache, the `repositories/` clones and the `index/` search index stay out of scope. *(Unreleased)*
- **Jan** \u2014 scan `~/.local/share/Jan/data` (the local-LLM desktop app's Linux data folder: each chat thread under `threads/<thread_id>/` as `messages.jsonl` plus `thread.json`, the app log under `logs/`, the assistant records under `assistants/`, and the top-level settings records). The `llamacpp/` and `mlx/` model stores, the `extensions/` program tree and the `files/` user-document store stay out of scope. *(Unreleased)*
- **LM Studio** — scan `~/.lmstudio` (the local-LLM desktop app's data root: the saved chats under `conversations/`, one JSON file per chat holding the full prompt/response history, the saved presets under `config-presets/`, and the top-level settings records, which include the optional API token for the local server). The `models/` weight store, the `bin/` and `extensions/` program trees and the `hub/` shared-preset cache stay out of scope. *(Unreleased)*
- **Continue** — scan `~/.continue`: the global config (`config.yaml` / legacy `config.json`, whose model entries carry plaintext `apiKey` values), the `.env` secrets file, the session records under `sessions/`, and the event records under `dev_data/` (JSONL events and SQLite). The `index/` codebase-index tree stays out of scope. *(Unreleased)*
- **claude-mem** — scan `~/.claude-mem` (the Claude Code memory plugin, whose store lives outside `~/.claude`): the `claude-mem.db` observation database and other top-level databases/text records (including `settings.json`), plus the `logs/`, `observer-sessions/`, `backups/`, `chroma/`, `state/` and `work-view/` stores. *(Unreleased)*
- Findings are displayed **masked** (only a short prefix/suffix is shown, enough to identify which secret it is — never the full value).
- Runs on Windows, macOS and Linux.

## Design principles

- **Read-only.** The scanner never modifies, moves or deletes anything it finds. Cleanup is your decision, done with your own tools.
- **Masked output.** Reports never contain a full secret value.
- **No network access.** Everything runs locally and offline.

## Usage

Requires Python 3.9 or later. Standard library only — no dependencies.

Install as a command (optional):

```bash
pip install git+https://github.com/dgtlchika/trace-leftover
trace-leftover                         # scan ~/.codex, ~/.claude and ~/.gemini
trace-leftover --json
```

Or run the single file directly:

```bash
python3 trace_leftover.py              # scan ~/.codex, ~/.claude and ~/.gemini
python3 trace_leftover.py --json       # machine-readable output
python3 trace_leftover.py --only codex # or: --only claude / --only gemini
python3 trace_leftover.py --home /path/to/home
```

Example output (dummy values):

```text
Summary: 1 secret-like leftover(s) in 1 file(s). (42 files scanned; 0 oversized, 0 unreadable files not scanned)

/home/you/.codex/sessions/2026/01/01/rollout-2026-01-01T00-00-00-example.jsonl
  [openai_api_key] x1: sk-A…AA (len 51)

1 secret-like leftover(s) in 1 file(s). (42 files scanned; 0 oversized, 0 unreadable files not scanned)
Values are masked. This tool is read-only and never modifies the files above.

Findings by pattern:
  openai_api_key: 1
```

Each finding shows the file, the pattern type, the count, and a masked
sample (first 4 + last 2 characters) — enough to identify *which* secret
it is, never the full value. The human-readable output ends with occurrence
counts per detected pattern across all files; patterns with no findings are
omitted. With a baseline, only new findings are counted. JSON output retains
its existing per-file findings.

Files larger than 1 GiB or files that cannot be read are not included in the
`files_scanned` count. The output reports separate counts for oversized and
unreadable files, so no findings is distinguishable from an incomplete scan.
JSON output includes these counts in `files_unscanned`.

Detection patterns: OpenAI (`sk-…`), Anthropic (`sk-ant-…`), GitHub
(`ghp_…` / `github_pat_…`), AWS access key IDs (`AKIA…` / `ASIA…`), Slack
(`xox[baprs]-…`), Google API keys (`AIza…`), GitHub's other token prefixes
(`gho_…` / `ghu_…` / `ghs_…` / `ghr_…`), GitLab (`glpat-…`),
Hugging Face (`hf_…`), xAI (`xai-…`), npm (`npm_…`), Stripe (`sk_live_…` / `whsec_…`), SendGrid (`SG.…`), PyPI (`pypi-…`), Groq (`gsk_…`), Perplexity (`pplx-…`), Replicate (`r8_…`), Resend (`re_…`), Linear (`lin_api_…`), Notion (`ntn_…`), Twilio (`SK…`), Discord webhook URLs (`discord.com/api/webhooks/…`), Slack webhook URLs (`hooks.slack.com/services/…`), Telegram bot tokens (`<id>:<secret>`), database / broker connection URLs with an embedded password (`postgres://user:...@host`, also MySQL / MongoDB / Redis / AMQP), Shopify access tokens
(`shpat_…` / `shpca_…` / `shppa_…` / `shpss_…`), DigitalOcean personal access tokens (`dop_v1_…`), Grafana service account tokens
(`glsa_…`), HashiCorp Vault tokens (`hvs.…` / `hvb.…`), Sentry auth tokens
(`sntryu_…` / `sntrys_…`), Doppler tokens (`dp.ct.…` / `dp.pt.…` /
`dp.sa.…` / `dp.st.…`), PlanetScale tokens
(`pscale_tkn_…` / `pscale_oauth_…`), Square tokens (`sq0atp-…` /
`sq0csp-…`), Tailscale tokens (`tskey-api-…` / `tskey-auth-…` /
`tskey-client-…`), Supabase personal access tokens
(`sbp_…`), LangSmith API keys
(`lsv2_pt_…` / `lsv2_sk_…` / `lsv2_tr_…`), Figma personal access tokens
(`figd_…`), Pinecone API keys
(`pcsk_…` / `pckey_…`), PostHog private keys
(`phx_…` / `phs_…`; the public project token `phc_…` is not matched), New Relic user API keys
(`NRAK-…`), Databricks personal access tokens
(`dapi…`), Render API keys
(`rnd_…`), Cloudinary environment URLs
(`cloudinary://<api_key>:<api_secret>@<cloud_name>`; the secret
segment is required), Atlassian API tokens
(`ATATT…`), Airtable personal access tokens
(`pat<14 chars>.<long secret>`), Buildkite API access tokens
(`bkua_…`), Sourcegraph access tokens
(`sgp_…`), OpenRouter API keys
(`sk-or-v1-…`), Tavily API keys
(`tvly-…` / `tvly-dev-…`), Firecrawl API keys
(`fc-…`), Postman API keys
(`PMAK-…`), Brevo API / SMTP keys
(`xkeysib-…` / `xsmtpsib-…`), Mailchimp API keys
(`<32 lowercase hex>-us<dc>` / `-eu<dc>`; the data-centre
suffix is required, so a bare hex string does not fire), HubSpot private app tokens
(`pat-na1-<uuid>` / `pat-eu1-<uuid>`), Sonar tokens
(`squ_…` / `sqp_…` / `sqa_…`, each plus a 40-char hex body), 1Password service account tokens
(`ops_…`, with a long base64url body), Contentful personal access tokens
(`CFPAT-…`), Docker Hub access tokens
(`dckr_pat_…` / `dckr_oat_…`), Slack app-level tokens
(`xapp-…`, including the rotating `xoxe.xapp-…` form), GitLab runner tokens
(`glrt-…`), Deno Deploy access tokens
(`ddp_…` / `ddo_…`), Netlify personal access tokens
(`nfp_…`), E2B API keys
(`e2b_…` plus a lowercase hex body), Prefect API keys
(`pnu_…` / `pnb_…`, each plus a 36-character body), Pulumi access tokens
(`pul-…` plus 40 lowercase hex characters), Apify API tokens
(`apify_api_…`), Jina AI API keys
(`jina_…` plus a long base62 body), Fly.io access tokens (`fm2_\u2026` and the other macaroon labels), Honeycomb ingest keys (`hcaik_\u2026`), CircleCI personal API tokens
(`CCIPAT_…` plus a 22-character segment and a 40-hex segment), Infisical service tokens
(`st.<id>.<secret>`), Axiom tokens
(`xaat-…` / `xapt-…`), Langfuse secret keys (`sk-lf-…`; the public
`pk-lf-…` identifier is not a secret and is not matched), Neon API keys
(`napi_…` plus a 64-character body), Browserbase API keys
(`bb_live_…`), Mailgun private API keys (`key-…` plus 32 lowercase hex
characters), Fauna secrets (`fnA…` plus a long body), age secret
keys (`AGE-SECRET-KEY-1…` plus exactly 58 Bech32 characters),
Discord bot tokens (three dot-separated segments of 24 / 6 / 27+
characters), Dynatrace API tokens
(`dt0c01.…` plus a 24-character public portion and a
64-character secret portion), Shippo API tokens
(`shippo_live_…` / `shippo_test_…` plus a 40-character hex body), Dropbox short-lived access tokens
(`sl.…` plus exactly 135 characters), Typeform personal access
tokens (`tfp_…` plus a long body), Statsig server secret
keys (`secret-…` plus a long body; the public `client-…` keys are
not matched), GitLab deploy tokens
(`gldt-…` plus exactly 20 characters), Flutterwave secret
keys (`FLWSECK-…` / `FLWSECK_TEST-…` plus a 32-character hex body
and a trailing `-X`; the public `FLWPUBK…` keys are not matched),
ElevenLabs API keys (`sk_…` plus exactly 48 lowercase hex
characters), GitBook API tokens (`gb_api_…` plus a long body),
Inngest signing keys (`signkey-prod-…` / `signkey-test-…` plus a
long hex body), EasyPost API tokens (`EZAK…` / `EZTK…` plus
exactly 54 alphanumeric characters), Asana personal access
tokens (`1/…` plus a numeric segment, a colon and a
32-character body), Bitbucket tokens (`ATBB…` app passwords /
`ATCT…` access tokens; Atlassian API tokens are covered above),
Duffel API tokens (`duffel_test_…` / `duffel_live_…` plus a
43-character body), Alibaba Cloud AccessKey IDs (`LTAI...` plus exactly 20 alphanumeric characters), Tencent Cloud SecretIds (`AKID...` plus 32 alphanumeric characters), Heroku API keys v2 (`HRKU-AA...` plus exactly 58 URL-safe characters; the bare-UUID v1 form is not matched), Xata API keys (`xau_...` plus a long body), ReadMe API keys (`rdme_...` plus a long word-character body), Frame.io developer tokens (`fio-u-...` plus exactly 64 characters), Cerebras API keys (`csk-...` plus exactly 48 lowercase alphanumeric characters), Voyage AI API keys (`pa-...` dashboard keys / `al-...` MongoDB Atlas Model API keys, each plus a long body), Mapbox secret tokens (`sk.eyJ...` JWT-shaped; the public `pk.` form is intentionally not matched), MailerSend API tokens (`mlsn....` plus a long body), Octopus Deploy API keys (`API-...` plus exactly 26 uppercase alphanumeric characters), RubyGems API tokens (`rubygems_...` plus exactly 48 lowercase hex characters), Clojars API tokens (`CLOJARS_...` plus exactly 60 alphanumeric characters), Scalingo API tokens (`tk-us-...` plus exactly 48 word characters), Razorpay Key IDs (`rzp_test_...` / `rzp_live_...` plus exactly 14 alphanumeric characters), Paddle Billing API keys (`pdl_live_apikey_...` / `pdl_sdbx_apikey_...`, 69 characters in total per Paddle's official regex), Stytch project secrets (`secret-test-...` / `secret-live-...` plus a long base64 body), Liveblocks secret keys (`sk_dev_...` / `sk_prod_...` plus a long body; the public `pk_...` form is intentionally not matched), WooCommerce consumer keys (`ck_...` plus exactly 40 lowercase hex characters), WooCommerce consumer secrets (`cs_...` plus exactly 40 lowercase hex characters), GoCardless access tokens (`live_...` / `sandbox_...` plus exactly 40 characters), Artifactory API keys (`AKCp...` plus exactly 69 alphanumeric characters), LaunchDarkly access tokens (`api_key-...` / `sdk-...` / `mob-...` plus exactly 40 lowercase hex characters), Samsara API tokens (`samsara_api_...` plus a long body), Grafana Cloud API tokens (`glc_...` plus a long base64 body), GitLab scoped access tokens (`glsoat-...` plus a long body), PlanetScale database passwords (`pscale_pw_...` plus exactly 43 characters), Supabase secret API keys (`sb_secret_...` plus a long body), Infracost API tokens (`ico-...` plus exactly 32 alphanumeric characters), HashiCorp Terraform Cloud API tokens (14 alphanumeric characters, `.atlasv1.` and a 60-70 character body), Unkey root keys (`unkey_...` plus a long base58 body), Polar access tokens (`polar_oat_...` / `polar_at_u_...` / `polar_cst_...` plus a long body), Defined Networking API tokens (`dnkey-...` plus a 26-character segment and a 52-character segment), Adafruit IO keys (`aio_...` plus exactly 28 alphanumeric characters), Trigger.dev secret keys (`tr_dev_...` / `tr_prod_...` plus a long body), Dub API keys (`dub_...` plus a long body), NuGet API keys (`oy2...` plus exactly 43 lowercase alphanumeric characters), Checkout.com sandbox secret keys (`sk_sbox_...` plus a long body; the public `pk_sbox_...` form is intentionally not matched), ClickUp personal API tokens (`pk_...` plus an 8-digit user id, an underscore and a long uppercase alphanumeric body), Ghost Admin API keys (exactly 24 lowercase hex characters, a colon and exactly 64 lowercase hex characters; the bare-hex Content API key is intentionally not matched), Braintree access tokens (`access_token$production$` plus exactly 16 lowercase alphanumeric characters, a `$` and exactly 32 lowercase hex characters), Facebook access tokens (`EAACEdEose0cBA...` plus a long alphanumeric body), Google OAuth access tokens (`ya29....` plus a long base64url body), Fireworks AI API keys (`fw_...` plus a long alphanumeric body), Hugging Face organization access tokens (`api_org_...` plus a long alphanumeric body), Okta API tokens (`00...` plus exactly 40 word / hyphen characters, only behind an `okta` identifier and an assignment separator; a bare 42-character string is intentionally not matched), Adobe OAuth client secrets (`p8e-...` plus exactly 32 alphanumeric characters), Microsoft Teams incoming webhook URLs (`https://<tenant>.webhook.office.com/webhookb2/<group GUID>@<tenant GUID>/IncomingWebhook/<32 hex>/<GUID>`; the URL alone grants posting), Google OAuth client secrets (`GOCSPX-...` plus exactly 28 word / hyphen characters), Slack configuration access tokens (`xoxe.xoxp-...` / `xoxe.xoxb-...`, a digit and a long alphanumeric body), Slack configuration refresh tokens (`xoxe-...`, a digit and a long alphanumeric body), GitLab OAuth application secrets (`gloas-...` plus a long body), GitLab CI/CD job tokens (`glcbt-...` plus a long body), Nylas API keys (`nyk_v0_...` / `nyk_v1_...` plus a long body), Riot Games API keys (`RGAPI-...` plus a UUID body; a bare UUID without the prefix is intentionally not matched), PubNub secret keys (`sec-c-...` plus a UUID or a long encoded body; the client-safe `pub-c-...` / `sub-c-...` forms are intentionally not matched), DeepL API Free authentication keys (a UUID body plus the `:fx` suffix; the bare-UUID Pro form is intentionally not matched), Harness API tokens (`pat....` / `sat....` plus dot-separated segments of exactly 22, 24 and 20 characters), GitLab feed tokens (`glft-...` plus a long body), Weights & Biases API keys (`wandb_v1_...` plus a long body), Intercom access tokens (`dG9rO...` plus a long base64 body), Fastmail API tokens (`fmu1-...` plus a long body), Scaleway secret keys (a UUID, only behind a `scaleway` / `scw` identifier and an assignment separator; a bare UUID is intentionally not matched), Cloudflare API credentials in the current scannable format (`cfk_...` / `cfut_...` / `cfat_...` / `cfoat_...` plus 40 or more characters; the pre-2026 unprefixed forms are intentionally not matched), Upstash QStash signing keys (`sig_...` plus a long alphanumeric body), Hetzner Cloud API tokens (exactly 64 alphanumeric characters, only behind a `hetzner` / `hcloud` identifier and an assignment separator; a bare 64-character string is intentionally not matched), Datadog API keys (exactly 32 lowercase hex characters, or 40 for application keys, only behind a `datadog` / `dd_api` / `dd_app` identifier and an assignment separator; a bare hex string is intentionally not matched), RapidAPI access tokens (exactly 50 characters, only behind a `rapidapi` identifier and an assignment separator; a bare 50-character string is intentionally not matched), Sendbird access tokens (exactly 40 lowercase hex characters, only behind a `sendbird` identifier and an assignment separator; a bare hex string is intentionally not matched), Linode API tokens (exactly 64 lowercase hex characters, only behind a `linode` identifier and an assignment separator; a bare 64-hex string is intentionally not matched), ngrok authtokens (a 27-character first segment starting with `2`, an underscore and a 21-character second segment), Snyk API tokens (a UUID, only behind a `snyk` identifier and an assignment separator; a bare UUID is intentionally not matched), Codecov access tokens (a UUID, only behind a `codecov` identifier and an assignment separator; a bare UUID is intentionally not matched), Opsgenie API keys (a UUID, only behind an `opsgenie` identifier and an assignment separator; a bare UUID is intentionally not matched), Toggl Track API tokens (exactly 32 lowercase hex characters, only behind a `toggl` identifier and an assignment separator; a bare hex string is intentionally not matched), GitLab incoming mail tokens (`glimt-...` plus exactly 25 word / hyphen characters), Cohere API tokens (exactly 40 alphanumeric characters, only behind a `cohere` / `co_api_key` identifier and an assignment separator; a bare 40-character string is intentionally not matched), Fastly API tokens (exactly 32 word / hyphen characters, only behind a `fastly` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Zendesk API tokens (exactly 40 lowercase hex characters, only behind a `zendesk` identifier and an assignment separator; a bare hex string is intentionally not matched), PagerDuty API tokens (exactly 20 word / hyphen characters, only behind a `pagerduty` identifier and an assignment separator; a bare 20-character string is intentionally not matched), Algolia API keys (exactly 32 lowercase hex characters, only behind an `algolia` identifier and an assignment separator; a bare hex string is intentionally not matched), Klaviyo private API keys (`pk_...` plus exactly 34 lowercase hex characters, or a 6-character account segment, an underscore and exactly 34 lowercase hex characters), Braze REST API keys (a UUID, only behind a `braze` identifier and an assignment separator; a bare UUID is intentionally not matched), Etsy access tokens (exactly 24 lowercase alphanumeric characters, only behind an `etsy` identifier and an assignment separator; a bare 24-character string is intentionally not matched), Mattermost access tokens (exactly 26 lowercase alphanumeric characters, only behind a `mattermost` identifier and an assignment separator; a bare 26-character string is intentionally not matched), ImageKit private API keys (`private_...` plus 20 or more alphanumeric characters; the client-safe `public_...` form is intentionally not matched), Postmark API tokens (a UUID, only behind a `postmark` identifier and an assignment separator; a bare UUID is intentionally not matched), Ably API keys (an `<app id>.<key id>:<key value>` triple with 6-character URL-safe ID segments and a long URL-safe secret), Lob secret API keys (`live_...` / `test_...` plus exactly 35 lowercase hex characters; the publishable `[env]_pub...` forms are intentionally not matched), Finnhub access tokens (exactly 20 lowercase alphanumeric characters, only behind a `finnhub` identifier and an assignment separator; a bare 20-character string is intentionally not matched), Twitch API tokens (exactly 30 lowercase alphanumeric characters, only behind a `twitch` identifier and an assignment separator; a bare 30-character string is intentionally not matched), MessageBird access keys (exactly 25 lowercase alphanumeric characters, only behind a `messagebird` identifier and an assignment separator; a bare 25-character string is intentionally not matched), Flickr access tokens (exactly 32 lowercase alphanumeric characters, only behind a `flickr` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Cisco Meraki API keys (exactly 40 lowercase hex characters, only behind a `meraki` identifier and an assignment separator; a bare 40-hex string is intentionally not matched), WakaTime API keys (`waka_...` plus a UUID body; the bare legacy UUID form is intentionally not matched), Coinbase access tokens (exactly 64 lowercase alphanumeric / underscore / hyphen characters, only behind a `coinbase` identifier and an assignment separator; a bare 64-character string is intentionally not matched), Gitter access tokens (exactly 40 lowercase alphanumeric / underscore / hyphen characters, only behind a `gitter` identifier and an assignment separator; a bare 40-character string is intentionally not matched), Confluent secret keys (exactly 64 alphanumeric characters, only behind a `confluent` identifier and an assignment separator; a bare 64-character string is intentionally not matched), New Relic browser API tokens (`NRJS-...` plus exactly 19 lowercase hex characters; the `NRAK-...` user API key form is covered separately), Bitwarden Secrets Manager access tokens (`0.` plus a UUID, a dot, a long alphanumeric segment, a colon and a base64 segment, as shown in Bitwarden's official access-token example), Jenkins API tokens (the modern `11` plus exactly 32 lowercase hex characters, only behind a `jenkins` identifier and an assignment separator; a bare 34-hex string is intentionally not matched), Kraken API keys (80 to 90 base64-like characters, only behind a `kraken` identifier and an assignment separator; a bare long base64-like string is intentionally not matched), Sumo Logic access tokens (exactly 64 lowercase alphanumeric characters, only behind a `sumo` / `sumologic` identifier and an assignment separator; a bare 64-character string is intentionally not matched), OneSignal API keys (`os_v2_app_...` / `os_v2_org_...` plus a long body; the legacy bare-UUID REST key form is intentionally not matched), Sidekiq contribsys credentials in gem-server URLs (`https://<8 hex>:<8 hex>@gems.contribsys.com` / `enterprise.contribsys.com`; a bare hex pair is intentionally not matched), ClickHouse Cloud API secret keys (`4b1d` plus exactly 38 alphanumeric characters), MaxMind license keys (a 6-character segment, an underscore, a 29-character segment and the fixed `_mmk` suffix), Plaid secret keys (exactly 30 alphanumeric characters, only behind a `plaid` identifier and an assignment separator; a bare 30-character string and the 24-character Plaid client ID are intentionally not matched), Travis CI access tokens (exactly 22 alphanumeric characters, only behind a `travis` identifier and an assignment separator; a bare 22-character string is intentionally not matched), Intra42 client secrets (`s-s4t2ud-...` / `s-s4t2af-...` plus exactly 64 hex characters), Finicity API tokens (exactly 32 lowercase hex characters, only behind a `finicity` identifier and an assignment separator; a bare hex string is intentionally not matched), Authress service client access keys (a `sc_...` / `ext_...` / `scauth_...` / `authress_...` client segment, a short key-id segment, an `acc_...` account segment and a long signature segment, joined by dots), DroneCI access tokens (exactly 32 alphanumeric characters, only behind a `droneci` identifier and an assignment separator; a bare 32-character string is intentionally not matched), OpenShift user tokens (`sha256~...` plus exactly 43 word / hyphen characters), Azure AD client secrets (three word / tilde / dot characters, a digit, the `Q~` marker and 31 to 34 word / tilde / dot / hyphen characters), LinkedIn client secrets (exactly 16 alphanumeric characters, only behind a `linkedin` / `linked_in` / `linked-in` identifier and an assignment separator; a bare 16-character string and the 14-character client ID are intentionally not matched), Facebook app secrets (exactly 32 lowercase hex characters, only behind a `facebook` identifier and an assignment separator; a bare hex string is intentionally not matched), Beamer API tokens (`b_...` plus exactly 44 lowercase alphanumeric / `=` / `_` / `-` characters, only behind a `beamer` identifier and an assignment separator; a bare `b_...` string is intentionally not matched), Yandex API keys (`AQVN...` plus 35 to 38 word / hyphen characters, only behind a `yandex` identifier and an assignment separator; a bare `AQVN...` string is intentionally not matched), DigitalOcean OAuth refresh tokens (`dor_v1_...` plus exactly 64 lowercase hex characters), Artifactory reference tokens (`cmVmd...` plus exactly 59 alphanumeric characters), Trello access tokens (exactly 32 alphanumeric / hyphen characters, only behind a `trello` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Squarespace access tokens (a UUID, only behind a `squarespace` identifier and an assignment separator; a bare UUID is intentionally not matched), JFrog API keys (exactly 73 alphanumeric characters, only behind a `jfrog` identifier and an assignment separator; a bare 73-character string is intentionally not matched), KuCoin access tokens (exactly 24 lowercase hex characters, only behind a `kucoin` identifier and an assignment separator; a bare hex string is intentionally not matched), FreshBooks access tokens (exactly 64 lowercase alphanumeric characters, only behind a `freshbooks` identifier and an assignment separator; a bare 64-character string is intentionally not matched), KuCoin secret keys (a UUID, only behind a `kucoin` identifier and an assignment separator; a bare UUID is intentionally not matched), Bittrex access tokens (exactly 32 alphanumeric characters, only behind a `bittrex` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Looker client secrets (exactly 24 alphanumeric characters, only behind a `looker` identifier and an assignment separator; a bare 24-character string and the 20-character client ID are intentionally not matched), Dropbox long-lived API tokens (11 alphanumeric characters, the fixed `AAAAAAAAAA` marker and 43 characters of `[a-z0-9\-_=]`, only behind a `dropbox` identifier and an assignment separator; a bare token string is intentionally not matched), Bitbucket client secrets (exactly 64 extended alphanumeric characters, only behind a `bitbucket` identifier and an assignment separator; a bare 64-character string and the 32-character client ID are intentionally not matched), Twitter API secrets (exactly 50 alphanumeric characters, only behind a `twitter` identifier and an assignment separator; a bare 50-character string is intentionally not matched), Contentful delivery API tokens (exactly 43 characters of `[a-z0-9\-_=]`, only behind a `contentful` identifier and an assignment separator; the `CFPAT-...` personal access token form is covered separately), Discord client secrets (exactly 32 extended alphanumeric characters, only behind a `discord` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Cloudflare Global API keys (exactly 37 lowercase hex characters, only behind a `cloudflare` identifier and an assignment separator; a bare 37-hex string is intentionally not matched), Asana client secrets (exactly 32 lowercase alphanumeric characters, only behind an `asana` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Alibaba Cloud secret keys (exactly 30 lowercase alphanumeric characters, only behind an `alibaba` identifier and an assignment separator; a bare 30-character string is intentionally not matched), Cloudflare Origin CA keys (`v1.0-...` plus exactly 24 lowercase hex characters, a hyphen and exactly 146 lowercase hex characters), New Relic Insights insert keys (`NRII-...` plus exactly 32 lowercase alphanumeric / hyphen characters; the `NRAK-...` user API key and `NRJS-...` browser token forms are covered separately), 1Password secret keys (`A3-...` plus hyphen-separated uppercase alphanumeric segments of 6, 11 (or 6+5), 5, 5 and 5 characters; the `ops_...` service-account token form is covered separately), Adafruit API keys (exactly 32 lowercase alphanumeric / underscore / hyphen characters, only behind an `adafruit` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Heroku API keys v1 (a bare UUID, only behind a `heroku` identifier and an assignment separator; a bare UUID is intentionally not matched and the `HRKU-AA...` v2 form is covered separately), Linear client secrets (exactly 32 lowercase hex characters, only behind a `linear` identifier and an assignment separator; a bare hex string is intentionally not matched), Bugsnag API keys (exactly 32 lowercase hex characters, only behind a `bugsnag` identifier and an assignment separator; a bare hex string is intentionally not matched), Rollbar access tokens (the legacy / v1 form of exactly 32 lowercase hex characters, only behind a `rollbar` identifier and an assignment separator; the longer v2 form and a bare hex string are intentionally not matched), GitLab pipeline trigger tokens (`glptt-...` plus exactly 40 lowercase hex characters), JFrog identity tokens (exactly 64 lowercase alphanumeric characters, only behind a `jfrog` / `artifactory` identifier and an assignment separator; a bare 64-character string is intentionally not matched), GitLab Kubernetes Agent tokens (`glagent-...` plus exactly 50 word / hyphen / underscore characters), Settlemint application access tokens (`sm_aat_...` plus exactly 16 alphanumeric characters), GitLab session cookies (`_gitlab_session=...` plus exactly 32 lowercase alphanumeric characters), Settlemint personal access tokens (`sm_pat_...` plus exactly 16 alphanumeric characters), GitLab feature flag client tokens (`glffct-...` plus exactly 20 word / hyphen characters), Settlemint service access tokens (`sm_sat_...` plus exactly 16 alphanumeric characters), AWS Bedrock long-lived API keys (`ABSK...` plus 109 to 269 base64 characters and optional padding), GitLab runner registration tokens (`GR1348941...` plus exactly 20 word / hyphen characters), Plaid API tokens (`access-sandbox-...` / `access-development-...` / `access-production-...` plus a UUID body), Sumo Logic access IDs (exactly `su` plus 12 alphanumeric characters, only behind a `sumo` / `sumologic` identifier and an assignment separator; a bare 14-character string is intentionally not matched), AWS Bedrock short-lived API keys (`bedrock-api-key-...` plus a long base64 body; the long-lived `ABSK...` form is covered separately), Mailgun webhook signing keys (exactly 32 characters of `[a-h0-9]`, a hyphen, 8 and 8 more of the same, only behind a `mailgun` identifier and an assignment separator; a bare string is intentionally not matched), Iterable API keys (exactly 32 lowercase hex characters, only behind an `iterable` identifier and an assignment separator; a bare hex string is intentionally not matched), Alchemy API keys (`alcht_...` plus a long alphanumeric body; the older bare 32-character form is intentionally not matched), Finicity client secrets (exactly 20 lowercase alphanumeric characters, only behind a `finicity` identifier and an assignment separator; a bare 20-character string is intentionally not matched), Twitter access tokens (15 to 25 digits, a hyphen and 20 to 40 alphanumeric characters, only behind a `twitter` identifier and an assignment separator; a bare token string is intentionally not matched), Vercel access tokens (exactly 24 alphanumeric characters, only behind a `vercel` identifier and an assignment separator; a bare 24-character string is intentionally not matched), Railway API tokens (a UUID, only behind a `railway` identifier and an assignment separator; a bare UUID is intentionally not matched), Webflow API tokens (exactly 64 lowercase hex characters, only behind a `webflow` identifier and an assignment separator; a bare 64-hex string is intentionally not matched), Todoist API tokens (exactly 40 lowercase hex characters, only behind a `todoist` identifier and an assignment separator; a bare 40-hex string is intentionally not matched), PrivateAI API tokens (exactly 32 lowercase alphanumeric characters, only behind a `privateai` / `private_ai` / `private-ai` identifier and an assignment separator; a bare 32-character string is intentionally not matched), New York Times API access tokens (exactly 32 characters of `[a-z0-9=_-]`, only behind a `nytimes` identifier and an assignment separator; a bare 32-character string is intentionally not matched), Twitter bearer tokens (22 `A` characters plus 80 to 100 alphanumeric / `%` characters, only behind a `twitter` identifier and an assignment separator; a bare token string is intentionally not matched), Facebook page access tokens (`EAA...` plus 100 or more alphanumeric characters; the `EAACEdEose0cBA...` user access token form is covered separately), JSON Web Tokens
(`eyJ…`), PEM private key
headers (`-----BEGIN … PRIVATE KEY-----`), `Bearer` tokens, and generic
assignments with long values — `api_key` / `password` / `secret` / `token`,
including prefixed names such as `OPENAI_API_KEY`, `*_TOKEN` and
`api_token` *(token-style names were a measured miss in v0.1.1, fixed in
v0.2)*.

Exit codes: `0` = nothing found, `1` = findings present, `2` = error.
The exit code makes it easy to wire into scripts and periodic checks.

### Baseline

Save an initial scan and then show only new findings in later scans:

```bash
python3 trace_leftover.py --write-baseline baseline.json
python3 trace_leftover.py --baseline baseline.json
python3 trace_leftover.py --baseline baseline.json --json
```

`--write-baseline` creates a new file and refuses to overwrite an existing
file. It still displays the initial findings and returns the usual exit code.
With `--baseline`, counts, output and exit code reflect only new findings;
scan and skipped-file counts still describe the entire scan. The options are
mutually exclusive. To refresh a baseline, write to a new file. Check for
skipped files before relying on a baseline, since they cannot be recorded.

The JSON format is `{"version": 1, "findings": [{"path": "...",
"pattern": "...", "sha256": "..."}]}`. Each entry identifies a distinct
matched value by its path relative to `--home` (using `/` separators), pattern
name, and lowercase SHA-256 digest of the matched bytes. Repeated occurrences
of the same value in the same file and pattern are treated as one known
finding; the same value in a different file or pattern is new. Changing the
scan scope with `--only` changes what gets recorded. No full or masked secret
values are stored, but hashes can be guessed for low-entropy values, and
paths can be sensitive, so protect the baseline file accordingly.

Tests (fixtures are generated at runtime from fragments — no real or
complete dummy secrets exist in this repository):

```bash
python3 tests/run_tests.py
```

## Status

v0.2 in development — adds Gemini CLI coverage, token-style assignment
detection and a summary line at the top of the human-readable output.
v0.1.1 released — covers the Codex CLI and Claude Code scanners; other
agents may follow.
CI runs the test suite on Linux, Windows and macOS, and the tool can be
installed with pip as the `trace-leftover` command.

---

*Built by [Digital Basement](https://github.com/dgtlchika) — measured, not guessed.*
