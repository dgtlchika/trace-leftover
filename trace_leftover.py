#!/usr/bin/env python3
"""trace-leftover: read-only scanner for secret-like leftovers in AI agent
session records (Codex CLI / Claude Code / Gemini CLI /
Antigravity CLI / Grok Build / Cursor / claude-mem).

Why: AI coding agents keep full session records on disk. A secret pasted
into a session can remain there in plaintext even after the session is
"deleted" from the UI (measured 2026-11-29: a marker pasted into Codex CLI
survived `codex delete` in the SQLite databases, including WAL).

Guarantees:
- Read-only: this tool never modifies, moves or deletes anything it scans.
- Offline: no network access, standard library only.
- Masked output: findings are shown as first 4 + last 2 characters only.
  Full secret values are never printed.

Exit codes: 0 = no findings, 1 = findings present, 2 = usage/runtime error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# --------------------------------------------------------------------------
# Detection patterns (bytes regexes; session records are scanned as raw
# bytes so SQLite pages and WAL frames are covered too).
# Each entry: (name, compiled pattern, group index of the secret value)
# --------------------------------------------------------------------------
PATTERNS: list[tuple[str, re.Pattern[bytes], int]] = [
    (
        "cloudmonkey_apikey",
        re.compile(rb"(?im)^[ \t]*apikey[ \t]*=[ \t]*([^\s](?:[^\r\n]*[^\s])?)[ \t]*\r?$"),
        1,
    ),
    (
        "cloudmonkey_secretkey",
        re.compile(rb"(?im)^[ \t]*secretkey[ \t]*=[ \t]*([^\s](?:[^\r\n]*[^\s])?)[ \t]*\r?$"),
        1,
    ),
    (
        "cloudmonkey_password",
        re.compile(rb"(?im)^[ \t]*password[ \t]*=[ \t]*([^\s](?:[^\r\n]*[^\s])?)[ \t]*\r?$"),
        1,
    ),
    (
        "anthropic_api_key",
        re.compile(rb"sk-ant-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        "openai_api_key",
        re.compile(rb"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        "github_token_classic",
        re.compile(rb"ghp_[A-Za-z0-9]{36,}"),
        0,
    ),
    (
        "github_token_fine_grained",
        re.compile(rb"github_pat_[A-Za-z0-9_]{22,}"),
        0,
    ),
    (
        # GitHub's other documented token prefixes: gho_ (OAuth access
        # token), ghu_ (user-to-server), ghs_ (server-to-server) and
        # ghr_ (refresh token). Only ghp_ and github_pat_ were covered,
        # so an OAuth or GitHub App token pasted into a session record
        # surfaced only if it happened to sit behind a Bearer prefix or
        # a named assignment.
        "github_token_other",
        re.compile(rb"gh[ousr]_[A-Za-z0-9]{36,}"),
        0,
    ),
    (
        "aws_access_key_id",
        re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        0,
    ),
    (
        "slack_token",
        re.compile(rb"xox[baprs]-[A-Za-z0-9\-]{10,}"),
        0,
    ),
    (
        "google_api_key",
        re.compile(rb"AIza[0-9A-Za-z_\-]{35}"),
        0,
    ),
    (
        "gitlab_token",
        re.compile(rb"glpat-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        "huggingface_token",
        re.compile(rb"hf_[A-Za-z0-9]{30,}"),
        0,
    ),
    (
        # xAI API keys are a bare "xai-" prefix followed by a long
        # alphanumeric body. Grok Build is one of this tool's targets
        # and its session records are exactly where an xAI key gets
        # pasted, yet no pattern above names the format -- it only
        # surfaced behind a "Bearer" prefix or a named assignment.
        "xai_api_key",
        re.compile(rb"xai-[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # npm access tokens are "npm_" followed by exactly 36
        # alphanumeric characters. Publishing flows run inside agent
        # sessions, so the token lands in transcripts and shell
        # snapshots; again, only the Bearer / assignment fallbacks
        # could catch one before.
        "npm_token",
        re.compile(rb"npm_[A-Za-z0-9]{36}"),
        0,
    ),
    (
        # Stripe secret and restricted keys are "sk_live_" / "sk_test_" /
        # "rk_live_" / "rk_test_" plus a long alphanumeric body. Payment
        # work runs inside agent sessions (checkout, webhooks, refunds),
        # so these land in transcripts; the OpenAI pattern requires
        # "sk-" with a hyphen, so the underscore form was only caught
        # behind a Bearer prefix or a named assignment.
        "stripe_secret_key",
        re.compile(rb"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}"),
        0,
    ),
    (
        # Stripe webhook signing secrets are "whsec_" plus a long
        # alphanumeric body, pasted when wiring up webhook endpoints.
        "stripe_webhook_secret",
        re.compile(rb"whsec_[A-Za-z0-9]{24,}"),
        0,
    ),
    (
        # SendGrid API keys are "SG." plus a 22-character segment, a
        # dot, and a 43-character segment. Mail-sending work runs
        # inside agent sessions, so a key pasted into a transcript
        # only surfaced behind a "Bearer" prefix or a named
        # assignment before.
        "sendgrid_api_key",
        re.compile(rb"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
        0,
    ),
    (
        # PyPI API tokens are macaroons serialised as "pypi-" plus a
        # long base64url body. Publishing flows (twine upload) run
        # inside agent sessions, so the token lands in transcripts
        # and shell snapshots; again, only the fallbacks caught one.
        "pypi_token",
        re.compile(rb"pypi-[A-Za-z0-9_\-]{50,}"),
        0,
    ),
    (
        # Groq API keys are "gsk_" plus a long alphanumeric body.
        # Inference work runs inside agent sessions, so a key pasted
        # into a transcript only surfaced behind a "Bearer" prefix or
        # a named assignment before.
        "groq_api_key",
        re.compile(rb"gsk_[A-Za-z0-9]{48,}"),
        0,
    ),
    (
        # Perplexity API keys are "pplx-" plus a long alphanumeric
        # body. Search/research flows run inside agent sessions, so
        # the same fallback-only gap applied.
        "perplexity_api_key",
        re.compile(rb"pplx-[A-Za-z0-9]{40,}"),
        0,
    ),
    (
        # Replicate API tokens are "r8_" plus a long alphanumeric
        # body. Model-running work runs inside agent sessions, so a
        # token pasted into a transcript only surfaced behind a
        # "Bearer" prefix or a named assignment before.
        "replicate_api_token",
        re.compile(rb"r8_[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # Resend API keys are "re_" plus a long alphanumeric /
        # underscore body. Mail-sending work runs inside agent
        # sessions, so the same fallback-only gap applied.
        "resend_api_key",
        re.compile(rb"re_[A-Za-z0-9_]{24,}"),
        0,
    ),
    (
        # Linear API keys are "lin_api_" plus a long alphanumeric
        # body. Issue-tracking work runs inside agent sessions (often
        # via MCP), so a key pasted into a transcript only surfaced
        # behind a "Bearer" prefix or a named assignment before.
        "linear_api_key",
        re.compile(rb"lin_api_[A-Za-z0-9]{40,}"),
        0,
    ),
    (
        # Notion integration tokens (current format) are "ntn_"
        # plus a numeric workspace segment, an underscore and a long
        # alphanumeric body. Note-taking / docs work runs inside
        # agent sessions, so the same fallback-only gap applied.
        "notion_integration_token",
        re.compile(rb"ntn_[0-9]+_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Twilio API key SIDs are "SK" plus 32 lowercase hex chars.
        # SMS / voice work runs inside agent sessions, so a key pasted
        # into a transcript only surfaced behind a "Bearer" prefix or
        # a named assignment before.
        "twilio_api_key",
        re.compile(rb"SK[0-9a-f]{32}"),
        0,
    ),
    (
        # Discord webhook URLs embed the credential in the path:
        # /api/webhooks/<numeric id>/<long token>. Notification
        # wiring runs inside agent sessions, and the URL alone --
        # with no assignment or Bearer prefix -- grants posting, so
        # a pasted webhook URL was missed entirely before.
        "discord_webhook_url",
        re.compile(
            rb"https://(?:canary\.|ptb\.)?discord(?:app)?\.com"
            rb"/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_\-]{60,}"
        ),
        0,
    ),
    (
        # Slack incoming-webhook URLs embed the credential in the
        # path: /services/<team>/<channel>/<token>. Like the Discord
        # webhook, the URL alone -- with no assignment or Bearer
        # prefix -- grants posting, so a pasted webhook URL was
        # missed entirely before.
        "slack_webhook_url",
        re.compile(
            rb"https://hooks\.slack\.com/services/"
            rb"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}"
        ),
        0,
    ),
    (
        # Telegram bot tokens are "<bot id>:<35-char base64url-ish
        # secret>". Bot wiring runs inside agent sessions, so a token
        # pasted into a transcript only surfaced behind a named
        # assignment before (the colon form matches no other pattern).
        "telegram_bot_token",
        re.compile(rb"[0-9]{8,10}:[A-Za-z0-9_\-]{35}"),
        0,
    ),
    (
        # NATS NKey seeds are 58 characters: "S" plus a
        # type letter (U user / A account / O operator /
        # P cluster / C server) plus 56 base32 (A-Z2-7)
        # characters. Per the NATS documentation
        # (verified 2026-12-13), a credentials (.creds)
        # file concatenates the user JWT with the
        # private NKey seed under a "BEGIN USER NKEY
        # SEED" marker, and the seed alone can sign and
        # prove identity, so NKEYs are treated as
        # secrets. Messaging wiring runs inside agent
        # sessions, so a seed pasted into a transcript
        # only surfaced behind a named assignment
        # before. Public NKeys are 56 characters and do
        # not start with "S", so they do not match.
        "nats_nkey_seed",
        re.compile(rb"S[UAOPC][A-Z2-7]{56}"),
        0,
    ),
    (
        # Database / broker connection URLs embed the password in the
        # userinfo: scheme://user:password@host. Agent sessions
        # routinely set DATABASE_URL / REDIS_URL and paste connection
        # strings while wiring up an app, and the URL alone grants
        # access. The password segment is required, so a bare
        # scheme://host or scheme://user@host does not fire.
        "database_connection_url",
        re.compile(
            rb"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)"
            rb"://[A-Za-z0-9._\-]{1,64}:[A-Za-z0-9._\-~%]{8,}@"
            rb"[A-Za-z0-9.\-]"
        ),
        0,
    ),
    (
        # Shopify access tokens are a prefix naming the token type
        # (shpat_ = admin API access token, shpca_ = customer access
        # token, shppa_ = storefront access token, shpss_ = shared
        # secret) plus 32 lowercase hex chars. Store work runs inside
        # agent sessions (theme / product / order APIs), so a token
        # pasted into a transcript only surfaced behind a Bearer
        # prefix or a named assignment before.
        "shopify_access_token",
        re.compile(rb"(?:shpat|shpca|shppa|shpss)_[0-9a-f]{32}"),
        0,
    ),
    (
        # DigitalOcean personal access tokens are "dop_v1_" plus 64
        # lowercase hex chars. Infrastructure work runs inside agent
        # sessions (droplet / DNS / Spaces wiring), so the same
        # fallback-only gap applied.
        "digitalocean_token",
        re.compile(rb"dop_v1_[0-9a-f]{64}"),
        0,
    ),
    (
        # Grafana service account tokens are "glsa_" plus a long
        # alphanumeric body. Dashboard / alerting work runs inside
        # agent sessions, so a token pasted into a transcript only
        # surfaced behind a Bearer prefix or a named assignment before.
        "grafana_service_account_token",
        re.compile(rb"glsa_[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # HashiCorp Vault tokens carry a type prefix: "hvs." for
        # service tokens and "hvb." for batch tokens, followed by a
        # long body. Secrets wiring runs inside agent sessions, so the
        # same fallback-only gap applied.
        "hashicorp_vault_token",
        re.compile(rb"hv[bs]\.[A-Za-z0-9_\-]{24,}"),
        0,
    ),
    (
        # Sentry auth tokens carry a type prefix (Sentry docs,
        # "Token and Credential Formats"): "sntryu_" plus 64
        # lowercase hex chars for personal auth tokens, and
        # "sntrys_" plus a base64 payload segment, an underscore
        # and a 43-char segment for organization auth tokens.
        # Release / CI wiring runs inside agent sessions, so a
        # token pasted into a transcript only surfaced behind a
        # Bearer prefix or a named assignment before.
        "sentry_auth_token",
        re.compile(
            rb"sntryu_[a-f0-9]{64}"
            rb"|sntrys_[A-Za-z0-9+/=]+_[A-Za-z0-9+/]{43}"
        ),
        0,
    ),
    (
        # Doppler tokens carry a "dp." prefix naming the token
        # kind -- ct (CLI) / pt (personal) / sa (service account)
        # / scim / audit -- followed by a 40-44 char body; service
        # tokens are "dp.st." with an optional config slug segment
        # before the body (Doppler's published Auth Token Formats).
        # Secrets-injection work runs inside agent sessions, so
        # the same fallback-only gap applied.
        "doppler_token",
        re.compile(
            rb"dp\.(?:ct|pt|sa|scim|audit|st(?:\.[a-z0-9_\-]{2,35})?)"
            rb"\.[A-Za-z0-9]{40,44}"
        ),
        0,
    ),
    (
        # PlanetScale tokens carry a prefix naming the kind:
        # "pscale_tkn_" for service tokens and "pscale_oauth_" for
        # OAuth tokens (PlanetScale docs: a service token value
        # "starts with pscale_tkn_"), followed by a long body.
        # Database work runs inside agent sessions -- PlanetScale
        # even documents service tokens for headless agents / MCP --
        # so the same fallback-only gap applied.
        "planetscale_token",
        re.compile(rb"pscale_(?:tkn|oauth)_[A-Za-z0-9_\-]{32,}"),
        0,
    ),
    (
        # Square credentials carry a "sq0" prefix naming the kind:
        # "sq0atp-" for personal / production access tokens and
        # "sq0csp-" for OAuth application secrets, followed by a
        # 22+ char body. Payment / storefront work runs inside
        # agent sessions, so the same fallback-only gap applied.
        "square_token",
        re.compile(rb"sq0(?:atp|csp)-[A-Za-z0-9_\-]{22,}"),
        0,
    ),
    (
        # Tailscale credentials carry a "tskey-" prefix naming the
        # kind: "tskey-api-" for API access tokens, "tskey-auth-"
        # for auth keys and "tskey-client-" for OAuth client secrets
        # (Tailscale API documentation: each is "identifiable by
        # the prefix"). Network wiring runs inside agent sessions,
        # so the same fallback-only gap applied.
        "tailscale_token",
        re.compile(rb"tskey-(?:api|auth|client)-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Supabase personal access tokens are "sbp_" plus a long
        # body (the classic form the Supabase CLI validates is
        # "sbp_" plus 40 hex chars, with optional "oauth_" / "v0_"
        # infixes). Management-API / MCP wiring runs inside agent
        # sessions -- the token is the standard credential in MCP
        # configs -- so the same fallback-only gap applied.
        "supabase_access_token",
        re.compile(rb"sbp_(?:oauth_|v0_)?[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # LangSmith API keys carry an "lsv2_" prefix naming the kind:
        # "lsv2_pt_" for personal access tokens, "lsv2_sk_" for
        # service keys and "lsv2_tr_" for tracing keys (LangChain
        # documentation: a LangSmith API key "starts with lsv2_",
        # with PATs prefixed lsv2_pt_ and service keys lsv2_sk_),
        # followed by a long body (the PAT form is a hex block, an
        # underscore and a shorter hex block). Tracing / evaluation
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "langsmith_api_key",
        re.compile(rb"lsv2_(?:pt|sk|tr)_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Figma personal access tokens are "figd_" plus a long
        # alphanumeric / underscore body (Figma's own token
        # guidance: a personal access token starts with "figd_"
        # and is shown only once). Design work runs inside agent
        # sessions -- the Figma MCP servers take exactly this
        # token as FIGMA_ACCESS_TOKEN -- so the same fallback-only
        # gap applied.
        "figma_personal_access_token",
        re.compile(rb"figd_[A-Za-z0-9_\-]{30,}"),
        0,
    ),
    (
        # Pinecone API keys carry a "pcsk_" prefix: a short
        # alphanumeric block, an underscore and a long block
        # (the format detectors document for current keys);
        # Pinecone's own API docs say new keys use the format
        # "pckey_<public-label>_<unique-key>". Vector-database /
        # RAG wiring runs inside agent sessions, so a key pasted
        # into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before.
        "pinecone_api_key",
        re.compile(
            rb"pcsk_[A-Za-z0-9]{5,6}_[A-Za-z0-9]{40,}"
            rb"|pckey_[A-Za-z0-9_\-]{20,}"
        ),
        0,
    ),
    (
        # PostHog private keys carry a "phx_" prefix (personal API
        # keys) or a "phs_" prefix (project secret keys), each plus
        # a long alphanumeric body; PostHog's own docs name these
        # two as the private key types. The project token ("phc_")
        # is public by design -- it ships in frontend snippets --
        # so it is deliberately NOT matched. Analytics wiring runs
        # inside agent sessions, so a personal key pasted into a
        # transcript only surfaced behind a "Bearer" prefix or a
        # named assignment before.
        "posthog_api_key",
        re.compile(rb"ph[xs]_[A-Za-z0-9]{30,}"),
        0,
    ),
    (
        # New Relic user API keys are "NRAK-" plus a 27-character
        # alphanumeric body (New Relic's own docs: most user keys
        # begin with the prefix "NRAK-"; the NerdGraph API expects
        # exactly this key type in the Api-Key header).
        # Observability wiring runs inside agent sessions, so a key
        # pasted into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before.
        "new_relic_user_api_key",
        re.compile(rb"NRAK-[A-Za-z0-9]{27,}"),
        0,
    ),
    (
        # Databricks personal access tokens are "dapi" plus exactly
        # 32 lowercase hex characters, with an optional "-<digit>"
        # suffix some workspaces append (the Databricks token format
        # documented in detector references and the AWS Secrets
        # Manager DatabricksPAT rotation docs). Data / ML work runs
        # inside agent sessions, so a token pasted into a transcript
        # only surfaced behind a "Bearer" prefix or a named
        # assignment before.
        "databricks_token",
        re.compile(rb"dapi[0-9a-f]{32}(?:-[0-9])?"),
        0,
    ),
    (
        # Render API keys are "rnd_" plus a long alphanumeric body
        # (Render's own examples and client docs show the
        # "rnd_xxxx..." form). Deploy / hosting work runs inside
        # agent sessions, so a key pasted into a transcript only
        # surfaced behind a "Bearer" prefix or a named assignment
        # before.
        "render_api_key",
        re.compile(rb"rnd_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Cloudinary environment URLs embed the API secret in the
        # userinfo: cloudinary://<api_key>:<api_secret>@<cloud_name>
        # (Cloudinary's docs define CLOUDINARY_URL in exactly this
        # form). The secret segment is required, so a bare
        # cloudinary://<cloud_name> reference does not fire. Media
        # wiring runs inside agent sessions, and the URL alone --
        # with no assignment -- grants signed API access, so a
        # pasted URL was missed entirely before.
        "cloudinary_url",
        re.compile(
            rb"cloudinary://[A-Za-z0-9_\-]{8,}:[A-Za-z0-9_\-]{16,}"
            rb"@[A-Za-z0-9_\-]"
        ),
        0,
    ),
    (
        # Atlassian API tokens start with the distinctive "ATATT"
        # prefix (scoped tokens are documented as starting with
        # "ATATT", and the common classic form is "ATATT3xFfGF0...").
        # Jira / Confluence / Bitbucket wiring runs inside agent
        # sessions, so a token pasted into a transcript only surfaced
        # behind a "Bearer" prefix or a named assignment before.
        "atlassian_api_token",
        re.compile(rb"ATATT[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Airtable personal access tokens are "pat" plus a
        # 14-character identifier, a dot, and a long secret segment
        # (Airtable's token format, shown once at creation). No
        # pattern named this format, so a pasted PAT only surfaced
        # behind a "Bearer" prefix or a named assignment -- even
        # though base automation runs inside agent sessions.
        "airtable_personal_access_token",
        re.compile(rb"pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{40,}"),
        0,
    ),
    (
        # Buildkite API access tokens carry the "bkua_" prefix
        # (Buildkite's token security docs list the prefix and note
        # GitHub secret scanning recognises it). CI wiring runs
        # inside agent sessions, so a pasted token only surfaced
        # behind a "Bearer" prefix or a named assignment before.
        "buildkite_api_token",
        re.compile(rb"bkua_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Sourcegraph access tokens begin with "sgp_", optionally
        # followed by a 16-hex instance identifier or "local" and an
        # underscore, then a 40-hex body (Sourcegraph changelog /
        # gitleaks rule). Editor and search tooling runs inside
        # agent sessions, so a pasted token only surfaced behind a
        # "Bearer" prefix or a named assignment before.
        "sourcegraph_access_token",
        re.compile(
            rb"sgp_(?:[0-9a-fA-F]{16}_|local_)?[0-9a-fA-F]{40}"
        ),
        0,
    ),
    (
        # OpenRouter API keys are "sk-or-v1-" plus exactly 64
        # lowercase hex characters (OpenRouter's authentication
        # docs give the format and the 73-character total). LLM
        # gateway work runs inside agent sessions, so a key pasted
        # into a transcript only surfaced under the generic OpenAI
        # pattern or behind a named assignment before.
        "openrouter_api_key",
        re.compile(rb"sk-or-v1-[0-9a-f]{64}"),
        0,
    ),
    (
        # Tavily API keys start with "tvly-" (development keys use
        # "tvly-dev-"), followed by a long alphanumeric body.
        # Web-search wiring runs inside agent sessions, so a key
        # pasted into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before.
        "tavily_api_key",
        re.compile(rb"tvly-(?:dev-)?[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Firecrawl API keys start with "fc-" (the prefix shown in
        # Firecrawl's own introduction docs, e.g. "fc-123456789"),
        # followed by a long alphanumeric body. Web-scraping wiring
        # runs inside agent sessions, so a key pasted into a
        # transcript only surfaced behind a "Bearer" prefix or a
        # named assignment before.
        "firecrawl_api_key",
        re.compile(rb"fc-[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # Postman API keys start with "PMAK-", followed by two
        # lowercase-hex segments separated by a hyphen. API testing
        # runs inside agent sessions, so a key pasted into a
        # transcript only surfaced behind a named assignment before.
        "postman_api_key",
        re.compile(rb"PMAK-[0-9a-f]{24}-[0-9a-f]{20,}"),
        0,
    ),
    (
        # Brevo API v3 keys are "xkeysib-" plus a long body, and
        # its SMTP keys are "xsmtpsib-" plus a long body. Mail
        # sending work runs inside agent sessions, so a key pasted
        # into a transcript only surfaced behind a "Bearer" prefix
        # or a named assignment before.
        "brevo_api_key",
        re.compile(rb"(?:xkeysib|xsmtpsib)-[A-Za-z0-9_\-]{32,}"),
        0,
    ),
    (
        # Mailchimp API keys are exactly 32 lowercase hex chars,
        # a hyphen, and a data-centre suffix such as "us6" or
        # "eu10"; the suffix is part of the key. Mail work runs
        # inside agent sessions, so the same fallback-only gap
        # applied. The suffix requirement keeps a bare 32-char
        # hex string (an MD5-shaped value) from firing.
        "mailchimp_api_key",
        re.compile(rb"[0-9a-f]{32}-(?:us|eu)[0-9]{1,2}\b"),
        0,
    ),
    (
        # HubSpot private app tokens are "pat-" plus a region code
        # ("na1" for North America, "eu1" for the EU) and a UUID
        # body. CRM wiring runs inside agent sessions, so a token
        # pasted into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before. The Airtable pattern
        # also starts with "pat" but is "pat<14 chars>.<secret>"
        # with no hyphen or region code, so the two do not overlap.
        "hubspot_private_app_token",
        re.compile(
            rb"pat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}"
            rb"-[0-9a-f]{4}-[0-9a-f]{12}"
        ),
        0,
    ),
    (
        # SonarQube / SonarCloud tokens carry a prefix naming the
        # kind (since SonarQube 9.5): "squ_" for user tokens,
        # "sqp_" for project analysis tokens and "sqa_" for global
        # analysis tokens, each followed by a 40-char hex body
        # (AWS Secrets Manager's SonarQube token docs name the
        # same three prefixes). Code-quality wiring runs inside
        # agent sessions, so the same fallback-only gap applied.
        "sonar_token",
        re.compile(rb"sq[upa]_[0-9a-f]{40}"),
        0,
    ),
    (
        # 1Password service account tokens are "ops_" plus a long
        # base64url body (the token is a serialised object carrying
        # the account unlock key material; 1Password's own docs and
        # the Pulumi ESC provider docs both name the "ops_" prefix).
        # Automation that reads vaults runs inside agent sessions
        # (OP_SERVICE_ACCOUNT_TOKEN in shell snapshots), so the same
        # fallback-only gap applied. The length floor keeps short
        # "ops_..." words from firing.
        "onepassword_service_account_token",
        re.compile(rb"ops_[A-Za-z0-9_\-]{100,}"),
        0,
    ),
    (
        # Contentful personal access tokens (CMA tokens) are
        # "CFPAT-" plus a long alphanumeric body (Contentful's
        # token-management docs describe the PAT flow; secret
        # catalogues show the CFPAT- form). CMS wiring runs inside
        # agent sessions, so a token pasted into a transcript only
        # surfaced behind a "Bearer" prefix or a named assignment
        # before.
        "contentful_personal_access_token",
        re.compile(rb"CFPAT-[A-Za-z0-9_\-]{40,}"),
        0,
    ),
    (
        # Docker Hub access tokens are "dckr_pat_" (personal) or
        # "dckr_oat_" (organization) plus a url-safe body (Docker's
        # own Hub API docs use the dckr_pat_ form in examples, and
        # secret catalogues give a 27-char body for PATs). Image
        # publish/pull wiring runs inside agent sessions, so a token
        # pasted into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before.
        "docker_hub_access_token",
        re.compile(rb"(?:dckr_pat|dckr_oat)_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Slack app-level tokens begin with "xapp-" (Slack's token
        # documentation; the rotating form is "xoxe.xapp-"). The
        # existing slack_token pattern covers the xox[baprs] family
        # only, so a Socket Mode app token pasted into a session
        # record -- a common shape when an agent wires up a Slack
        # bot -- only surfaced behind a "Bearer" prefix or a named
        # assignment before.
        "slack_app_level_token",
        re.compile(rb"(?:xoxe\.)?xapp-[A-Za-z0-9\-]{20,}"),
        0,
    ),
    (
        # GitLab runner authentication tokens are recognisable by
        # the "glrt-" prefix (GitLab's runner documentation: the
        # tokens are "recognizable by their glrt- prefix"), followed
        # by a long body, sometimes with a version-like segment.
        # The existing GitLab pattern covers only "glpat-" personal
        # access tokens, so a runner token pasted into a session
        # record (runner registration runs inside agent sessions)
        # only surfaced behind a named assignment before.
        "gitlab_runner_token",
        re.compile(rb"glrt-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Deno Deploy access tokens start with "ddp_" for personal
        # tokens and "ddo_" for organization tokens, followed by a
        # 36-character alphanumeric body (Deno Deploy token
        # references and Doppler's Deno Deploy guide name both
        # prefixes). Deploy wiring runs inside agent sessions, so
        # a token pasted into a transcript only surfaced behind a
        # "Bearer" prefix or a named assignment before.
        "deno_deploy_token",
        re.compile(rb"dd[po]_[A-Za-z0-9]{36}"),
        0,
    ),
    (
        # Netlify personal access tokens start with "nfp_" (Netlify's
        # token-format notice: every Netlify auth token starts with
        # "nf" plus one identifying character -- "nfp" for personal
        # access tokens), followed by a long body. Deploy wiring runs
        # inside agent sessions, so a token pasted into a transcript
        # only surfaced behind a "Bearer" prefix or a named
        # assignment before.
        "netlify_access_token",
        re.compile(rb"nfp_[A-Za-z0-9_\-]{30,}"),
        0,
    ),
    (
        # E2B team API keys start with "e2b_" followed by a lowercase
        # hex body (E2B's own auth package names PrefixAPIKey = "e2b_",
        # and the official SDKs validate the key locally against
        # e2b_[0-9a-f]+ before sending it). Sandbox wiring runs inside
        # agent sessions, so a key pasted into a transcript only
        # surfaced behind a named assignment before.
        "e2b_api_key",
        re.compile(rb"e2b_[0-9a-f]{32,}"),
        0,
    ),
    (
        # Prefect API keys start with "pnu_" (user keys) or "pnb_"
        # (service-account / bot keys) followed by 36 alphanumeric
        # characters -- Prefect's own CLI validates that prefix pair,
        # and the gitleaks rule fixes the body at 36 characters.
        # Workflow orchestration runs inside agent sessions, so a key
        # pasted into a transcript only surfaced behind a "Bearer"
        # prefix or a named assignment before.
        "prefect_api_key",
        re.compile(rb"(?:pnu|pnb)_[A-Za-z0-9]{36}"),
        0,
    ),
    (
        # Pulumi access tokens are "pul-" followed by exactly 40
        # lowercase hex characters (the format GitHub's secret
        # scanning and the gitleaks rule both match). Infrastructure
        # deploys run inside agent sessions, so a token pasted into
        # a transcript only surfaced behind a named assignment before.
        "pulumi_access_token",
        re.compile(rb"pul-[0-9a-f]{40}"),
        0,
    ),
    (
        # Apify API tokens are "apify_api_" plus a long alphanumeric
        # body (Apify uses personal API tokens prefixed "apify_api_"
        # for all authentication). Scraping / Actor wiring runs
        # inside agent sessions, so a token pasted into a transcript
        # only surfaced behind a "Bearer" prefix or a named
        # assignment before.
        "apify_api_token",
        re.compile(rb"apify_api_[A-Za-z0-9]{30,}"),
        0,
    ),
    (
        # Jina AI API keys are "jina_" plus a long base62 body
        # (typically 40-60 characters total; Jina's own error
        # guidance describes a valid key as starting with "jina_").
        # Reader / search / embedding wiring runs inside agent
        # sessions, so a key pasted into a transcript only surfaced
        # behind a "Bearer" prefix or a named assignment before.
        "jina_api_key",
        re.compile(rb"jina_[A-Za-z0-9_\-]{40,}"),
        0,
    ),
    (
        # Fly.io access tokens are printed with the "FlyV1" scheme
        # plus a macaroon label: current tokens use "fm2_", the
        # macaroon library also names "fm1r" (permission), "fm1a"
        # (discharge) and "fo1" (OAuth) labels (Fly.io token docs:
        # tokens look like "FlyV1 fm2_..."). Deploy wiring runs
        # inside agent sessions, so a token pasted into a transcript
        # only surfaced behind a named assignment before.
        "flyio_token",
        re.compile(rb"(?:fm1r|fm1a|fm2|fo1)_[A-Za-z0-9+/=_\\-]{20,}"),
        0,
    ),
    (
        # Honeycomb ingest API keys start with "hcaik_" (the
        # "hc<letter>i<letter>_" family named in libhoney's classic
        # ingest-key regex; Cloudflare's Honeycomb export docs also
        # state the key starts with "hcaik_"). Telemetry wiring runs
        # inside agent sessions, so a key pasted into a transcript
        # only surfaced behind a named assignment before.
        "honeycomb_ingest_key",
        re.compile(rb"hc[a-z]i[a-z]_[A-Za-z0-9]{16,}"),
        0,
    ),
    (
        # CircleCI personal API tokens are "CCIPAT_" plus a
        # 22-character alphanumeric segment, an underscore, and a
        # 40-character hex segment (the shape CircleCI support
        # examples show and the gitleaks rule matches). CI wiring
        # runs inside agent sessions, so a token pasted into a
        # transcript only surfaced behind a named assignment before.
        "circleci_personal_api_token",
        re.compile(rb"CCIPAT_[A-Za-z0-9]{22}_[0-9a-f]{40}"),
        0,
    ),
    (
        # Infisical service tokens are of the form "st.<id>.<secret>"
        # (Infisical docs, "Service token": each service token is of
        # the form st.<id>.<secret>). Secrets wiring runs inside
        # agent sessions, so a token pasted into a transcript only
        # surfaced behind a "Bearer" prefix or a named assignment
        # before.
        "infisical_service_token",
        re.compile(rb"st\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Axiom tokens start with "xaat-" (API tokens) or "xapt-"
        # (personal access tokens), per Axiom's CLI / API docs.
        # Telemetry wiring runs inside agent sessions, so a token
        # pasted into a transcript only surfaced behind a named
        # assignment before.
        "axiom_token",
        re.compile(rb"(?:xaat|xapt)-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Langfuse secret keys start with "sk-lf-" (Langfuse docs:
        # LANGFUSE_SECRET_KEY="sk-lf-..."). The paired public key
        # "pk-lf-..." is an identifier, not a secret, and is
        # deliberately not matched. LLM tracing wiring runs inside
        # agent sessions, so a secret key pasted into a transcript
        # only surfaced behind a named assignment before.
        "langfuse_secret_key",
        re.compile(rb"sk-lf-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Neon API keys are a "napi_" prefix followed by exactly 64
        # alphanumeric characters, per Neon's API key docs. Database
        # wiring runs inside agent sessions, so a key pasted into a
        # transcript only surfaced behind a named assignment before.
        "neon_api_key",
        re.compile(rb"napi_[A-Za-z0-9]{64}"),
        0,
    ),
    (
        # Browserbase API keys start with "bb_live_" plus a long
        # alphanumeric / underscore / dash body. Browser automation
        # runs inside agent sessions, so the same fallback-only gap
        # applied.
        "browserbase_api_key",
        re.compile(rb"bb_live_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Mailgun private API keys are "key-" followed by exactly 32
        # lowercase hex characters (the gitleaks mailgun rule). Email
        # sending wiring runs inside agent sessions, so a key pasted
        # into a transcript only surfaced behind a named assignment
        # before. The newer segmented Mailgun form has no prefix and
        # is deliberately not matched on shape alone.
        "mailgun_api_key",
        re.compile(rb"key-[0-9a-f]{32}"),
        0,
    ),
    (
        # Fauna secrets start with "fnA" (key secrets such as fnAE...
        # / fnAF...) followed by a long alphanumeric body; Fauna docs
        # show token secrets beginning "fn..." and state they are
        # shown only once. Database wiring runs inside agent sessions,
        # so the same fallback-only gap applied.
        "fauna_secret",
        re.compile(rb"fnA[A-Za-z0-9_\-]{35,}"),
        0,
    ),
    (
        # age secret keys are "AGE-SECRET-KEY-1" followed by exactly
        # 58 characters of the (uppercase) Bech32 character set (the
        # age format specification's secret-key encoding). File
        # encryption / backup wiring runs inside agent sessions, so
        # a key pasted into a transcript only surfaced behind a named
        # assignment before. The Bech32 set excludes "1", "b", "i"
        # and "o" inside the body, which keeps look-alike strings
        # from firing.
        "age_secret_key",
        re.compile(
            rb"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"
        ),
        0,
    ),
    (
        # Discord bot tokens are three dot-separated segments: a
        # 24-character first segment (the base64-encoded bot user
        # ID), a 6-character second segment and a 27+ character
        # secret segment (the shape the gitleaks discord rule
        # matches). The webhook URL form is covered above, but a
        # bot token pasted on its own -- the usual shape when an
        # agent wires up a Discord bot -- matched no pattern before.
        # The fixed segment lengths keep ordinary dotted strings
        # and JWTs (whose first segment starts "eyJ" and is shorter)
        # from firing.
        "discord_bot_token",
        re.compile(
            rb"[A-Za-z0-9]{24}\.[A-Za-z0-9_\-]{6}"
            rb"\.[A-Za-z0-9_\-]{27,}"
        ),
        0,
    ),
    (
        # Dynatrace API tokens are "dt0c01." plus a 24-character
        # uppercase public portion and a 64-character uppercase
        # secret portion (Dynatrace publishes the matching regex
        # dt0[a-zA-Z]{1}[0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}).
        # Observability wiring runs inside agent sessions, so a
        # token pasted into a transcript only surfaced behind a
        # named assignment before. The fixed segment lengths and
        # the dt0 prefix keep ordinary dotted strings from firing.
        "dynatrace_api_token",
        re.compile(rb"dt0[a-zA-Z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}"),
        0,
    ),
    (
        # Shippo API tokens are "shippo_live_" / "shippo_test_"
        # plus a 40-character lowercase hex body (Shippo's auth
        # docs state live keys begin shippo_live_ and test keys
        # begin shippo_test_). Shipping / label wiring runs inside
        # agent sessions, so the same fallback-only gap applied.
        "shippo_api_token",
        re.compile(rb"shippo_(?:live|test)_[0-9a-f]{40}"),
        0,
    ),
    (
        # Dropbox short-lived access tokens are "sl." plus exactly
        # 135 characters of [a-z0-9\-=_] (the gitleaks
        # dropbox-short-lived-api-token rule). File-sync wiring runs
        # inside agent sessions, so a token pasted into a transcript
        # only surfaced behind a named assignment before. The fixed
        # length and the "sl." prefix keep ordinary dotted strings
        # from firing.
        "dropbox_short_lived_token",
        re.compile(rb"sl\.[A-Za-z0-9\-=_]{135}"),
        0,
    ),
    (
        # Typeform personal access tokens are "tfp_" plus a long
        # body (Typeform's own docs show a 40-character hex example;
        # the gitleaks typeform-api-token rule allows 59 characters
        # of [a-z0-9-_.=]). Form / survey wiring runs inside agent
        # sessions, so the same fallback-only gap applied.
        "typeform_api_token",
        re.compile(rb"tfp_[A-Za-z0-9_\-\.]{40,}"),
        0,
    ),
    (
        # Statsig server secret keys are "secret-" plus a long
        # alphanumeric body (Statsig's docs use the "secret-"
        # prefix for server keys throughout; the sibling "client-"
        # keys are public identifiers and are intentionally not
        # matched). Feature-flag wiring runs inside agent sessions,
        # so a key pasted into a transcript only surfaced behind a
        # named assignment before. The "secret-" prefix plus the
        # length floor keep prose like "secret-key rotation" from
        # firing.
        "statsig_server_secret_key",
        re.compile(rb"secret-[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # GitLab deploy tokens are "gldt-" plus exactly 20
        # characters of [A-Za-z0-9_-] (GitLab's token overview lists
        # the gldt- prefix, added in 16.7; the existing GitLab
        # patterns cover only glpat- personal tokens and glrt-
        # runner tokens). Deploy tokens ride in git clone URLs and
        # registry logins run inside agent sessions, so the same
        # fallback-only gap applied.
        "gitlab_deploy_token",
        re.compile(rb"gldt-[A-Za-z0-9_\-]{20}"),
        0,
    ),
    (
        # Flutterwave secret keys are "FLWSECK-" (live) or
        # "FLWSECK_TEST-" (test) plus a 32-character hex body and a
        # trailing "-X" (the gitleaks flutterwave-secret-key rule;
        # Flutterwave's dashboard shows test keys starting
        # FLWSECK_TEST- and live keys FLWSECK-). The public
        # FLWPUBK keys are safe to expose and are intentionally
        # not matched. Payment wiring runs inside agent sessions,
        # so a key pasted into a transcript only surfaced behind a
        # named assignment before.
        "flutterwave_secret_key",
        re.compile(rb"FLWSECK(?:_TEST)?-[0-9a-fA-F]{32}-X"),
        0,
    ),
    (
        # ElevenLabs API keys are "sk_" plus exactly 48 lowercase
        # hex characters (ElevenLabs shows the key once at creation;
        # the underscore separates them from the "sk-" dash family
        # of OpenAI / Anthropic keys, and Stripe's sk_live_/sk_test_
        # bodies start with a non-hex word, so neither existing
        # pattern fires). Voice / TTS wiring runs inside agent
        # sessions, so the same fallback-only gap applied.
        "elevenlabs_api_key",
        re.compile(rb"sk_[0-9a-f]{48}"),
        0,
    ),
    (
        # GitBook API tokens are "gb_api_" plus a long alphanumeric
        # body (GitBook's developer settings issue personal access
        # tokens that start with gb_api_ and are shown once at
        # creation; connector / MCP setup guides paste them into
        # agent configuration). Docs wiring runs inside agent
        # sessions, so a token pasted into a transcript only
        # surfaced behind a named assignment before.
        "gitbook_api_token",
        re.compile(rb"gb_api_[A-Za-z0-9]{32,}"),
        0,
    ),
    (
        # Inngest signing keys are "signkey-<env>-" plus a long
        # lowercase hex body (the environment segment is prod /
        # test / branch / staging; Inngest's API docs state the
        # signing key begins with "signkey-", and the SDKs strip
        # the "signkey-<env>-" prefix and hex-decode the remainder
        # before hashing). The event keys have no fixed prefix and
        # are intentionally not matched. Workflow wiring runs
        # inside agent sessions, so the same fallback-only gap
        # applied.
        "inngest_signing_key",
        re.compile(rb"signkey-(?:prod|test|branch|staging)-[0-9a-f]{32,}"),
        0,
    ),
    (
        # EasyPost API tokens are "EZAK" (production) or "EZTK"
        # (test) plus exactly 54 alphanumeric characters (the
        # gitleaks easypost-api-token / easypost-test-api-token
        # rules; EasyPost's docs split test keys, which begin
        # EZTK, from production keys, which begin EZAK).
        # Shipping / label wiring runs inside agent sessions, so
        # a key pasted into a transcript only surfaced behind a
        # named assignment before.
        "easypost_api_token",
        re.compile(rb"(?:EZAK|EZTK)[A-Za-z0-9]{54}"),
        0,
    ),
    (
        # Asana personal access tokens (new format) are "1/" plus
        # a numeric account segment, a colon, and a
        # 32-character body (Asana's developer forum documents
        # the "1/14digits:32characters" shape; older "0/" tokens
        # have a different shape and are not matched). Task /
        # project wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "asana_personal_access_token",
        re.compile(rb"1/[0-9]{14,16}:[A-Za-z0-9]{32}"),
        0,
    ),
    (
        # Bitbucket credentials carry Atlassian-confirmed prefixes:
        # app passwords start with "ATBB" and repository / workspace /
        # project access tokens start with "ATCT" (the scoped forms
        # continue "ATCTT3xFf..."). Atlassian API tokens ("ATATT...")
        # are already covered by the atlassian pattern above. Repo
        # wiring runs inside agent sessions, so a credential pasted
        # into a transcript only surfaced behind a named assignment
        # before.
        "bitbucket_token",
        re.compile(rb"(?:ATBB|ATCT)[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Duffel API access tokens are "duffel_test_" (test mode) or
        # "duffel_live_" (live mode) plus a 43-character URL-safe
        # body (Duffel's getting-started docs state test tokens start
        # with "duffel_test_"; the 43-char body is the documented
        # token shape). Flight-booking wiring runs inside agent
        # sessions, so the same fallback-only gap applied.
        "duffel_api_token",
        re.compile(rb"duffel_(?:test|live)_[A-Za-z0-9_\-=]{43}"),
        0,
    ),
    (
        # Alibaba Cloud AccessKey IDs are "LTAI" plus exactly 20
        # alphanumeric characters (the gitleaks alibaba-access-key-id
        # rule: LTAI + 20). Like the AWS access key ID above, the ID
        # itself is the credential identifier that pairs with the
        # secret, and cloud wiring runs inside agent sessions, so a
        # pasted ID only surfaced behind a named assignment before.
        "alibaba_access_key_id",
        re.compile(rb"LTAI[A-Za-z0-9]{20}"),
        0,
    ),
    (
        # Tencent Cloud SecretIds are "AKID" plus 32 alphanumeric
        # characters (36 characters in total; Tencent's CAM docs and
        # detector rules describe the AKID-prefixed shape). Same
        # fallback-only gap as the Alibaba ID above.
        "tencent_secret_id",
        re.compile(rb"AKID[A-Za-z0-9]{32}"),
        0,
    ),
    (
        # Heroku API keys (v2) are "HRKU-AA" plus exactly 58
        # URL-safe characters (the gitleaks heroku-api-key-v2 rule:
        # HRKU-AA[0-9a-zA-Z_-]{58}). The legacy v1 form is a bare
        # UUID, which cannot be told apart from any other UUID by
        # shape alone and is intentionally not matched. Deploy
        # wiring runs inside agent sessions, so a pasted v2 key only
        # surfaced behind a named assignment before.
        "heroku_api_key_v2",
        re.compile(rb"HRKU-AA[A-Za-z0-9_\-]{58}"),
        0,
    ),
    (
        # Xata API keys start with "xau_" plus a long body (Xata's
        # integration docs state API keys start with "xau_").
        # Database wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "xata_api_key",
        re.compile(rb"xau_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # ReadMe API keys are "rdme_" plus a word-character body
        # (ReadMe's own API reference gives the token shape as
        # rdme_\\w+). Docs sync work (the rdme CLI) runs inside
        # agent sessions, so the same fallback-only gap applied.
        "readme_api_key",
        re.compile(rb"rdme_[A-Za-z0-9_]{20,}"),
        0,
    ),
    (
        # Frame.io developer tokens are "fio-u-" plus exactly 64
        # characters from [a-z0-9-_=] (the gitleaks
        # frameio-api-token rule, case-insensitive). Video review
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "frameio_api_token",
        re.compile(rb"fio-u-[A-Za-z0-9\\-_=]{64}"),
        0,
    ),
    (
        # Mapbox secret tokens are "sk." plus a JWT-shaped body
        # whose first segment starts with "eyJ" (token strings
        # begin with "pk.ey" or "sk.ey"; only the "sk." secret
        # form is matched here, the public "pk." form is an
        # identifier meant to be embedded in client code).
        "mapbox_secret_token",
        re.compile(rb"sk\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),
        0,
    ),
    (
        # MailerSend API tokens use the "mlsn." prefix plus a
        # long JWT-shaped suffix (MailerSend docs and integration
        # guides state the token starts with "mlsn."). A long
        # body is required so short look-alikes do not fire.
        "mailersend_api_token",
        re.compile(rb"mlsn\.[A-Za-z0-9_\-]{30,}(?:\.[A-Za-z0-9_\-]{5,})*"),
        0,
    ),
    (
        # Octopus Deploy API keys are "API-" plus exactly 26
        # uppercase alphanumeric characters (the gitleaks
        # octopus-deploy-api-key rule). Deployment automation
        # runs inside agent sessions, so the same fallback-only
        # gap applied. The exact length and uppercase-only body
        # keep generic "API-..." labels from firing.
        "octopus_deploy_api_key",
        re.compile(rb"API-[A-Z0-9]{26}"),
        0,
    ),
    (
        # RubyGems API tokens are "rubygems_" plus exactly 48
        # lowercase hex characters (the gitleaks
        # rubygems-api-token rule). Gem publishing runs inside
        # agent sessions, so the same fallback-only gap applied.
        "rubygems_api_token",
        re.compile(rb"rubygems_[a-f0-9]{48}"),
        0,
    ),
    (
        # Clojars deploy tokens are "CLOJARS_" plus exactly 60
        # alphanumeric characters, case-insensitive (the gitleaks
        # clojars-api-token rule). Clojure library publishing
        # (deps-deploy / lein deploy) runs inside agent sessions,
        # so a token pasted into a transcript only surfaced
        # behind a "Bearer" prefix or a named assignment before.
        "clojars_api_token",
        re.compile(rb"(?i)CLOJARS_[A-Za-z0-9]{60}"),
        0,
    ),
    (
        # Scalingo API tokens are "tk-us-" plus exactly 48 word
        # or hyphen characters (the gitleaks scalingo-api-token
        # rule). PaaS deployment work runs inside agent sessions,
        # so the same fallback-only gap applied.
        "scalingo_api_token",
        re.compile(rb"tk-us-[A-Za-z0-9_\-]{48}"),
        0,
    ),
    (
        # Razorpay Key IDs are "rzp_test_" (test mode) or
        # "rzp_live_" (live mode) plus exactly 14 alphanumeric
        # characters (Razorpay dashboard / integration docs state
        # the prefixes; the gitleaks razorpay rule fixes the body
        # at 14). A Key ID is the public half of the pair, but it
        # is pasted into session records together with the Key
        # Secret during checkout wiring, and no pattern named the
        # format before.
        "razorpay_key_id",
        re.compile(rb"rzp_(?:test|live)_[A-Za-z0-9]{14}"),
        0,
    ),
    (
        # Paddle Billing API keys are "pdl_live_apikey_" (live)
        # or "pdl_sdbx_apikey_" (sandbox) plus a 26-character
        # lowercase alphanumeric ID segment, an underscore, a
        # 22-character secret segment and a 3-character version /
        # checksum segment -- 69 characters in total, per Paddle's
        # official authentication docs, which publish this exact
        # regex. Billing wiring runs inside agent sessions, so
        # the same fallback-only gap applied.
        "paddle_api_key",
        re.compile(
            rb"pdl_(?:live|sdbx)_apikey_[a-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}"
        ),
        0,
    ),
    (
        # Stytch project secrets are "secret-test-" (test) or
        # "secret-live-" (live) plus a base64 string (the Stytch
        # SDK docs give this exact format; published examples
        # show a 36-character URL-safe body plus "=" padding).
        # Auth wiring runs inside agent sessions, so the same
        # fallback-only gap applied. The long body requirement
        # keeps the generic word "secret-" from firing.
        "stytch_secret",
        re.compile(rb"secret-(?:test|live)-[A-Za-z0-9_\-]{30,}={0,2}"),
        0,
    ),
    (
        # Liveblocks secret keys are "sk_dev_" (development) or
        # "sk_prod_" (production) plus a long body; the public
        # "pk_..." keys are client-side and intentionally not
        # matched (Liveblocks docs show LIVEBLOCKS_SECRET_KEY as
        # "sk_prod_..." and server-side only). Realtime wiring
        # runs inside agent sessions, so the same fallback-only
        # gap applied.
        "liveblocks_secret_key",
        re.compile(rb"sk_(?:dev|prod)_[A-Za-z0-9_\-]{30,}"),
        0,
    ),
    (
        # GoCardless access tokens are "live_" (production) or
        # "sandbox_" plus exactly 40 characters of
        # [A-Za-z0-9-_=] (the gitleaks gocardless-api-token rule
        # fixes the live_ body at 40 such characters; the sandbox_
        # form is the same token in the sandbox environment).
        # Billing wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "gocardless_api_token",
        re.compile(rb"(?:live|sandbox)_[A-Za-z0-9\-_=]{40}"),
        0,
    ),
    (
        # JFrog Artifactory API keys are "AKCp" plus exactly 69
        # alphanumeric characters (the gitleaks
        # artifactory-api-key rule fixes that shape). Artifact
        # publishing runs inside agent sessions, so the same
        # fallback-only gap applied.
        "artifactory_api_key",
        re.compile(rb"AKCp[A-Za-z0-9]{69}"),
        0,
    ),
    (
        # LaunchDarkly access tokens carry a kind prefix --
        # "api_key-" (API access), "sdk-" (server-side SDK) or
        # "mob-" (mobile) -- plus exactly 40 lowercase hex
        # characters (the gitleaks launchdarkly-access-token
        # rule fixes that shape). Feature-flag wiring runs
        # inside agent sessions, so the same fallback-only gap
        # applied.
        "launchdarkly_access_token",
        re.compile(rb"(?:api_key|sdk|mob)-[0-9a-f]{40}"),
        0,
    ),
    (
        # Grafana Cloud API tokens carry a "glc_" prefix plus a
        # long base64 body (Grafana Cloud docs and the gitleaks
        # grafana-cloud-api-token rule fix that prefix). Cloud
        # dashboard / alerting work runs inside agent sessions,
        # so the same fallback-only gap applied. The on-prem
        # service-account form "glsa_" is a separate pattern.
        "grafana_cloud_api_token",
        re.compile(rb"glc_[A-Za-z0-9+/=]{32,}"),
        0,
    ),
    (
        # GitLab scoped access tokens carry a "glsoat-" prefix
        # plus a long body (GitLab's documented token prefix
        # list and the gitleaks gitlab-scoped-access-token rule
        # fix that shape). The existing patterns cover glpat- /
        # glrt- / gldt- only, so a scoped token pasted into a
        # session record surfaced only behind a named assignment.
        "gitlab_scoped_access_token",
        re.compile(rb"glsoat-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # GitLab OAuth application secrets carry a "gloas-"
        # prefix (GitLab's documented token prefix list),
        # followed by a long word / hyphen body. The existing
        # GitLab patterns cover glpat- / glrt- / gldt- /
        # glsoat- only, so an OAuth application secret pasted
        # into a session record surfaced only behind a named
        # assignment.
        "gitlab_oauth_application_secret",
        re.compile(rb"gloas-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # GitLab CI/CD job tokens carry a "glcbt-" prefix
        # (GitLab's documented token prefix list), followed
        # by a long word / hyphen body. Job tokens are printed
        # in CI logs that agent sessions routinely capture, and
        # no existing pattern named the format.
        "gitlab_ci_build_token",
        re.compile(rb"glcbt-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Nylas API keys carry a versioned "nyk_" prefix:
        # existing keys start with "nyk_v0_" and the newer
        # IAM keys with "nyk_v1_" (Nylas IAM announcement),
        # followed by a long body. Email / calendar wiring
        # runs inside agent sessions, so a key pasted into a
        # transcript only surfaced behind a named assignment
        # before.
        "nylas_api_key",
        re.compile(rb"nyk_v[01]_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Riot Games API keys are "RGAPI-" plus a UUID
        # (the documented example shape is
        # RGAPI-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, with
        # hex digits in the 8-4-4-4-12 groups). Game-data
        # work runs inside agent sessions, so the same
        # fallback-only gap applied; a bare UUID without
        # the RGAPI- prefix is intentionally not matched.
        "riot_games_api_key",
        re.compile(
            rb"RGAPI-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            rb"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        ),
        0,
    ),
    (
        # PubNub secret keys are "sec-c-" plus either a UUID
        # or the long encoded form shown in PubNub's own
        # examples. The secret key is server-only (it grants
        # Access Manager permissions); the publish and
        # subscribe keys ("pub-c-..." / "sub-c-...") are
        # client-safe identifiers and are intentionally not
        # matched. Realtime wiring runs inside agent
        # sessions, so a secret pasted into a transcript
        # surfaced only behind a named assignment before.
        "pubnub_secret_key",
        re.compile(
            rb"sec-c-(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            rb"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_\-]{40,})"
        ),
        0,
    ),
    (
        # DeepL API Free authentication keys are a UUID plus
        # the suffix ":fx" (DeepL's authentication docs give
        # an example in that shape and state free keys are
        # identified by the suffix). Pro keys are a bare
        # UUID and are intentionally not matched.
        # Translation work runs inside agent sessions, so
        # the same fallback-only gap applied.
        "deepl_api_free_key",
        re.compile(
            rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            rb"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}:fx"
        ),
        0,
    ),
    (
        # Harness API tokens are a "pat." (personal) or "sat."
        # (service account) prefix plus three dot-separated
        # segments of exactly 22, 24 and 20 characters (the
        # gitleaks harness-api-key rule fixes that shape).
        # CI/CD wiring runs inside agent sessions, so a token
        # pasted into a session record surfaced only behind a
        # named assignment before.
        "harness_api_token",
        re.compile(
            rb"(?:pat|sat)\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9]{24}"
            rb"\.[A-Za-z0-9]{20}"
        ),
        0,
    ),
    (
        # GitLab feed tokens carry a "glft-" prefix plus a
        # 20-or-more character body (GitLab's token prefix
        # list / the gitleaks gitlab-feed-token rule). The
        # existing GitLab patterns cover glpat- / glrt- /
        # gldt- / glsoat- / gloas- / glcbt- only, so a feed
        # token pasted into a session record surfaced only
        # behind a named assignment. Feed tokens grant read
        # access to a user's activity / issue feeds.
        "gitlab_feed_token",
        re.compile(rb"glft-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Weights & Biases API keys retain a "wandb_v1_" prefix
        # plus a long body of letters, digits, underscores and
        # hyphens (W&B's API-key documentation fixes the prefix;
        # the older 40-hex key format is a different shape and
        # is not matched here). ML experiment tracking runs
        # inside agent sessions, so a key pasted into a session
        # record surfaced only behind a named assignment before.
        "wandb_api_key",
        re.compile(rb"wandb_v1_[A-Za-z0-9_\-]{40,}"),
        0,
    ),
    (
        # Intercom access tokens are base64 blobs starting
        # with "dG9rO" (the base64 head of the "tok:" marker)
        # plus 50 or more base64 characters (the leaked-secret
        # format tables fix that shape). Support / messaging
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "intercom_access_token",
        re.compile(rb"dG9rO[A-Za-z0-9+/=_\-]{50,}"),
        0,
    ),
    (
        # Fastmail API tokens are "fmu1-" plus a long body of
        # letters, digits, underscores and hyphens (Fastmail's
        # JMAP / MCP integration docs fix the "fmu1-" prefix and
        # the "fmu1-xxxxxxxx-..." shape). Mail wiring runs inside
        # agent sessions, so a token pasted into a record was
        # missed entirely before -- no pattern named the format.
        "fastmail_api_token",
        re.compile(rb"fmu1-[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Scaleway secret keys are bare UUIDs with no fixed
        # prefix, so -- exactly as the Okta rule above and the
        # fremforge scaleway-secret-key rule do -- the pattern
        # is semi-generic: it only fires behind a "scaleway" /
        # "scw" identifier and an assignment separator, and
        # group 1 is the secret (a UUID). Cloud wiring runs
        # inside agent sessions, so a key pasted into a record
        # under its SCW_SECRET_KEY name was missed before; a
        # bare UUID elsewhere is intentionally not matched.
        "scaleway_secret_key",
        re.compile(
            rb"(?i)(?:scaleway|scw)[ \t\w.\-]{0,20}[:=][ \t\x22']{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        ),
        1,
    ),
    (
        # Cloudflare's current scannable credential format
        # carries a prefix naming the kind -- "cfk_" for the
        # global API key, "cfut_" for user API tokens, "cfat_"
        # for account API tokens and "cfoat_" for Wrangler
        # OAuth access tokens -- followed by 40 characters
        # and a checksum (Cloudflare's token-formats
        # documentation fixes those prefixes). The pre-2026
        # unprefixed forms are intentionally not matched
        # here; they only surface behind a named assignment.
        # Edge / DNS wiring runs inside agent sessions, so a
        # token pasted into a record was missed entirely
        # before -- no pattern named the format.
        "cloudflare_api_token",
        re.compile(rb"(?:cfk|cfut|cfat|cfoat)_[A-Za-z0-9_\-]{40,}"),
        0,
    ),
    (
        # Upstash QStash signing keys carry a "sig_" prefix
        # plus a long alphanumeric body (the Upstash SDK
        # examples show "sig_" plus 28 characters for both
        # the current and next signing keys, which receivers
        # use to verify webhook signatures). Queue / webhook
        # wiring runs inside agent sessions, so a signing key
        # pasted into a record was missed entirely before --
        # no pattern named the format.
        "upstash_qstash_signing_key",
        re.compile(rb"sig_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Hetzner Cloud API tokens are 64-character
        # alphanumeric strings with no fixed prefix (the
        # Hetzner Cloud documentation fixes the length and
        # shows a mixed alphanumeric example), so -- exactly
        # as the Okta and Scaleway rules above do -- the
        # pattern is semi-generic: it only fires behind a
        # "hetzner" / "hcloud" identifier and an assignment
        # separator, and group 1 is the token. Cloud wiring
        # runs inside agent sessions, so a token pasted into
        # a record under its HCLOUD_TOKEN name was missed
        # before; a bare 64-character string elsewhere is
        # intentionally not matched.
        "hetzner_cloud_api_token",
        re.compile(
            rb"(?i)(?:hetzner|hcloud)[ \t\w.\-]{0,20}[:=][ \t\x22']{0,3}"
            rb"([A-Za-z0-9]{64})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Datadog API keys are exactly 32 lowercase hex
        # characters and Datadog application keys exactly
        # 40 (Datadog's key documentation and format checks
        # fix those shapes), again with no fixed prefix, so
        # the pattern is semi-generic like the Hetzner one:
        # it only fires behind a "datadog" / "dd_api" /
        # "dd_app" identifier and an assignment separator,
        # and group 1 is the key. Monitoring wiring runs
        # inside agent sessions, so a key pasted into a
        # record under its DD_API_KEY name was missed
        # before; a bare hex string elsewhere (a git SHA,
        # say) is intentionally not matched.
        "datadog_api_key",
        re.compile(
            rb"(?i)(?:datadog|dd_api|dd_app)[ \t\w.\-]{0,20}[:=][ \t\x22']{0,3}"
            rb"([0-9a-f]{32}|[0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # RapidAPI access tokens are exactly 50 characters
        # of [a-z0-9_-] with no fixed prefix (the gitleaks
        # rapidapi-access-token rule fixes that shape), so
        # -- exactly as the Hetzner and Datadog rules above
        # do -- the pattern is semi-generic: it only fires
        # behind a "rapidapi" identifier and an assignment
        # separator, and group 1 is the token. API gateway
        # wiring runs inside agent sessions, so a key pasted
        # into a record under its X-RapidAPI-Key /
        # rapidapi_key name was missed before; a bare
        # 50-character string elsewhere is intentionally
        # not matched.
        "rapidapi_access_token",
        re.compile(
            rb"(?i)(?:rapidapi)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9_\-]{50})(?![A-Za-z0-9_\-])"
        ),
        1,
    ),
    (
        # Sendbird API tokens are exactly 40 lowercase hex
        # characters with no fixed prefix (the gitleaks
        # sendbird-access-token rule fixes that shape), so
        # the pattern is semi-generic like the RapidAPI
        # one: it only fires behind a "sendbird"
        # identifier and an assignment separator, and
        # group 1 is the token. Chat wiring runs inside
        # agent sessions, so a token pasted into a record
        # under its SENDBIRD_API_TOKEN name was missed
        # before; a bare 40-hex string elsewhere (a git
        # SHA, say) is intentionally not matched.
        "sendbird_access_token",
        re.compile(
            rb"(?i)(?:sendbird)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Linode API tokens (personal access tokens and
        # OAuth tokens) are exactly 64 lowercase hex
        # characters with no fixed prefix (Linode's API
        # documentation shows the 64-hex shape in its
        # token examples), so the pattern is semi-generic
        # like the Hetzner and Datadog ones: it only fires
        # behind a "linode" identifier and an assignment
        # separator, and group 1 is the token. VPS wiring
        # runs inside agent sessions, so a token pasted
        # into a record under its LINODE_TOKEN name was
        # missed before; a bare 64-hex string elsewhere
        # is intentionally not matched.
        "linode_api_token",
        re.compile(
            rb"(?i)(?:linode)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{64})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # ngrok authtokens are 49 characters: a first
        # segment of 27 alphanumeric characters starting
        # with the digit "2", an underscore, and a second
        # segment of 21 alphanumeric characters (published
        # ngrok config examples fix that shape). The token
        # alone grants tunnel access under the account.
        # Tunnel wiring runs inside agent sessions -- the
        # authtoken is pasted into shell commands and the
        # ngrok config file -- so a token in a record was
        # missed entirely before: no pattern named the
        # format and the underscore split keeps it out of
        # the generic assignment fallback's charset.
        "ngrok_authtoken",
        re.compile(rb"2[A-Za-z0-9]{26}_[A-Za-z0-9]{21}"),
        0,
    ),
    (
        # Snyk API tokens are bare UUIDs with no fixed
        # prefix, so -- exactly as the gitleaks
        # snyk-api-token rule does -- the pattern is
        # semi-generic: it only fires behind a "snyk"
        # identifier and an assignment separator, and
        # group 1 is the token. Dependency-scanning wiring
        # runs inside agent sessions, so a token pasted
        # into a record under its SNYK_TOKEN name was
        # missed before; a bare UUID elsewhere is
        # intentionally not matched.
        "snyk_api_token",
        re.compile(
            rb"(?i)(?:snyk)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Codecov upload tokens are bare UUIDs with no
        # fixed prefix, so -- exactly as the gitleaks
        # codecov-access-token rule does -- the pattern
        # is semi-generic: it only fires behind a
        # "codecov" identifier and an assignment
        # separator, and group 1 is the token. Coverage
        # wiring runs inside agent sessions, so a token
        # pasted into a record under its CODECOV_TOKEN
        # name was missed before; a bare UUID elsewhere
        # is intentionally not matched.
        "codecov_access_token",
        re.compile(
            rb"(?i)(?:codecov)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Opsgenie API keys are bare UUIDs with no fixed
        # prefix, so -- exactly as the gitleaks
        # opsgenie-api-key rule does -- the pattern is
        # semi-generic: it only fires behind an
        # "opsgenie" identifier and an assignment
        # separator, and group 1 is the token. Incident
        # wiring runs inside agent sessions, so a key
        # pasted into a record under its OPSGENIE_API_KEY
        # name was missed before; a bare UUID elsewhere
        # is intentionally not matched.
        "opsgenie_api_key",
        re.compile(
            rb"(?i)(?:opsgenie)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Toggl Track API tokens are exactly 32 lowercase
        # hex characters with no fixed prefix, so -- as
        # the gitleaks toggl-api-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "toggl" identifier and an assignment separator,
        # and group 1 is the token. Time-tracking wiring
        # runs inside agent sessions, so a token pasted
        # into a record under its TOGGL_API_TOKEN name was
        # missed before; a bare 32-hex string elsewhere
        # (a hash fragment, say) is intentionally not
        # matched.
        "toggl_api_token",
        re.compile(
            rb"(?i)(?:toggl)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{32})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # GitLab incoming mail tokens carry a "glimt-" prefix
        # plus exactly 25 word / hyphen characters (the gitleaks
        # gitlab-incoming-mail-token rule fixes that shape).
        # The existing GitLab patterns cover glpat- / glrt- /
        # gldt- / glsoat- / gloas- / glcbt- / glft- forms only,
        # so an incoming-mail token pasted into a session record
        # (it grants creating issues / merge requests by mail)
        # surfaced only behind a named assignment before.
        "gitlab_incoming_mail_token",
        re.compile(rb"glimt-[A-Za-z0-9_\-]{25}(?![A-Za-z0-9_\-])"),
        0,
    ),
    (
        # Cohere API tokens are exactly 40 alphanumeric
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks cohere-api-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "cohere" / "co_api_key" identifier and an
        # assignment separator, and group 1 is the token.
        # AI-provider wiring runs inside agent sessions, so
        # a token pasted into a record under its CO_API_KEY
        # name was missed before; a bare 40-character string
        # elsewhere is intentionally not matched.
        "cohere_api_token",
        re.compile(
            rb"(?i)(?:cohere|co_api_key)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{40})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Fastly API tokens are exactly 32 word / hyphen
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks fastly-api-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "fastly" identifier and an assignment separator,
        # and group 1 is the token. CDN wiring runs inside
        # agent sessions, so a token pasted into a record
        # under its FASTLY_API_TOKEN name was missed before;
        # a bare 32-character string elsewhere is
        # intentionally not matched.
        "fastly_api_token",
        re.compile(
            rb"(?i)(?:fastly)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9A-Za-z\-_]{32})(?![0-9A-Za-z\-_])"
        ),
        1,
    ),
    (
        # Zendesk API tokens are exactly 40 lowercase hex
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks zendesk-secret-key rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "zendesk" identifier and an assignment separator,
        # and group 1 is the token. Support-desk wiring runs
        # inside agent sessions, so a token pasted into a
        # record under its ZENDESK_API_TOKEN name was missed
        # before; a bare 40-hex string elsewhere (a hash
        # fragment, say) is intentionally not matched.
        "zendesk_api_token",
        re.compile(
            rb"(?i)(?:zendesk)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # PagerDuty API tokens are exactly 20 word / hyphen
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks pagerduty-api-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "pagerduty" identifier and an assignment separator,
        # and group 1 is the token. Incident wiring runs
        # inside agent sessions, so a token pasted into a
        # record under its PAGERDUTY_API_TOKEN name was
        # missed before; a bare 20-character string elsewhere
        # is intentionally not matched.
        "pagerduty_api_token",
        re.compile(
            rb"(?i)(?:pagerduty)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9A-Za-z\-_]{20})(?![0-9A-Za-z\-_])"
        ),
        1,
    ),
    (
        # Algolia API keys are exactly 32 lowercase hex
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks algolia-api-key rule does -- the
        # pattern is semi-generic: it only fires behind an
        # "algolia" identifier and an assignment separator,
        # and group 1 is the key. Search wiring runs inside
        # agent sessions, so a key pasted into a record
        # under its ALGOLIA_API_KEY name was missed before;
        # a bare 32-hex string elsewhere (a hash fragment,
        # say) is intentionally not matched.
        "algolia_api_key",
        re.compile(
            rb"(?i)(?:algolia)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{32})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Klaviyo private API keys carry a "pk_" prefix plus
        # either exactly 34 lowercase hex characters, or a
        # 6-character account segment, an underscore and
        # exactly 34 lowercase hex characters (Klaviyo's
        # account-security help fixes both forms). Mail
        # campaign work runs inside agent sessions, so a key
        # pasted into a record only surfaced behind a named
        # assignment before; the ClickUp "pk_" form (8-digit
        # user id plus an underscore body) is a different
        # shape and is not matched by this pattern.
        "klaviyo_private_api_key",
        re.compile(
            rb"pk_(?:[A-Za-z0-9]{6}_)?[0-9a-f]{34}(?![0-9a-f])"
        ),
        0,
    ),
    (
        # Braze REST API keys are bare UUIDs with no fixed
        # prefix, so the pattern is semi-generic: it only
        # fires behind a "braze" identifier and an assignment
        # separator, and group 1 is the key (Braze's API
        # documentation shows the key in UUID form).
        # Marketing wiring runs inside agent sessions, so a
        # key pasted into a record under its BRAZE_API_KEY
        # name was missed before; a bare UUID elsewhere is
        # intentionally not matched.
        "braze_api_key",
        re.compile(
            rb"(?i)(?:braze)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Etsy access tokens are exactly 24 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks etsy-access-token rule
        # does -- the pattern is semi-generic: it only fires
        # behind an "etsy" identifier and an assignment
        # separator, and group 1 is the token. Shop wiring
        # runs inside agent sessions, so a token pasted into
        # a record under its ETSY_ACCESS_TOKEN name was
        # missed before; a bare 24-character string elsewhere
        # is intentionally not matched.
        "etsy_access_token",
        re.compile(
            rb"(?i)(?:etsy)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{24})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Mattermost access tokens are exactly 26 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks mattermost-access-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "mattermost" identifier and an
        # assignment separator, and group 1 is the token.
        # Team-chat wiring runs inside agent sessions, so a
        # token pasted into a record under its
        # MATTERMOST_ACCESS_TOKEN name was missed before; a
        # bare 26-character string elsewhere is intentionally
        # not matched.
        "mattermost_access_token",
        re.compile(
            rb"(?i)(?:mattermost)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{26})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # ImageKit private API keys always start with the
        # "private_" prefix (ImageKit's API-keys documentation
        # states this explicitly; the client-safe counterpart
        # starts with "public_"). The body is alphanumeric, so
        # snake_case identifiers such as a long
        # "private_some_setting_name" do not fire. Media
        # wiring runs inside agent sessions, so a private key
        # pasted into a record was missed before -- it only
        # surfaced behind a named assignment.
        "imagekit_private_key",
        re.compile(rb"private_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
        0,
    ),
    (
        # Postmark server / account API tokens are bare UUIDs
        # (36 characters, 8-4-4-4-12 hex; Postmark's own blog
        # example shows the UUID shape), so the pattern is
        # semi-generic: it only fires behind a "postmark"
        # identifier and an assignment separator, and group 1
        # is the token. Mail-sending wiring runs inside agent
        # sessions, so a token pasted into a record under its
        # POSTMARK_SERVER_TOKEN name was missed before; a bare
        # UUID elsewhere is intentionally not matched. (The
        # existing postman_api_key pattern covers Postman, a
        # different service.)
        "postmark_api_token",
        re.compile(
            rb"(?i)(?:postmark)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Ably API keys are a triple "<app ID>.<key ID>:<key
        # value>" (Ably's REST API token request spec fixes
        # that structure; the dashboard example shows
        # 6-character URL-safe ID segments and a long URL-safe
        # secret). Only the secret segment after the colon is
        # private, but the full triple is the credential as
        # pasted. Realtime wiring runs inside agent sessions,
        # so a key pasted into a record was missed before.
        "ably_api_key",
        re.compile(rb"[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{6}:[A-Za-z0-9_\-]{20,}(?![A-Za-z0-9_\-])"),
        0,
    ),
    (
        # Lob secret API keys begin with "live_" or "test_"
        # plus exactly 35 lowercase hex characters (Lob's own
        # OpenAPI example shows the full test key shape; the
        # publishable keys are "[env]_pub..." and are
        # intentionally not matched). Print-and-mail wiring
        # runs inside agent sessions, so a secret key pasted
        # into a record surfaced only behind a named
        # assignment before.
        "lob_api_key",
        re.compile(rb"(?:live|test)_[0-9a-f]{35}(?![0-9a-f])"),
        0,
    ),
    (
        # Finnhub access tokens are exactly 20 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks finnhub-access-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "finnhub" identifier and an
        # assignment separator, and group 1 is the token.
        # Market-data wiring runs inside agent sessions, so
        # a token pasted into a record under its
        # FINNHUB_API_KEY name was missed before; a bare
        # 20-character string elsewhere is intentionally
        # not matched.
        "finnhub_access_token",
        re.compile(
            rb"(?i)(?:finnhub)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{20})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Twitch API tokens are exactly 30 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks twitch-api-token rule
        # does -- the pattern is semi-generic: it only
        # fires behind a "twitch" identifier and an
        # assignment separator, and group 1 is the token.
        # Streaming wiring runs inside agent sessions, so
        # a token pasted into a record under its
        # TWITCH_API_TOKEN name was missed before; a bare
        # 30-character string elsewhere is intentionally
        # not matched.
        "twitch_api_token",
        re.compile(
            rb"(?i)(?:twitch)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{30})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # MessageBird access keys are exactly 25 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks messagebird-api-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "messagebird" identifier and an
        # assignment separator, and group 1 is the key.
        # Messaging wiring runs inside agent sessions, so
        # a key pasted into a record under its
        # MESSAGEBIRD_ACCESS_KEY name was missed before; a
        # bare 25-character string elsewhere is
        # intentionally not matched.
        "messagebird_access_key",
        re.compile(
            rb"(?i)(?:messagebird)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{25})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Flickr access tokens are exactly 32 lowercase
        # alphanumeric characters with no fixed prefix, so
        # -- exactly as the gitleaks flickr-access-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "flickr" identifier and an
        # assignment separator, and group 1 is the token.
        # Photo wiring runs inside agent sessions, so a
        # token pasted into a record under its
        # FLICKR_API_TOKEN name was missed before; a bare
        # 32-character string elsewhere is intentionally
        # not matched.
        "flickr_access_token",
        re.compile(
            rb"(?i)(?:flickr)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{32})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Cisco Meraki API keys are exactly 40 lowercase hex
        # characters with no fixed prefix, so -- exactly as
        # the gitleaks cisco-meraki-api-key rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "meraki" identifier and an assignment separator,
        # and group 1 is the key. Network wiring runs inside
        # agent sessions, so a key pasted into a record under
        # its MERAKI_API_KEY name was missed before; a bare
        # 40-hex string elsewhere is intentionally not
        # matched.
        "meraki_api_key",
        re.compile(
            rb"(?i)(?:meraki)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # WakaTime API keys carry a "waka_" prefix plus a
        # UUID body (WakaTime's own key validation fixes
        # that shape: "waka_" followed by a UUID). The bare
        # legacy UUID form is a plain UUID and is
        # intentionally not matched. Editor time-tracking
        # runs alongside agent sessions, so a key pasted
        # into a record was missed before.
        "wakatime_api_key",
        re.compile(
            rb"waka_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            rb"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        ),
        0,
    ),
    (
        # Coinbase access tokens have no fixed prefix, so --
        # exactly as the gitleaks coinbase-access-token rule
        # does (a semi-generic rule over a 64-character
        # [a-z0-9_-] body) -- the pattern only fires behind a
        # "coinbase" identifier and an assignment separator
        # and captures the body. A bare 64-character string
        # elsewhere is intentionally not matched. Crypto
        # exchange wiring runs inside agent sessions, so a
        # token pasted into a record was missed before.
        "coinbase_access_token",
        re.compile(
            rb"(?i)(?:coinbase)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9_\-]{64})(?![a-z0-9_\-])"
        ),
        1,
    ),
    (
        # Gitter access tokens likewise have no fixed
        # prefix, so -- exactly as the gitleaks
        # gitter-access-token rule does (a semi-generic rule
        # over a 40-character [a-z0-9_-] body) -- the pattern
        # only fires behind a "gitter" identifier and an
        # assignment separator and captures the body. A bare
        # 40-character string elsewhere is intentionally not
        # matched.
        "gitter_access_token",
        re.compile(
            rb"(?i)(?:gitter)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9_\-]{40})(?![a-z0-9_\-])"
        ),
        1,
    ),
    (
        # Confluent secret keys have no fixed prefix, so --
        # exactly as the gitleaks confluent-secret-key rule
        # does (a semi-generic rule over a 64-character
        # alphanumeric body) -- the pattern only fires
        # behind a "confluent" identifier and an assignment
        # separator and captures the body. A bare
        # 64-character string elsewhere is intentionally
        # not matched. (The companion confluent-access-token
        # rule's 16-character API key body is too short to
        # match on its own and stays out of scope.)
        # Streaming-platform wiring runs inside agent
        # sessions, so a secret pasted into a record was
        # missed before.
        "confluent_secret_key",
        re.compile(
            rb"(?i)(?:confluent)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{64})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # New Relic browser API tokens (the ingest /
        # browser-monitoring key type) are "NRJS-" plus
        # exactly 19 lowercase hex characters, as fixed by
        # the gitleaks new-relic-browser-api-token rule.
        # The existing New Relic pattern covers only the
        # "NRAK-" user API key form, so a browser token
        # pasted into a session record surfaced only behind
        # a named assignment. Observability wiring runs
        # inside agent sessions, so the same fallback-only
        # gap applied.
        "new_relic_browser_api_token",
        re.compile(rb"NRJS-[a-f0-9]{19}(?![a-f0-9])"),
        0,
    ),
    (
        # Bitwarden Secrets Manager machine-account access
        # tokens are "0." plus a UUID, a dot, a long
        # alphanumeric client-secret segment, a colon and a
        # base64 encryption-key segment (the shape shown in
        # Bitwarden's official access-token example). Secrets
        # injection (BWS_ACCESS_TOKEN) runs inside agent
        # sessions, so a token pasted into a record was
        # missed before; the leading "0." plus UUID plus
        # colon structure makes a bare match safe.
        "bitwarden_access_token",
        re.compile(
            rb"0\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            rb"\.[A-Za-z0-9]{20,}:[A-Za-z0-9+/]{20,}={0,2}"
        ),
        0,
    ),
    (
        # Jenkins API tokens (the modern shape issued from
        # the user Configure page) are "11" plus exactly 32
        # lowercase hex characters, with no service prefix,
        # so this uses the semi-generic form: it fires only
        # behind a `jenkins` identifier and an assignment
        # separator and captures the token body. A bare
        # 34-hex string is intentionally not matched. CI
        # wiring runs inside agent sessions, so a token
        # pasted into a record was missed before.
        "jenkins_api_token",
        re.compile(
            rb"(?i)(?:jenkins)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"(11[0-9a-f]{32})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Kraken API keys (the private-key half of an API
        # key pair) are 80 to 90 characters from a
        # base64-like alphabet, with no service prefix, so
        # this uses the semi-generic form: it fires only
        # behind a `kraken` identifier and an assignment
        # separator and captures the key body (the shape
        # fixed by the gitleaks kraken-access-token rule).
        # A bare long base64-like string is intentionally
        # not matched. Exchange wiring runs inside agent
        # sessions, so a key pasted into a record was
        # missed before.
        "kraken_access_token",
        re.compile(
            rb"(?i)(?:kraken)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9/=+\-_]{80,90})(?![A-Za-z0-9/=+\-_])"
        ),
        1,
    ),
    (
        # Sumo Logic access tokens are exactly 64 lowercase
        # alphanumeric characters, with no service prefix,
        # so this uses the semi-generic form: it fires only
        # behind a `sumo` / `sumologic` identifier and an
        # assignment separator and captures the token body
        # (the shape fixed by the gitleaks
        # sumologic-access-token rule). A bare 64-character
        # string is intentionally not matched. Log-pipeline
        # wiring runs inside agent sessions, so a token
        # pasted into a record was missed before.
        "sumologic_access_token",
        re.compile(
            rb"(?i)(?:sumologic|sumo)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{64})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # OneSignal API keys (the current v2 format shown in
        # OneSignal's Keys & IDs documentation) carry an
        # "os_v2_app_" (app-scoped) or "os_v2_org_"
        # (organization-scoped) prefix plus a long
        # alphanumeric body. Push-notification wiring runs
        # inside agent sessions, so a key pasted into a
        # record only surfaced behind a named assignment
        # before. The legacy UUID-shaped REST key is a bare
        # UUID and is intentionally not matched.
        "onesignal_api_key",
        re.compile(rb"os_v2_(?:app|org)_[A-Za-z0-9]{40,}"),
        0,
    ),
    (
        # Sidekiq Enterprise / gems.contribsys.com
        # credentials are two 8-character lowercase hex
        # segments joined by a colon, carried either as the
        # userinfo of a contribsys gem-server URL or behind
        # the BUNDLE_ENTERPRISE__CONTRIBSYS__COM /
        # BUNDLE_GEMS__CONTRIBSYS__COM environment names
        # (the shapes fixed by the gitleaks sidekiq-secret
        # and sidekiq-sensitive-url rules). This pattern
        # covers the URL form, whose credential grants gem
        # downloads on its own; a bare hex pair with no
        # contribsys context is intentionally not matched.
        "sidekiq_sensitive_url",
        re.compile(
            rb"https?://([a-f0-9]{8}:[a-f0-9]{8})@"
            rb"(?:gems|enterprise)\.contribsys\.com"
        ),
        1,
    ),
    (
        # ClickHouse Cloud API secret keys begin with the
        # fixed "4b1d" prefix plus exactly 38 alphanumeric
        # characters (42 in total; the shape fixed by the
        # gitleaks clickhouse-cloud-api-secret-key rule).
        # ClickHouse Cloud wiring runs inside agent
        # sessions, so a secret key pasted into a record
        # only surfaced behind a named assignment before.
        "clickhouse_cloud_secret_key",
        re.compile(rb"4b1d[A-Za-z0-9]{38}(?![A-Za-z0-9])"),
        0,
    ),
    (
        # MaxMind license keys are two alphanumeric
        # segments (6 and 29 characters) joined by
        # underscores and terminated by the fixed "_mmk"
        # suffix (the shape fixed by the gitleaks
        # maxmind-license-key rule). GeoIP update wiring
        # runs inside agent sessions, so a license key
        # pasted into a record only surfaced behind a
        # named assignment before.
        "maxmind_license_key",
        re.compile(rb"[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk(?![A-Za-z0-9_])"),
        0,
    ),
    (
        # Plaid secret keys are exactly 30 alphanumeric
        # characters with no fixed prefix, so -- as the
        # gitleaks plaid-secret rule does -- the pattern
        # is semi-generic: it only fires behind a "plaid"
        # identifier and an assignment separator, and
        # group 1 is the secret. Banking-data wiring runs
        # inside agent sessions, so a secret pasted into
        # a record under its PLAID_SECRET name was missed
        # before; a bare 30-character string elsewhere is
        # intentionally not matched. (The 24-character
        # Plaid client ID is an identifier, not a secret,
        # and is not matched.)
        "plaid_secret_key",
        re.compile(
            rb"(?i)(?:plaid)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{30})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Travis CI access tokens are exactly 22
        # alphanumeric characters with no fixed prefix,
        # so -- as the gitleaks travisci-access-token
        # rule does -- the pattern is semi-generic: it
        # only fires behind a "travis" identifier and an
        # assignment separator, and group 1 is the token.
        # CI wiring runs inside agent sessions, so a
        # token pasted into a record under its
        # TRAVIS_TOKEN name was missed before; a bare
        # 22-character string elsewhere is intentionally
        # not matched.
        "travisci_access_token",
        re.compile(
            rb"(?i)(?:travis)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{22})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Intra42 client secrets carry a fixed
        # "s-s4t2ud-" / "s-s4t2af-" prefix plus exactly 64
        # hex characters (the gitleaks intra42-client-secret
        # rule fixes that shape). 42 School API wiring runs
        # inside agent sessions, so a secret pasted into a
        # record surfaced only behind a named assignment
        # before.
        "intra42_client_secret",
        re.compile(rb"s-s4t2(?:ud|af)-[0-9a-fA-F]{64}"),
        0,
    ),
    (
        # Finicity API tokens are exactly 32 lowercase hex
        # characters with no fixed prefix, so -- as the
        # gitleaks finicity-api-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "finicity" identifier and an assignment separator,
        # and group 1 is the token. A bare 32-hex string
        # elsewhere is intentionally not matched.
        "finicity_api_token",
        re.compile(
            rb"(?i)(?:finicity)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{32})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # Authress service client access keys have a
        # structured four-segment shape: a "sc_" / "ext_" /
        # "scauth_" / "authress_" prefixed client segment, a
        # short key-id segment, an "acc_" account segment and
        # a long signature segment, joined by dots (the shape
        # fixed by the gitleaks
        # authress-service-client-access-key rule and
        # Authress's own secrets-scanning documentation).
        # Access-control wiring runs inside agent sessions,
        # so a key pasted into a record surfaced only behind
        # a named assignment before.
        "authress_access_key",
        re.compile(
            rb"(?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}"
            rb"\.[A-Za-z0-9]{4,6}\.acc[_\-][A-Za-z0-9\-]{10,32}"
            rb"\.[A-Za-z0-9+/=_\-]{30,120}"
        ),
        0,
    ),
    (
        # DroneCI access tokens are exactly 32 alphanumeric
        # characters with no fixed prefix, so -- as the
        # gitleaks droneci-access-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "droneci" identifier and an assignment separator,
        # and group 1 is the token. CI wiring runs inside
        # agent sessions, so a token pasted into a record
        # under its DRONECI_TOKEN name was missed before; a
        # bare 32-character string elsewhere is
        # intentionally not matched.
        "droneci_access_token",
        re.compile(
            rb"(?i)(?:droneci)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{32})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # OpenShift user tokens carry a "sha256~" prefix plus
        # exactly 43 word / hyphen characters (the shape
        # fixed by the gitleaks openshift-user-token rule).
        # Cluster wiring runs inside agent sessions, so a
        # token pasted into a record surfaced only behind a
        # named assignment before.
        "openshift_user_token",
        re.compile(rb"sha256~[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),
        0,
    ),
    (
        # Azure AD client secrets have a distinctive digit
        # plus "Q~" marker near the start: three word / tilde
        # / dot characters, a digit, "Q~", then 31 to 34 word
        # / tilde / dot / hyphen characters (the shape fixed
        # by the gitleaks azure-ad-client-secret rule).
        # App-registration wiring runs inside agent sessions,
        # so a secret pasted into a record surfaced only
        # behind a named assignment before.
        "azure_ad_client_secret",
        re.compile(
            rb"(?<![A-Za-z0-9_~.\-])[A-Za-z0-9_~.]{3}[0-9]Q~"
            rb"[A-Za-z0-9_~.\-]{31,34}(?![A-Za-z0-9_~.\-])"
        ),
        0,
    ),
    (
        # LinkedIn client secrets are exactly 16 alphanumeric
        # characters with no fixed prefix, so -- as the
        # gitleaks linkedin-client-secret rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "linkedin" / "linked_in" / "linked-in" identifier
        # and an assignment separator, and group 1 is the
        # secret. OAuth app wiring runs inside agent
        # sessions, so a secret pasted into a record under
        # its LINKEDIN_CLIENT_SECRET name was missed before;
        # a bare 16-character string elsewhere is
        # intentionally not matched. (The 14-character
        # LinkedIn client ID is an identifier, not a secret,
        # and is not matched.)
        "linkedin_client_secret",
        re.compile(
            rb"(?i)(?:linked[_-]?in)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{16})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Facebook app secrets are exactly 32 lowercase hex
        # characters with no fixed prefix, so -- as the
        # gitleaks facebook-secret rule does -- the pattern
        # is semi-generic: it only fires behind a "facebook"
        # identifier and an assignment separator, and group
        # 1 is the secret. Social-login wiring runs inside
        # agent sessions, so a secret pasted into a record
        # under its FACEBOOK_APP_SECRET name was missed
        # before; a bare 32-hex string elsewhere is
        # intentionally not matched. (The EAAC... access
        # token form is covered separately.)
        "facebook_app_secret",
        re.compile(
            rb"(?i)(?:facebook)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{32})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # Beamer API tokens are "b_" plus exactly 44 lowercase
        # alphanumeric / "=" / "_" / "-" characters with no
        # other distinguishing label, so -- as the gitleaks
        # beamer-api-token rule does -- the pattern is
        # semi-generic: it only fires behind a "beamer"
        # identifier and an assignment separator, and group 1
        # is the secret. Notification wiring runs inside agent
        # sessions, so a token pasted into a record under its
        # BEAMER name was missed before; a bare "b_..." string
        # elsewhere is intentionally not matched.
        "beamer_api_token",
        re.compile(
            rb"(?i)(?:beamer)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"(b_[a-z0-9=_\-]{44})(?![a-z0-9=_\-])"
        ),
        1,
    ),
    (
        # Yandex API keys are "AQVN" plus 35 to 38 word /
        # hyphen characters, so -- as the gitleaks
        # yandex-api-key rule does -- the pattern is
        # semi-generic: it only fires behind a "yandex"
        # identifier and an assignment separator, and group 1
        # is the secret. Cloud wiring runs inside agent
        # sessions, so a key pasted into a record under its
        # YANDEX name was missed before; a bare "AQVN..."
        # string elsewhere is intentionally not matched.
        "yandex_api_key",
        re.compile(
            rb"(?i)(?:yandex)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"(AQVN[A-Za-z0-9_\-]{35,38})(?![A-Za-z0-9_\-])"
        ),
        1,
    ),
    (
        # DigitalOcean OAuth refresh tokens are "dor_v1_" plus
        # exactly 64 lowercase hex characters (the gitleaks
        # digitalocean-refresh-token rule fixes that shape; the
        # existing DigitalOcean pattern covers only the
        # "dop_v1_" personal access token form). OAuth wiring
        # runs inside agent sessions, so a refresh token pasted
        # into a session record surfaced only behind a named
        # assignment before.
        "digitalocean_refresh_token",
        re.compile(rb"dor_v1_[0-9a-f]{64}"),
        0,
    ),
    (
        # Artifactory reference tokens are "cmVmd" (the base64
        # head of the "reftkn:01:" token header) plus exactly 59
        # alphanumeric characters (the gitleaks
        # artifactory-reference-token rule fixes that shape;
        # the existing Artifactory pattern covers only the
        # "AKCp..." API-key form). Repository wiring runs
        # inside agent sessions, so the same fallback-only
        # gap applied.
        "artifactory_reference_token",
        re.compile(rb"cmVmd[A-Za-z0-9]{59}"),
        0,
    ),
    (
        # PlanetScale database passwords carry a "pscale_pw_"
        # prefix plus exactly 43 word / hyphen characters (the
        # gitleaks planetscale-password rule fixes that shape).
        # The existing PlanetScale pattern covers only the
        # "pscale_tkn_" API-token form, so a database password
        # pasted into a session record surfaced only behind a
        # named assignment. Database wiring runs inside agent
        # sessions, so the same fallback-only gap applied.
        "planetscale_password",
        re.compile(rb"pscale_pw_[A-Za-z0-9_\-]{43}"),
        0,
    ),
    (
        # Supabase secret API keys (the post-2025 key system)
        # carry an "sb_secret_" prefix plus a long body
        # (Supabase's API-key documentation fixes that prefix;
        # the legacy service-role JWT and the "sbp_" personal
        # access token are different shapes). The existing
        # Supabase pattern covers only "sbp_", so a project
        # secret key pasted into a session record surfaced
        # only behind a named assignment. Backend wiring runs
        # inside agent sessions, so the same gap applied.
        "supabase_secret_key",
        re.compile(rb"sb_secret_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Samsara API tokens carry a "samsara_api_" prefix plus
        # a long alphanumeric body (the Samsara API docs show
        # bearer tokens in that prefixed form). Fleet/telematics
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "samsara_api_token",
        re.compile(rb"samsara_api_[A-Za-z0-9]{30,}"),
        0,
    ),
    (
        # WooCommerce consumer keys are "ck_" plus exactly 40
        # lowercase hex characters (WooCommerce generates the
        # pair as "ck_" / "cs_" plus wc_rand_hash(); integration
        # references fix both bodies at 40 hex digits). Store
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "woocommerce_consumer_key",
        re.compile(rb"ck_[a-f0-9]{40}"),
        0,
    ),
    (
        # WooCommerce consumer secrets are "cs_" plus exactly
        # 40 lowercase hex characters (the secret half of the
        # pair above; it is shown only once at generation).
        # Store wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "woocommerce_consumer_secret",
        re.compile(rb"cs_[a-f0-9]{40}"),
        0,
    ),
    (
        # Cerebras API keys are "csk-" plus exactly 48 lowercase
        # letters or digits (Cerebras integration docs state the
        # key starts with "csk-"; the gitleaks-style rule fixes the
        # body at 48 lowercase alphanumeric characters). Inference
        # work runs inside agent sessions, so the same
        # fallback-only gap applied.
        "cerebras_api_key",
        re.compile(rb"csk-[a-z0-9]{48}"),
        0,
    ),
    (
        # Voyage AI API keys are routed by prefix: dashboard keys
        # start with "pa-" and go to api.voyageai.com, while
        # MongoDB Atlas Model API keys start with "al-" and go to
        # ai.mongodb.com (the official voyageai SDK / LiteLLM
        # routing behaviour). Embedding and rerank wiring runs
        # inside agent sessions, so the same fallback-only gap
        # applied. The short prefixes are only matched with a
        # long body to keep look-alikes from firing.
        "voyage_api_key",
        re.compile(rb"(?:pa|al)-[A-Za-z0-9_\-]{30,}"),
        0,
    ),
    (
        # Infracost API tokens are "ico-" plus exactly 32
        # alphanumeric characters (the gitleaks
        # infracost-api-token rule fixes that shape).
        # Cost-estimation wiring runs inside agent sessions, so
        # a token pasted into a session record surfaced only
        # behind a "Bearer" prefix or a named assignment before.
        "infracost_api_token",
        re.compile(rb"ico-[A-Za-z0-9]{32}"),
        0,
    ),
    (
        # HashiCorp Terraform Cloud / Enterprise API tokens are
        # 14 alphanumeric characters, the literal ".atlasv1."
        # label, and a 60-70 character body (the gitleaks
        # hashicorp-tf-api-token rule fixes that shape; the
        # existing HashiCorp pattern covers only Vault "hvs."
        # tokens, a different product). Infrastructure work
        # runs inside agent sessions, so the same fallback-only
        # gap applied.
        "hashicorp_tf_api_token",
        re.compile(rb"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9\-_=]{60,70}"),
        0,
    ),
    (
        # Unkey root keys start with "unkey_" followed by a
        # base58-encoded random body (Unkey's root-key
        # documentation fixes that prefix; the keys Unkey
        # issues to end users carry caller-chosen prefixes,
        # so only the root-key form is named here). API-key
        # management wiring runs inside agent sessions, so a
        # root key pasted into a session record surfaced only
        # behind a named assignment before.
        "unkey_root_key",
        re.compile(rb"unkey_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Polar access tokens are prefixed by token class:
        # "polar_oat_" (organization access tokens),
        # "polar_at_u_" (OAuth access tokens) and
        # "polar_cst_" (customer session tokens), each plus
        # a long body (Polar's authentication documentation
        # fixes those prefixes). Billing wiring runs inside
        # agent sessions, so the same fallback-only gap
        # applied.
        "polar_access_token",
        re.compile(rb"polar_(?:oat_|at_u_|at_|cst_)[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Defined Networking API tokens are "dnkey-" plus a
        # 26-character segment, a hyphen and a 52-character
        # segment (the gitleaks defined-networking-api-token
        # rule fixes that shape). Nebula network wiring runs
        # inside agent sessions, so a token pasted into a
        # session record surfaced only behind a named
        # assignment before.
        "defined_networking_api_token",
        re.compile(rb"dnkey-[A-Za-z0-9=_\-]{26}-[A-Za-z0-9=_\-]{52}"),
        0,
    ),
    (
        # Adafruit IO keys are "aio_" plus exactly 28
        # alphanumeric characters (the aio_ prefix and the
        # 28-character body are the documented example shape).
        # IoT wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "adafruit_io_key",
        re.compile(rb"aio_[A-Za-z0-9]{28}"),
        0,
    ),
    (
        # Trigger.dev secret keys are prefixed by environment:
        # "tr_dev_" for development and "tr_prod_" for
        # production, each plus a long body (Trigger.dev's
        # authentication documentation fixes those prefixes).
        # Background-job wiring runs inside agent sessions, so
        # a key pasted into a session record surfaced only
        # behind a named assignment before.
        "triggerdev_secret_key",
        re.compile(rb"tr_(?:dev|prod)_[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Dub API keys start with "dub_" plus a long body
        # (Dub's API-key documentation fixes that prefix).
        # Link-management wiring runs inside agent sessions,
        # so the same fallback-only gap applied.
        "dub_api_key",
        re.compile(rb"dub_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # NuGet API keys start with "oy2" plus exactly 43
        # lowercase alphanumeric characters (46 characters in
        # total; documented secret examples fix that shape).
        # Package-publishing wiring runs inside agent sessions,
        # so a key pasted into a session record surfaced only
        # behind a named assignment before.
        "nuget_api_key",
        re.compile(rb"oy2[a-z0-9]{43}"),
        0,
    ),
    (
        # Checkout.com sandbox secret keys are "sk_sbox_" plus
        # a long body (Checkout's API reference fixes the
        # sandbox secret format as "sk_sbox_..." and the public
        # "pk_sbox_..." form is intentionally not matched; the
        # production "sk_..." form has no distinguishing label).
        # Payment wiring runs inside agent sessions, so the
        # same fallback-only gap applied.
        "checkout_sandbox_secret_key",
        re.compile(rb"sk_sbox_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # ClickUp personal API tokens are "pk_" plus an
        # 8-digit user id, an underscore and a long uppercase
        # alphanumeric body (documented examples and secret
        # format references fix that shape; the "pk_" prefix
        # alone is shared with public keys of other services,
        # so the digit/underscore structure is required).
        # Task wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "clickup_personal_token",
        re.compile(rb"pk_[0-9]{8}_[A-Z0-9]{32,}"),
        0,
    ),
    (
        # Ghost Admin API keys are an id/secret pair: exactly
        # 24 lowercase hex characters, a colon and exactly 64
        # lowercase hex characters (Ghost's integration docs
        # and the official Admin API client fix that format;
        # the read-only Content API key is a bare hex string
        # and is intentionally not matched). Blog-publishing
        # wiring runs inside agent sessions, so the same
        # fallback-only gap applied.
        "ghost_admin_api_key",
        re.compile(rb"[0-9a-f]{24}:[0-9a-f]{64}"),
        0,
    ),
    (
        # Braintree (PayPal) access tokens are
        # "access_token$production$" plus exactly 16 lowercase
        # alphanumeric characters, a "$" and exactly 32 lowercase
        # hex characters (the gitleaks braintree-access-token rule
        # fixes that shape; the sandbox label form is not issued
        # for production payment wiring). Payment wiring runs
        # inside agent sessions, so the same fallback-only gap
        # applied.
        "braintree_access_token",
        re.compile(rb"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
        0,
    ),
    (
        # Facebook access tokens start with the fixed marker
        # "EAACEdEose0cBA" plus a long alphanumeric body (the
        # gitleaks facebook-access-token rule fixes that shape).
        # Social-publishing wiring runs inside agent sessions,
        # so the same fallback-only gap applied.
        "facebook_access_token",
        re.compile(rb"EAACEdEose0cBA[0-9A-Za-z]{20,}"),
        0,
    ),
    (
        # Google OAuth access tokens are "ya29." plus a long
        # base64url body (the gitleaks google-oauth-access-token
        # shape; Google's own OAuth records use the same prefix).
        # Only the AIza API-key form was covered, so an OAuth token
        # pasted into a session record -- the standard credential in
        # gcloud / Drive / Gmail wiring -- surfaced only behind a
        # Bearer prefix or a named assignment before.
        "google_oauth_access_token",
        re.compile(rb"ya29\.[A-Za-z0-9_\-]{20,}"),
        0,
    ),
    (
        # Fireworks AI API keys are "fw_" plus a long
        # alphanumeric body (Warp's secret-redaction list fixes
        # the shape at fw_ plus 24 alphanumeric characters;
        # Fireworks' own docs use the same fw_ prefix). AI
        # inference wiring runs inside agent sessions, so a key
        # pasted into a transcript was missed entirely before --
        # no pattern named the format.
        "fireworks_api_key",
        re.compile(rb"fw_[A-Za-z0-9]{24,}"),
        0,
    ),
    (
        # Hugging Face organization access tokens are
        # "api_org_" plus a long alphanumeric body (the gitleaks
        # huggingface-organization-api-token shape). Only the
        # user-token "hf_" form was covered, so an org token --
        # the credential shared across a team's agent sessions --
        # pasted into a record surfaced only behind a named
        # assignment before.
        "huggingface_org_token",
        re.compile(rb"api_org_[A-Za-z0-9]{20,}"),
        0,
    ),
    (
        # Okta API tokens are "00" plus exactly 40 word / hyphen
        # characters (42 in total). That shape alone is too generic
        # to fire on, so -- exactly as the gitleaks
        # okta-access-token rule does -- the pattern is
        # semi-generic: it only fires behind an "okta" identifier
        # and an assignment separator, and group 1 is the secret.
        # SSO wiring runs inside agent sessions, so a token pasted
        # into a transcript was missed entirely before (a bare
        # 42-char string matches no other pattern).
        "okta_access_token",
        re.compile(
            rb"(?i)okta[ \t\w.\-]{0,20}[:=][ \t\x22']{0,3}"
            rb"(00[A-Za-z0-9_\-]{40})"
        ),
        1,
    ),
    (
        # Adobe OAuth client secrets are "p8e-" plus exactly 32
        # alphanumeric characters (the gitleaks adobe-client-secret
        # rule). Adobe integration work runs inside agent sessions,
        # so a secret pasted into a transcript only surfaced behind
        # a Bearer <redacted> or a named assignment before.
        "adobe_client_secret",
        re.compile(rb"p8e-[A-Za-z0-9]{32}"),
        0,
    ),
    (
        # Microsoft Teams incoming webhook URLs embed the credential
        # in the path: https://<tenant>.webhook.office.com/webhookb2/
        # <group GUID>@<tenant GUID>/IncomingWebhook/<32 hex>/<GUID>,
        # with an optional trailing segment. Notification wiring runs
        # inside agent sessions, and the URL alone grants posting, so
        # a pasted webhook URL was missed entirely before (same gap
        # as the Discord / Slack webhook patterns).
        "microsoft_teams_webhook_url",
        re.compile(
            rb"https://[A-Za-z0-9\-]+\.webhook\.office\.com"
            rb"/webhookb2/"
            rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            rb"@[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            rb"/IncomingWebhook/[0-9a-f]{32}/"
            rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        ),
        0,
    ),
    (
        # Google OAuth client secrets are "GOCSPX-" plus exactly 28
        # letters, digits, underscores or hyphens (the shape secret
        # scanners key on; Google's own docs do not publish the
        # format). OAuth wiring for Gmail / Drive / Calendar runs
        # inside agent sessions, and the downloaded client JSON is
        # exactly what gets pasted into a transcript; only the API
        # key (AIza...) and access token (ya29....) forms were
        # covered, so the client secret surfaced only behind a
        # Bearer <redacted> or a named assignment before.
        "google_oauth_client_secret",
        re.compile(rb"GOCSPX-[A-Za-z0-9_\-]{28}"),
        0,
    ),
    (
        # Slack configuration access tokens are "xoxe.xoxp-" (or
        # "xoxe.xoxb-"), a digit, a dash and a long uppercase /
        # digit body (160+ characters). They drive the App Manifest
        # APIs, so manifest work inside agent sessions pastes them
        # into transcripts; the xox[baprs] pattern cannot match the
        # "xoxe." prefix, so they were missed entirely before.
        "slack_configuration_access_token",
        re.compile(rb"xoxe\.xox[pb]-[0-9]-[A-Za-z0-9]{100,}"),
        0,
    ),
    (
        # Slack configuration refresh tokens are "xoxe-", a digit,
        # a dash and a long alphanumeric body (about 146
        # characters). They accompany the access token above and
        # mint fresh pairs until rotated, so the refresh form is
        # the longer-lived credential of the pair.
        "slack_configuration_refresh_token",
        re.compile(rb"xoxe-[0-9]-[A-Za-z0-9]{100,}"),
        0,
    ),
    (
        # Trello access tokens are exactly 32 alphanumeric /
        # hyphen characters with no fixed prefix, so -- as the
        # gitleaks trello-access-token rule does -- the pattern
        # is semi-generic: it only fires behind a "trello"
        # identifier and an assignment separator, and group 1
        # is the token. Board-automation wiring runs inside
        # agent sessions, so a token pasted into a record under
        # its TRELLO_TOKEN name was missed before; a bare
        # 32-character string elsewhere is intentionally not
        # matched.
        "trello_access_token",
        re.compile(
            rb"(?i)(?:trello)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9\-]{32})(?![A-Za-z0-9\-])"
        ),
        1,
    ),
    (
        # Squarespace access tokens are UUID-shaped (hex
        # 8-4-4-4-12) with no fixed prefix, so -- as the
        # gitleaks squarespace-access-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "squarespace" identifier and an assignment separator,
        # and group 1 is the token. Site-management wiring runs
        # inside agent sessions, so a token pasted into a
        # record under its SQUARESPACE_TOKEN name was missed
        # before; a bare UUID elsewhere is intentionally not
        # matched.
        "squarespace_access_token",
        re.compile(
            rb"(?i)(?:squarespace)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # JFrog API keys are exactly 73 alphanumeric characters
        # with no fixed prefix, so -- as the gitleaks
        # jfrog-api-key rule does -- the pattern is
        # semi-generic: it only fires behind a "jfrog"
        # identifier and an assignment separator, and group 1
        # is the key. Artifact-repository wiring runs inside
        # agent sessions, so a key pasted into a record under
        # its JFROG_API_KEY name was missed before (the
        # existing Artifactory patterns cover only the
        # "AKCp..." API-key and "cmVmd..." reference-token
        # forms); a bare 73-character string elsewhere is
        # intentionally not matched.
        "jfrog_api_key",
        re.compile(
            rb"(?i)(?:jfrog)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{73})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # KuCoin access tokens are exactly 24 lowercase hex
        # characters with no fixed prefix, so -- as the
        # gitleaks kucoin-access-token rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "kucoin" identifier and an assignment separator,
        # and group 1 is the token. Exchange-API wiring runs
        # inside agent sessions, so a token pasted into a
        # record under its KUCOIN_TOKEN name was missed
        # before; a bare 24-hex string elsewhere is
        # intentionally not matched.
        "kucoin_access_token",
        re.compile(
            rb"(?i)(?:kucoin)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{24})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # FreshBooks access tokens are exactly 64 lowercase
        # alphanumeric characters with no fixed prefix, so --
        # as the gitleaks freshbooks-access-token rule does --
        # the pattern is semi-generic: it only fires behind a
        # "freshbooks" identifier and an assignment separator,
        # and group 1 is the token. Accounting wiring runs
        # inside agent sessions, so a token pasted into a
        # record under its FRESHBOOKS_TOKEN name was missed
        # before; a bare 64-character string elsewhere is
        # intentionally not matched.
        "freshbooks_access_token",
        re.compile(
            rb"(?i)(?:freshbooks)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{64})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # KuCoin secret keys are UUID-shaped (hex 8-4-4-4-12)
        # with no fixed prefix, so -- as the gitleaks
        # kucoin-secret-key rule does -- the pattern is
        # semi-generic: it only fires behind a "kucoin"
        # identifier and an assignment separator, and group 1
        # is the key. This is the secret half of the KuCoin
        # API credential pair; the existing kucoin pattern
        # covers only the 24-hex access token form, so a
        # secret pasted under its KUCOIN_SECRET name was
        # missed before; a bare UUID elsewhere is
        # intentionally not matched.
        "kucoin_secret_key",
        re.compile(
            rb"(?i)(?:kucoin)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Bittrex access tokens are exactly 32 alphanumeric
        # characters with no fixed prefix, so -- as the gitleaks
        # bittrex-access-token rule does -- the pattern is
        # semi-generic: it only fires behind a "bittrex"
        # identifier and an assignment separator, and group 1
        # is the token. The gitleaks bittrex-secret-key rule
        # uses the same shape for the secret half of the pair,
        # so this one pattern covers both halves. Exchange
        # wiring runs inside agent sessions, so a token pasted
        # into a record under its BITTREX name was missed
        # before; a bare 32-character string elsewhere is
        # intentionally not matched.
        "bittrex_access_token",
        re.compile(
            rb"(?i)(?:bittrex)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{32})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Looker client secrets are exactly 24 alphanumeric
        # characters with no fixed prefix, so -- as the
        # gitleaks looker-client-secret rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "looker" identifier and an assignment separator, and
        # group 1 is the secret. The 20-character Looker
        # client ID is an identifier rather than a secret and
        # is intentionally not matched, as is a bare
        # 24-character string elsewhere.
        "looker_client_secret",
        re.compile(
            rb"(?i)(?:looker)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{24})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Dropbox long-lived API tokens have no fixed prefix,
        # so -- as the gitleaks dropbox-long-lived-api-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "dropbox" identifier and an assignment
        # separator, and group 1 is the token. The body shape
        # is fixed by that rule: 11 alphanumeric characters,
        # the literal marker "AAAAAAAAAA" and 43 characters of
        # [a-z0-9\-_=]. The existing pattern covers only the
        # "sl." short-lived form, so a long-lived token pasted
        # into a record under its DROPBOX name was missed
        # before; a bare token string elsewhere is
        # intentionally not matched.
        "dropbox_long_lived_token",
        re.compile(
            rb"(?i)(?:dropbox)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{11}AAAAAAAAAA[a-z0-9\-_=]{43})(?![a-z0-9\-_=])"
        ),
        1,
    ),
    (
        # Bitbucket client secrets are exactly 64 extended
        # alphanumeric characters with no fixed prefix, so --
        # as the gitleaks bitbucket-client-secret rule does --
        # the pattern is semi-generic: it only fires behind a
        # "bitbucket" identifier and an assignment separator,
        # and group 1 is the secret. The existing bitbucket
        # pattern covers only the ATBB / ATCT prefixed app
        # password and access token forms, so an OAuth client
        # secret pasted into a record under its BITBUCKET name
        # was missed before; a bare 64-character string
        # elsewhere is intentionally not matched. (The
        # 32-character client ID half is an identifier and is
        # not matched.)
        "bitbucket_client_secret",
        re.compile(
            rb"(?i)(?:bitbucket)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9\-_=+]{64})(?![A-Za-z0-9\-_=+])"
        ),
        1,
    ),
    (
        # Twitter API secrets are exactly 50 alphanumeric
        # characters with no fixed prefix, so -- as the
        # gitleaks twitter-api-secret rule does -- the pattern
        # is semi-generic: it only fires behind a "twitter"
        # identifier and an assignment separator, and group 1
        # is the secret. No pattern above names the Twitter
        # formats, so an API secret pasted into a record under
        # its TWITTER name was missed before; a bare
        # 50-character string elsewhere is intentionally not
        # matched.
        "twitter_api_secret",
        re.compile(
            rb"(?i)(?:twitter)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{50})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Sanity session and robot tokens have no documented
        # fixed prefix or length, so the pattern is
        # semi-generic: it only fires behind the exact
        # `authToken` key that the Sanity CLI writes into its
        # config file (~/.config/sanity/config.json, per
        # Sanity's official CLI authentication documentation,
        # verified 2026-12-11), and group 1 is the token. A
        # bare long string elsewhere is intentionally not
        # matched; the generic_assignment pattern can also
        # fire on the same line, which is fine.
        "sanity_auth_token",
        re.compile(
            rb"(?i)authToken[ \t\x22\x27]{0,3}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9._\-/+]{20,})(?![A-Za-z0-9._\-/+])"
        ),
        1,
    ),
    (
        # Appwrite CLI login sessions are stored as a cookie
        # value in the CLI prefs file (~/.appwrite/prefs.json;
        # Appwrite's own blog post on the Console terminal,
        # verified 2026-12-11, states the CLI writes its prefs
        # there, and CVE-2023-50974 records that the login
        # credentials land in that file in plaintext). The
        # cookie has no documented fixed prefix or length, so
        # the pattern is semi-generic: it only fires behind
        # the exact `cookie` key, and group 1 is the value. A
        # bare long string elsewhere is intentionally not
        # matched.
        "appwrite_session_cookie",
        re.compile(
            rb"(?i)cookie[ \t\x22\x27]{0,3}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9._\-/+=]{20,})(?![A-Za-z0-9._\-/+=])"
        ),
        1,
    ),
    (
        # Appwrite server API keys saved by the CLI (via
        # `appwrite client --key`) into the same prefs file
        # use the current `standard_` prefix followed by a
        # long body, so the pattern names that format and
        # group 1 is the whole key. No pattern above names
        # this format, so a saved Appwrite API key was only
        # caught if it happened to sit behind a generic
        # assignment name.
        "appwrite_api_key",
        re.compile(
            rb"(standard_[A-Za-z0-9._\-/+]{20,})(?![A-Za-z0-9._\-/+])"
        ),
        1,
    ),
    (
        # Convex CLI login tokens are stored as the
        # accessToken value in the CLI config file
        # (~/.convex/config.json; Convex's official deploy
        # key documentation, verified 2026-12-11, states
        # logging in stores a user token at
        # ~/.convex/config.json which is used automatically
        # for all CLI use). The token is an opaque OAuth
        # access token with no documented fixed prefix or
        # length, so the pattern is semi-generic: it only
        # fires behind the exact `accessToken` key, and
        # group 1 is the value. A bare long string elsewhere
        # is intentionally not matched.
        "convex_access_token",
        re.compile(
            rb"(?i)accessToken[ \t\x22\x27]{0,3}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9._\-/+=]{20,})(?![A-Za-z0-9._\-/+=])"
        ),
        1,
    ),
    (
        # Datadog API keys and application keys are stored
        # in plaintext in the dogshell configuration file
        # ~/.dogrc under the `apikey` / `appkey` keys of the
        # [Connection] section (Datadog's official dogshell
        # documentation, verified 2026-12-11). Both key kinds
        # are 32-character hexadecimal strings, so the
        # pattern is anchored on the exact `apikey` / `appkey`
        # keys and requires a 32-hex value; group 1 is the
        # value. A bare 32-hex string elsewhere is
        # intentionally not matched.
        "datadog_api_key",
        re.compile(
            rb"(?i)(?:apikey|appkey)[ \t]{0,3}[:=][ \t]{0,3}"
            rb"([0-9a-f]{32})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Gitea access tokens in the classic format are
        # exactly 40 lowercase hexadecimal characters. The
        # tea CLI (Gitea's official command-line client)
        # stores the login token in plaintext YAML under
        # the `token` key of each login in its config file
        # ~/.config/tea/config.yml (tea config
        # documentation and the tea config package, verified
        # 2026-12-11). The pattern is anchored on the exact
        # `token:` YAML key and requires a 40-hex value, so
        # a bare 40-hex string elsewhere is intentionally
        # not matched; group 1 is the value.
        "gitea_tea_token",
        re.compile(
            rb"(?i)\btoken[ \t]{0,3}:[ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Rancher API tokens are split by the Rancher CLI
        # into an access key (`token-` plus a short suffix)
        # and a secret key (a long random alphanumeric
        # string), and `rancher login` stores both in
        # plaintext JSON in ~/.rancher/cli2.json under the
        # `accessKey` / `secretKey` fields of each entry in
        # the `Servers` map (rancher/cli config package and
        # README, verified 2026-12-11). Both patterns are
        # anchored on the exact JSON keys; group 1 is the
        # value. A bare long alphanumeric string elsewhere
        # is intentionally not matched.
        "rancher_access_key",
        re.compile(
            rb"(?i)\x22accessKey\x22[ \t]{0,3}:[ \t]{0,3}\x22"
            rb"(token-[A-Za-z0-9]{4,})\x22"
        ),
        1,
    ),
    (
        "rancher_secret_key",
        re.compile(
            rb"(?i)\x22secretKey\x22[ \t]{0,3}:[ \t]{0,3}\x22"
            rb"([A-Za-z0-9]{32,})\x22"
        ),
        1,
    ),
    (
        # Stellar secret keys are StrKeys: "S" plus 55
        # base32 characters (A-Z, 2-7), 56 characters in
        # total. The Stellar CLI writes identities in
        # plaintext TOML to ~/.config/stellar/identity/
        # <NAME>.toml unless --secure-store is used
        # (Stellar Developer Docs: CLI quickstart /
        # architecture pages, verified 2026-12-11), with
        # the secret key under the `secret_key` key. No
        # existing pattern names the bare StrKey form, so
        # a secret key in an identity file only surfaced
        # behind a named assignment before. The matching
        # public key starts with "G" and does not match.
        "stellar_secret_key",
        re.compile(rb"\bS[A-Z2-7]{55}\b"),
        0,
    ),
    (
        # Kubo (IPFS) node private keys are base64-encoded
        # libp2p private keys stored in plaintext JSON in
        # ~/.ipfs/config under Identity.PrivKey (kubo
        # config package: DefaultPathRoot "~/.ipfs",
        # DefaultConfigFile "config", Identity.PrivKey,
        # verified 2026-12-11). Whoever holds the PrivKey
        # controls the node's peer identity. The key name
        # "PrivKey" matches no generic_assignment component
        # (bare "key" is not one), so this pattern is
        # anchored on the JSON key itself. The PeerID in
        # the same object is public and is not matched.
        "ipfs_privkey",
        re.compile(rb"\"PrivKey\"\s*:\s*\"([A-Za-z0-9+/]{40,}={0,2})\""),
        1,
    ),
    (
        # Render CLI tokens are "rnd_cli_" plus a long
        # alphanumeric body (Render's official CLI docs show
        # the cli.yaml example value as
        # "rnd_cli_xxxxxxxxxxxxxxxxxxxx"). `render login`
        # writes the token in plaintext YAML to
        # ~/.render/cli.yaml under the `token` key
        # (Render CLI docs / power-user tutorials, verified
        # 2026-12-11). The existing render_api_key pattern
        # requires "rnd_" followed directly by alphanumerics,
        # so the "cli_" infix breaks it, and
        # generic_assignment excludes underscores from the
        # value, so neither pattern catches a CLI token.
        "render_cli_token",
        re.compile(rb"rnd_cli_[A-Za-z0-9]{16,}"),
        0,
    ),
    (
        # Contentful delivery API tokens are exactly 43
        # characters of [a-z0-9\-_=] with no fixed prefix, so
        # -- as the gitleaks contentful-delivery-api-token
        # rule does -- the pattern is semi-generic: it only
        # fires behind a "contentful" identifier and an
        # assignment separator, and group 1 is the token. The
        # existing contentful pattern covers only the
        # "CFPAT-" personal access token form, so a delivery
        # token pasted into a record under its CONTENTFUL
        # name was missed before; a bare 43-character string
        # elsewhere is intentionally not matched.
        "contentful_delivery_api_token",
        re.compile(
            rb"(?i)(?:contentful)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9\-_=]{43})(?![A-Za-z0-9\-_=])"
        ),
        1,
    ),
    (
        # Discord client secrets are exactly 32 extended
        # alphanumeric characters with no fixed prefix, so -- as
        # the gitleaks discord-client-secret rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "discord" identifier and an assignment separator, and
        # group 1 is the secret. The existing discord pattern
        # covers only the three-segment bot token form, so an
        # OAuth client secret pasted into a record under its
        # DISCORD name was missed before; a bare 32-character
        # string elsewhere is intentionally not matched.
        "discord_client_secret",
        re.compile(
            rb"(?i)(?:discord)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9_\-]{32})(?![A-Za-z0-9_\-])"
        ),
        1,
    ),
    (
        # Cloudflare Global API keys are exactly 37 lowercase
        # hex characters with no fixed prefix, so -- as the
        # gitleaks cloudflare-global-api-key rule does -- the
        # pattern is semi-generic: it only fires behind a
        # "cloudflare" identifier and an assignment separator,
        # and group 1 is the key. The existing cloudflare
        # pattern covers only the prefixed cfk_ / cfut_ /
        # cfat_ / cfoat_ token forms, so a legacy Global API
        # key pasted into a record under its CLOUDFLARE name
        # was missed before; a bare 37-hex string elsewhere
        # is intentionally not matched.
        "cloudflare_global_api_key",
        re.compile(
            rb"(?i)(?:cloudflare)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{37})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # Asana client secrets are exactly 32 lowercase
        # alphanumeric characters with no fixed prefix, so -- as
        # the gitleaks asana-client-secret rule does -- the
        # pattern is semi-generic: it only fires behind an
        # "asana" identifier and an assignment separator, and
        # group 1 is the secret. The existing asana pattern
        # covers only the "1/..." personal access token form, so
        # an OAuth client secret pasted into a record under its
        # ASANA name was missed before; a bare 32-character
        # string elsewhere is intentionally not matched.
        "asana_client_secret",
        re.compile(
            rb"(?i)(?:asana)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{32})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Alibaba Cloud secret keys are exactly 30 lowercase
        # alphanumeric characters with no fixed prefix, so -- as
        # the gitleaks alibaba-secret-key rule does -- the
        # pattern is semi-generic: it only fires behind an
        # "alibaba" identifier and an assignment separator, and
        # group 1 is the key. The existing alibaba pattern
        # covers only the "LTAI..." AccessKey ID form, so a
        # secret key pasted into a record under its ALIBABA name
        # was missed before; a bare 30-character string
        # elsewhere is intentionally not matched.
        "alibaba_secret_key",
        re.compile(
            rb"(?i)(?:alibaba)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{30})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Cloudflare Origin CA keys are "v1.0-" plus exactly 24
        # lowercase hex characters, a hyphen and exactly 146
        # lowercase hex characters (the gitleaks
        # cloudflare-origin-ca-key rule). The existing Cloudflare
        # patterns cover the cfk_ / cfut_ / cfat_ / cfoat_ API
        # tokens and the semi-generic Global API key only, so an
        # Origin CA key pasted into a session record was missed.
        "cloudflare_origin_ca_key",
        re.compile(rb"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}"),
        0,
    ),
    (
        # New Relic Insights insert keys are "NRII-" plus exactly
        # 32 lowercase alphanumeric / hyphen characters (the
        # gitleaks new-relic-insert-key rule). The existing New
        # Relic patterns cover only the NRAK- user API key and
        # the NRJS- browser token, so an insert key pasted into
        # a session record was missed.
        "new_relic_insert_key",
        re.compile(rb"NRII-[a-z0-9\-]{32}"),
        0,
    ),
    (
        # 1Password secret keys are "A3-" plus hyphen-separated
        # uppercase alphanumeric segments of 6, 11 (or 6+5), 5, 5
        # and 5 characters (the gitleaks 1password-secret-key rule
        # fixes that shape; 1Password documents the secret key as
        # the account credential shown only at sign-up). The
        # existing 1Password pattern covers only the "ops_"
        # service-account token, so a secret key pasted into a
        # session record was missed.
        "onepassword_secret_key",
        re.compile(
            rb"A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})"
            rb"-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}"
        ),
        0,
    ),
    (
        # Adafruit API keys are exactly 32 lowercase alphanumeric /
        # underscore / hyphen characters with no prefix, so -- as
        # the gitleaks adafruit-api-key rule does -- the pattern
        # is semi-generic: it only fires behind an "adafruit"
        # identifier and an assignment separator, and group 1 is
        # the secret. The existing Adafruit pattern covers only
        # the "aio_" IO key form, so an API key pasted into a
        # record under its ADAFRUIT name was missed before; a bare
        # 32-character string elsewhere is intentionally not
        # matched.
        "adafruit_api_key",
        re.compile(
            rb"(?i)(?:adafruit)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9_\-]{32})(?![a-z0-9_\-])"
        ),
        1,
    ),
    (
        # Heroku API keys in the original (v1) format are a bare
        # UUID with no prefix, so -- as the gitleaks heroku-api-key
        # rule does -- the pattern is semi-generic: it only fires
        # behind a "heroku" identifier and an assignment separator,
        # and group 1 is the secret. The existing Heroku pattern
        # covers only the "HRKU-AA..." v2 form, so a v1 key pasted
        # into a record under its HEROKU name was missed before; a
        # bare UUID elsewhere is intentionally not matched.
        "heroku_api_key",
        re.compile(
            rb"(?i)(?:heroku)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
            rb"(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Linear client secrets are exactly 32 lowercase hex
        # characters with no prefix, so -- as the gitleaks
        # linear-client-secret rule does -- the pattern is
        # semi-generic: it only fires behind a "linear" identifier
        # and an assignment separator, and group 1 is the secret.
        # The existing Linear pattern covers only the "lin_api_..."
        # API key form, so an OAuth client secret pasted into a
        # record under its LINEAR name was missed before; a bare
        # 32-hex string elsewhere is intentionally not matched.
        "linear_client_secret",
        re.compile(
            rb"(?i)(?:linear)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{32})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # Bugsnag API keys are exactly 32 lowercase hex characters
        # with no prefix (Bugsnag's own Go notifier documents the
        # example key "c9d60ae4c7e70c4b6c4ebd3e8056d2b8"), so -- as
        # the gitleaks bugsnag-api-key rule does -- the pattern is
        # semi-generic: it only fires behind a "bugsnag" identifier
        # and an assignment separator, and group 1 is the secret. A
        # bare 32-hex string elsewhere is intentionally not matched.
        "bugsnag_api_key",
        re.compile(
            rb"(?i)(?:bugsnag)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{32})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # Rollbar access tokens in the legacy / v1 form are exactly
        # 32 lowercase hex characters with no prefix (the rollbar-cli
        # documentation states legacy and v1 tokens have 32
        # hexadecimal characters), so -- as the gitleaks
        # rollbar-access-token rule does -- the pattern is
        # semi-generic: it only fires behind a "rollbar" identifier
        # and an assignment separator, and group 1 is the secret.
        # The longer v2 token form is intentionally not matched,
        # and a bare 32-hex string elsewhere is intentionally not
        # matched either.
        "rollbar_access_token",
        re.compile(
            rb"(?i)(?:rollbar)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-f0-9]{32})(?![a-f0-9])"
        ),
        1,
    ),
    (
        # GitLab pipeline trigger tokens are "glptt-" plus exactly
        # 40 lowercase hex characters (the gitleaks gitlab-ptt
        # rule). CI wiring runs inside agent sessions, so a trigger
        # token pasted into a transcript only surfaced behind a
        # "Bearer" prefix or a named assignment before; the
        # existing GitLab patterns cover glpat- / glrt- / gldt- /
        # glsoat- / gloas- / glcbt- / glft- forms only.
        "gitlab_pipeline_trigger_token",
        re.compile(rb"glptt-[0-9a-f]{40}"),
        0,
    ),
    (
        # JFrog identity tokens are exactly 64 lowercase
        # alphanumeric characters with no prefix, so -- as the
        # gitleaks jfrog-identity-token rule does -- the pattern
        # is semi-generic: it only fires behind a "jfrog" /
        # "artifactory" identifier and an assignment separator,
        # and group 1 is the secret. The existing JFrog pattern
        # covers only the 73-character API key form, so an
        # identity token pasted into a record under its JFROG
        # name was missed before; a bare 64-character string
        # elsewhere is intentionally not matched.
        "jfrog_identity_token",
        re.compile(
            rb"(?i)(?:jfrog|artifactory)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{64})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # GitLab Kubernetes Agent tokens are "glagent-" plus exactly
        # 50 word / hyphen / underscore characters (the gitleaks
        # gitlab-kubernetes-agent-token rule). Agent tokens connect
        # clusters to GitLab projects, so one pasted into a session
        # record was missed before; the existing GitLab patterns
        # cover glpat- / glrt- / gldt- / glsoat- / gloas- / glcbt- /
        # glft- / glptt- forms only.
        "gitlab_kubernetes_agent_token",
        re.compile(rb"glagent-[0-9a-zA-Z_\-]{50}(?![0-9a-zA-Z_\-])"),
        0,
    ),
    (
        # Settlemint application access tokens are "sm_aat_" plus
        # exactly 16 alphanumeric characters (the gitleaks
        # settlemint-application-access-token rule). Blockchain
        # platform wiring runs inside agent sessions, so one pasted
        # into a record was missed before; no Settlemint pattern
        # existed at all.
        "settlemint_application_access_token",
        re.compile(rb"sm_aat_[0-9a-zA-Z]{16}(?![0-9a-zA-Z])"),
        0,
    ),
    (
        # GitLab session cookies are "_gitlab_session=" plus exactly
        # 32 lowercase alphanumeric characters (the gitleaks
        # gitlab-session-cookie rule). A session cookie pasted into
        # a record (a copied Cookie header, a HAR dump) grants the
        # web session, so it was missed before; the existing GitLab
        # patterns cover token prefixes only, never cookies. Group 1
        # is the cookie value.
        "gitlab_session_cookie",
        re.compile(rb"_gitlab_session=([0-9a-z]{32})(?![0-9a-z])"),
        1,
    ),
    (
        # Settlemint personal access tokens are "sm_pat_" plus
        # exactly 16 alphanumeric characters (the gitleaks
        # settlemint-personal-access-token rule). The existing
        # Settlemint pattern covers only the "sm_aat_" application
        # form, so a personal token pasted into a record was missed.
        "settlemint_personal_access_token",
        re.compile(rb"sm_pat_[0-9a-zA-Z]{16}(?![0-9a-zA-Z])"),
        0,
    ),
    (
        # GitLab feature flag client tokens are "glffct-" plus
        # exactly 20 word / hyphen characters (the gitleaks
        # gitlab-feature-flag-client-token rule). A client token
        # embedded in an application config pasted into a record
        # exposes the flag evaluation endpoint, so it was missed
        # before; the existing GitLab patterns cover the other
        # gl-prefixed forms only.
        "gitlab_feature_flag_client_token",
        re.compile(rb"glffct-[0-9a-zA-Z_\-]{20}(?![0-9a-zA-Z_\-])"),
        0,
    ),
    (
        # Settlemint service access tokens are "sm_sat_" plus
        # exactly 16 alphanumeric characters (the gitleaks
        # settlemint-service-access-token rule). The existing
        # Settlemint patterns cover only the "sm_aat_" application
        # and "sm_pat_" personal forms, so a service token pasted
        # into a record was missed.
        "settlemint_service_access_token",
        re.compile(rb"sm_sat_[0-9a-zA-Z]{16}(?![0-9a-zA-Z])"),
        0,
    ),
    (
        # AWS Bedrock long-lived API keys are "ABSK" plus 109 to 269
        # base64 characters and up to two padding characters (the
        # gitleaks aws-amazon-bedrock-api-key-long-lived rule). The
        # existing AWS pattern covers only AKIA / ASIA access key IDs,
        # so a Bedrock key pasted into a record was missed.
        "aws_bedrock_long_lived_api_key",
        re.compile(rb"ABSK[A-Za-z0-9+/]{109,269}={0,2}(?![A-Za-z0-9+/=])"),
        0,
    ),
    (
        # GitLab runner registration tokens are the fixed prefix
        # "GR1348941" plus exactly 20 word / hyphen characters (the
        # gitleaks gitlab-rrt rule). The existing GitLab patterns
        # cover the gl-prefixed forms and "glrt-" runner
        # authentication tokens only, so a registration token pasted
        # into a record was missed.
        "gitlab_runner_registration_token",
        re.compile(rb"GR1348941[A-Za-z0-9_\-]{20}(?![A-Za-z0-9_\-])"),
        0,
    ),
    (
        # Plaid API tokens are "access-" plus an environment name
        # (sandbox / development / production) plus a UUID (the
        # gitleaks plaid-api-token rule). The existing Plaid pattern
        # covers only the 30-character secret key behind a "plaid"
        # identifier, so an access token pasted into a record was
        # missed.
        "plaid_api_token",
        re.compile(
            rb"access-(?:sandbox|development|production)-"
            rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            rb"(?![0-9a-f\-])"
        ),
        0,
    ),
    (
        # Sumo Logic access IDs are "su" plus exactly 12
        # alphanumeric characters, with no service prefix, so this
        # uses the semi-generic form: it fires only behind a
        # `sumo` / `sumologic` identifier and an assignment
        # separator and captures the ID body (the shape fixed by
        # the gitleaks sumologic-access-id rule). A bare
        # 14-character string is intentionally not matched. The ID
        # pairs with the access token above to authenticate, so a
        # pasted pair was only half-detected before.
        "sumologic_access_id",
        re.compile(
            rb"(?i)(?:sumologic|sumo)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"(su[A-Za-z0-9]{12})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # AWS Bedrock short-lived API keys are the fixed prefix
        # "bedrock-api-key-" plus a base64 body (the gitleaks
        # aws-amazon-bedrock-api-key-short-lived rule anchors on the
        # fixed base64 fragment of "bedrock.amazonaws.com" inside
        # that body). The existing Bedrock pattern covers only the
        # long-lived "ABSK..." form, so a short-lived key pasted
        # into a record was missed.
        "aws_bedrock_short_lived_api_key",
        re.compile(rb"bedrock-api-key-[A-Za-z0-9+/=_\-]{20,}(?![A-Za-z0-9+/=_\-])"),
        0,
    ),
    (
        # Mailgun webhook signing keys are exactly 32 characters
        # of [a-h0-9], a hyphen, 8 more and 8 more, with no service
        # prefix, so this uses the semi-generic form: it fires only
        # behind a `mailgun` identifier and an assignment separator
        # and captures the body (the gitleaks mailgun-signing-key
        # rule). The existing Mailgun pattern covers only the
        # "key-..." private API key form, so a signing key pasted
        # into a record was missed.
        "mailgun_signing_key",
        re.compile(
            rb"(?i)(?:mailgun)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?![a-h0-9\-])"
        ),
        1,
    ),
    (
        # Iterable API keys are exactly 32 lowercase hex
        # characters with no service prefix, so this uses the
        # semi-generic form: it fires only behind an `iterable`
        # identifier and an assignment separator and captures
        # the body (the 32-hex shape is what Iterable's own API
        # key documentation examples and incident write-ups of
        # leaked server-side keys show). No Iterable pattern
        # existed before, so a key pasted into a record was
        # missed unless a generic assignment name caught it.
        "iterable_api_key",
        re.compile(
            rb"(?i)(?:iterable)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{32})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Alchemy API keys in the current dashboard form carry
        # the fixed prefix "alcht_" plus a long alphanumeric
        # body (the documented example body is 32 characters;
        # the older bare 32-character form has no prefix and is
        # intentionally not matched). No Alchemy pattern existed
        # before, so a current-form key pasted into a record was
        # missed.
        "alchemy_api_key",
        re.compile(rb"alcht_[A-Za-z0-9]{30,64}(?![A-Za-z0-9])"),
        0,
    ),
    (
        # Finicity client secrets are exactly 20 lowercase
        # alphanumeric characters with no service prefix, so
        # this uses the semi-generic form: it fires only behind
        # a `finicity` identifier and an assignment separator
        # and captures the body (the shape is fixed by the
        # gitleaks finicity-client-secret rule). The existing
        # Finicity pattern covers only the 32-hex API token
        # form, so a client secret pasted into a record was
        # missed before.
        "finicity_client_secret",
        re.compile(
            rb"(?i)(?:finicity)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{20})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # Twitter access tokens are 15 to 25 digits, a hyphen
        # and 20 to 40 alphanumeric characters, with no service
        # prefix, so this uses the semi-generic form: it fires
        # only behind a `twitter` identifier and an assignment
        # separator and captures the body (the shape is fixed
        # by the gitleaks twitter-access-token rule). The
        # existing Twitter pattern covers only the 50-character
        # API secret form, so an access token pasted into a
        # record was missed before.
        "twitter_access_token",
        re.compile(
            rb"(?i)(?:twitter)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9]{15,25}-[A-Za-z0-9]{20,40})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Vercel access tokens are exactly 24 alphanumeric
        # characters with no service prefix, so this uses the
        # semi-generic form: it fires only behind a `vercel`
        # identifier and an assignment separator and captures
        # the body (the shape is fixed by the TruffleHog
        # Vercel token detector). No Vercel pattern existed
        # before, so a token pasted into a deploy record was
        # missed unless a generic assignment name caught it.
        "vercel_access_token",
        re.compile(
            rb"(?i)(?:vercel)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([A-Za-z0-9]{24})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        # Railway API tokens are bare UUIDs with no fixed
        # prefix, so this uses the semi-generic form: it
        # fires only behind a `railway` identifier and an
        # assignment separator and captures the body. No
        # Railway pattern existed before, so a token pasted
        # into a deploy record was missed before; a bare
        # UUID elsewhere is intentionally not matched.
        "railway_api_token",
        re.compile(
            rb"(?i)(?:railway)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f\-])"
        ),
        1,
    ),
    (
        # Webflow API tokens are exactly 64 lowercase hex
        # characters with no service prefix, so this uses the
        # semi-generic form: it fires only behind a `webflow`
        # identifier and an assignment separator and captures
        # the body. No Webflow pattern existed before, so a
        # token pasted into a record was missed before; a bare
        # 64-hex string elsewhere is intentionally not matched.
        "webflow_api_token",
        re.compile(
            rb"(?i)(?:webflow)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{64})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # Todoist API tokens are exactly 40 lowercase hex
        # characters with no service prefix, so this uses the
        # semi-generic form: it fires only behind a `todoist`
        # identifier and an assignment separator and captures
        # the body. No Todoist pattern existed before, so a
        # token pasted into a record was missed before; a bare
        # 40-hex string elsewhere is intentionally not matched.
        "todoist_api_token",
        re.compile(
            rb"(?i)(?:todoist)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([0-9a-f]{40})(?![0-9a-f])"
        ),
        1,
    ),
    (
        # PrivateAI API tokens are exactly 32 lowercase
        # alphanumeric characters with no service prefix, so
        # this uses the semi-generic form: it fires only
        # behind a `privateai` / `private_ai` / `private-ai`
        # identifier and an assignment separator and captures
        # the body (gitleaks' privateai-api-token rule). No
        # PrivateAI pattern existed before; a bare 32-char
        # string elsewhere is intentionally not matched.
        "privateai_api_token",
        re.compile(
            rb"(?i)(?:private[_\-]?ai)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9]{32})(?![a-z0-9])"
        ),
        1,
    ),
    (
        # New York Times API access tokens are exactly 32
        # characters of [a-z0-9=_-] with no service prefix,
        # so this uses the semi-generic form: it fires only
        # behind a `nytimes` identifier and an assignment
        # separator and captures the body (gitleaks'
        # nytimes-access-token rule). No NYTimes pattern
        # existed before; a bare 32-char string elsewhere
        # is intentionally not matched.
        "nytimes_access_token",
        re.compile(
            rb"(?i)(?:nytimes)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"([a-z0-9=_\-]{32})(?![a-z0-9=_\-])"
        ),
        1,
    ),
    (
        # Twitter bearer tokens are 22 "A" characters followed
        # by 80 to 100 alphanumeric / "%" characters with no
        # service prefix, so this uses the semi-generic form:
        # it fires only behind a `twitter` identifier and an
        # assignment separator and captures the body (gitleaks'
        # twitter-bearer-token rule). The existing Twitter
        # patterns cover only the 50-character API secret and
        # the digits-hyphen access token; a bare bearer string
        # elsewhere is intentionally not matched.
        "twitter_bearer_token",
        re.compile(
            rb"(?i)(?:twitter)[ \t\w.\-]{0,20}[:=][ \t\x22\x27]{0,3}"
            rb"(A{22}[A-Za-z0-9%]{80,100})(?![A-Za-z0-9%])"
        ),
        1,
    ),
    (
        # Facebook page access tokens are "EAA" plus "C" or
        # "M" and 100 or more alphanumeric characters
        # (gitleaks' facebook-page-access-token rule). The
        # existing Facebook pattern covers only the user
        # access token form that continues with the fixed
        # "EdEose0cBA" marker, so a page token pasted into a
        # record was missed before.
        "facebook_page_access_token",
        re.compile(
            rb"EAA[MC][A-Za-z0-9]{100,}"
        ),
        0,
    ),
    (
        # JSON Web Tokens: the header segment is base64url JSON and
        # starts with "eyJ" (the encoding of '{"'). Session records
        # routinely embed them (auth logs, API traces), and no pattern
        # above names them -- a pasted JWT only surfaced if it happened
        # to sit behind a "Bearer" prefix or an assignment.
        "jwt",
        re.compile(
            rb"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
            rb"\.[A-Za-z0-9_\-]{8,}"
        ),
        0,
    ),
    (
        # PEM private key headers (RSA / EC / OPENSSH / generic /
        # encrypted). The header line alone proves key material sits in
        # the record; the body is base64 and needs no pattern of its own.
        "private_key_block",
        re.compile(rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
        0,
    ),
    (
        # Modal workspace tokens come in two halves, both exactly
        # 25 characters: the token ID is "ak-" plus 22 alphanumeric
        # characters and the token secret is "as-" plus 22
        # alphanumeric characters (measured on a real ~/.modal.toml,
        # 2026-12-08). The Modal CLI writes both halves in plaintext
        # to ~/.modal.toml (see the modal scan target below), and
        # provisioning work runs inside agent sessions, so a pasted
        # half only surfaced behind a named assignment before. The
        # exact length plus the negative lookahead keep longer
        # look-alikes from firing.
        "modal_token",
        re.compile(rb"(?:ak|as)-[A-Za-z0-9]{22}(?![A-Za-z0-9])"),
        0,
    ),
    (
        # Cloud Foundry cf CLI (~/.cf/config.json) stores the
        # UAA refresh token in plaintext under the
        # "RefreshToken" key (the CLI's configv3 package,
        # code.cloudfoundry.org/cli util/configv3, verified
        # 2026-12-11, documents AccessToken / RefreshToken
        # as the .cf/config.json fields). The refresh token
        # is opaque with no documented prefix, so this
        # pattern is anchored to the config shape instead:
        # the "RefreshToken" key of the JSON config.
        "cloudfoundry_refresh_token",
        re.compile(rb'"RefreshToken"\s*:\s*"([A-Za-z0-9._\-/+]{20,})"'),
        1,
    ),
    (
        # Pachyderm pachctl (~/.pachyderm/config.json) stores
        # the session token in plaintext under the
        # "session_token" key of each context (the Pachyderm
        # configuration specification and the pachctl config
        # package, verified 2026-12-11, document session_token
        # as "a secret token identifying the current pachctl
        # user"). The token is opaque with no documented
        # prefix, so this pattern is anchored to the config
        # shape instead: the "session_token" key of the JSON
        # config.
        "pachyderm_session_token",
        re.compile(rb'"session_token"\s*:\s*"([A-Za-z0-9._\-/+]{20,})"'),
        1,
    ),
    (
        # HubSpot CLI (~/.hscli/config.yml) stores the
        # personal access key in plaintext under the
        # "personalAccessKey" key of each account entry
        # (HubSpot's official personal-access-key docs,
        # verified 2026-12-11, state the key is added to
        # the global config file ~/.hscli/config.yml after
        # `hs account auth`). The key is opaque with no
        # documented prefix, and its camelCase field name
        # is not matched by generic_assignment (which
        # needs an underscore/hyphen separator before the
        # secret component), so this pattern is anchored
        # to the config shape instead: the personalAccessKey
        # key itself. The value may sit on the next line
        # when YAML folded style (>) is used.
        "hubspot_personal_access_key",
        re.compile(rb'personalAccessKey["\']?\s*[:=]\s*(?:>[-+]?)?\s*"?([A-Za-z0-9][A-Za-z0-9._\-/+]{19,})'),
        1,
    ),
    (
        "bearer_token",
        re.compile(rb"Bearer\s+([A-Za-z0-9._\-]{20,})"),
        1,
    ),
    (
        # Docker registry credentials in ~/.docker/config.json sit in
        # an "auths" map as "auth": "<base64 of user:password>".
        # Base64 is reversible encoding, not encryption, and the field
        # name "auth" alone is not a secret-bearing component for
        # generic_assignment, so a stored registry login only surfaced
        # if the password itself matched some other pattern.
        "docker_registry_auth",
        re.compile(rb'"auth"\s*:\s*"([A-Za-z0-9+/=]{20,})"'),
        1,
    ),
    (
        # Civo CLI (~/.civo.json) stores API keys in an "apikeys"
        # map of key-name -> key in plaintext JSON (the CLI's
        # config package, verified 2026-12-11). The entry names
        # are user-chosen, so no assignment-style pattern names
        # the value; only the enclosing "apikeys" object marks
        # the values as API keys.
        "civo_api_key",
        re.compile(rb'"apikeys"\s*:\s*\{[^}]*?"[^"\s]+"\s*:\s*"([A-Za-z0-9]{20,})"'),
        1,
    ),
    (
        # PostgreSQL's libpq connection service file
        # (~/.pg_service.conf) holds named sets of
        # libpq connection parameters, one keyword=value
        # line per parameter, and `password` is one of
        # the libpq keywords, so a service section can
        # store a connection password in plaintext
        # (PostgreSQL's official libpq documentation,
        # verified 2026-12-13, notes the service file
        # may contain a password keyword even though
        # .pgpass is the recommended place). This
        # pattern is anchored on that `password=`
        # shape; the scan_bytes path guard restricts
        # it to .pg_service.conf only. A
        # pre-implementation probe confirmed the
        # existing generic_assignment, gftp_password
        # and profanity_password patterns also fire on
        # such lines, so the expected pairs are
        # honestly recorded as four.
        "pgservice_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})"
        ),
        1,
    ),
    (
        # PostgreSQL's libpq password file (~/.pgpass) stores one
        # connection per line as hostname:port:database:username:
        # password in plaintext. There is no assignment separator
        # and the password carries no prefix, so no existing
        # pattern named the fifth field of such a line.
        "pgpass_password",
        re.compile(rb"(?m)^[^:\s#][^:\s]*:[^:\s]*:[^:\s]+:[^:\s]+:([^\s:]{8,})"),
        1,
    ),
    (
        # Git's credential-store helper (~/.git-credentials) stores
        # one credential per line as a plaintext URL of the form
        # https://user:password@host (git-credential-store docs).
        # There is no assignment separator and the password is the
        # URL userinfo segment, so no existing pattern named it.
        "git_credentials_password",
        re.compile(rb"(?m)^https?://[^:\s/@]+:([^\s/@]{8,})@"),
        1,
    ),
    (
        # Apache Maven's user settings (~/.m2/settings.xml) hold
        # repository/server credentials as XML elements such as
        # <password>...</password>; Maven's settings reference
        # states the password/passphrase elements must for now be
        # set plain-text in settings.xml (encryption is optional
        # and produces a {...} form, excluded here). There is no
        # assignment separator, so no existing pattern named it.
        "maven_settings_password",
        re.compile(rb"<password>([^<{\s][^<]{7,})</password>"),
        1,
    ),
    (
        # Apache Subversion's simple auth cache
        # (~/.subversion/auth/svn.simple/<hash>) stores cached
        # credentials in Subversion's hash dump format: a key
        # line "password" followed by a "V <len>" line and the
        # plaintext password itself on the next line (when no
        # OS keyring store is used; Subversion book, Client
        # Credentials Caching). There is no assignment
        # separator and the password carries no prefix, so no
        # existing pattern named the value line.
        "svn_simple_password",
        re.compile(rb"(?m)^password\r?\nV \d+\r?\n([^\s]{8,})"),
        1,
    ),
    (
        # Snyk CLI's configstore file
        # (~/.config/configstore/snyk.json) holds the
        # account API token as the value of its sole
        # "api" key: {"api": "<uuid>"}. Snyk API tokens
        # are bare UUIDs and the key carries no "snyk"
        # identifier, so the existing snyk_api_token
        # pattern (which requires a snyk identifier
        # before the assignment separator) cannot fire
        # on the file's actual content. This pattern is
        # anchored to the configstore shape instead: an
        # "api" key whose value is a bare UUID.
        "snyk_config_api_token",
        re.compile(
            rb"\"api\"\s*:\s*\"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\""
        ),
        1,
    ),
    (
        "travis_config_access_token",
        re.compile(
            rb"(?im)api\.travis-ci\.(?:com|org)/:[ \t]*\r?\n"
            rb"[ \t]*access_token:[ \t]*([A-Za-z0-9]{22})(?![A-Za-z0-9])"
        ),
        1,
    ),
    (
        "authinfo_password",
        re.compile(
            rb'(?m)^[ \t]*machine[ \t]+(?:[^\s"#]+|"(?:\\.|[^"\\\r\n])+")'
            rb'(?:[ \t]+(?!password(?:[ \t]|$))[^\s"#]+[ \t]+'
            rb'(?:[^\s"#]+|"(?:\\.|[^"\\\r\n])*"))*'
            rb'[ \t]+password[ \t]+(")?((?(1)(?:\\.|[^"\\\r\n])+|[^\s"#]+))(?(1)")'
            rb'(?=[ \t\r\n]|$)'
        ),
        2,
    ),
    (
        "opennebula_auth_secret",
        re.compile(rb"\A[^:\s\r\n]+:([^\s\r\n]+)\r?\n?\Z"),
        1,
    ),
    (
        # msmtp passwords have no prefix or format of their
        # own: the msmtp manual (marlam.de, verified
        # 2026-12-11) documents the `password` command of the
        # user configuration file as setting the SMTP
        # password, and warns to use passwordeval or a key
        # ring instead to avoid storing cleartext passwords
        # in the configuration file. The msmtp config shape
        # separates the command and its value with whitespace
        # only (no ':' or '='), so generic_assignment cannot
        # fire on it; this pattern is anchored on that
        # line shape (the `passwordeval` command does not
        # match: it continues with letters, not whitespace).
        "msmtp_password",
        re.compile(
            rb"(?m)^[ \t]*password[ \t]+([A-Za-z0-9._\-/+]{8,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # mpop passwords have no prefix or format of their
        # own: the mpop manual (marlam.de, verified
        # 2026-12-11) documents the `password` command of
        # the user configuration file as setting the POP3
        # authentication password, and warns to use
        # passwordeval or a key ring instead to avoid
        # storing cleartext passwords in the configuration
        # file. The mpop config shape separates the command
        # and its value with whitespace only (no ':' or
        # '='), so generic_assignment cannot fire on it;
        # this pattern is anchored on that line shape (the
        # `passwordeval` command does not match: it
        # continues with letters, not whitespace).
        "mpop_password",
        re.compile(
            rb"(?m)^[ \t]*password[ \t]+([A-Za-z0-9._\-/+]{8,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # fetchmail passwords have no prefix or format of
        # their own: the fetchmail documentation (Red Hat
        # Deployment Guide fetchmail chapter, verified
        # 2026-12-11) shows the per-user configuration file
        # ~/.fetchmailrc holding the mail-server password in
        # cleartext as a user option, in the shape
        # `user 'name' there with password 'secret'`
        # (the `pass` synonym and double quotes are also
        # documented forms). The value is separated from the
        # keyword by whitespace only (no ':' or '='), so
        # generic_assignment cannot fire on it; this pattern
        # is anchored on the password/pass keyword followed
        # by a quoted or bare value.
        "fetchmail_password",
        re.compile(
            rb"(?i)\b(?:password|pass)[ \t]+['\"]?([A-Za-z0-9._\-/+]{8,})['\"]?"
        ),
        1,
    ),
    (
        "pip_index_password",
        re.compile(rb"(?i)\bhttps?://[^:/?#@\s]*:([^/?#@\s]+)@[^/?#@\s:]+"),
        1,
    ),
    (
        "mailrc_password",
        re.compile(
            rb"(?im)^[ \t]*(?:set[ \t]+smtp-auth-password[ \t]*=[ \t]*"
            rb"|machine[ \t]+[^ \t\r\n#]+[ \t]+"
            rb"(?:(?:[^ \t\r\n#'\"]+|'[^'\r\n]*'|\"[^\"\r\n]*\")[ \t]+)*?"
            rb"password[ \t]+)"
            rb"(?P<mailrc_quote>['\"])?(?![$`'\"#])([^\r\n]+?)"
            rb"(?(mailrc_quote)(?P=mailrc_quote))(?=[ \t\r\n]|$)"
        ),
        2,
    ),
    (
        "kodi_source_password",
        re.compile(
            rb"(?i)<to(?:\s+[^<>]*?)?>\s*[a-z][a-z0-9+.-]*://"
            rb"[^:/?#@\s<>]*:([^/?#@\s<>]+)@[^/?#@\s<>]+"
        ),
        1,
    ),
    (
        "cloudflared_tunnel_secret",
        re.compile(rb'"TunnelSecret"\s*:\s*"([^"\\\r\n]+)"'),
        1,
    ),
    (
        "remmina_password",
        re.compile(rb"(?m)^[ \t]*password[ \t]*=[ \t]*([^ \t\r\n][^\r\n]*?)[ \t]*\r?$"),
        1,
    ),
    (
        # ECMWF Web API keys have no format prefix of their
        # own: the ECMWF Web API documentation (ECMWF
        # Confluence "Install ECMWF API Key" / public datasets
        # pages and the ecmwf-api-client package readme,
        # verified 2026-12-12) instructs users to copy the
        # JSON object from https://api.ecmwf.int/v1/key/ into
        # $HOME/.ecmwfapirc, whose "key" field holds the API
        # access key in cleartext. The bare word `key` is not
        # a secret-bearing name for generic_assignment, so
        # this pattern is anchored on that exact JSON line
        # shape; the scan_bytes path guard restricts it to
        # .ecmwfapirc files only.
        "ecmwfapi_key",
        re.compile(
            rb"(?im)^[ \t]*\"key\"[ \t]*:[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-]{15,})\"[ \t]*,?[ \t]*\r?$"
        ),
        1,
    ),
    (
        "httpie_session_authorization",
        re.compile(
            rb'"(?i:authorization)"\s*:\s*"((?:\\.|[^"\\\r\n])+)"'
        ),
        1,
    ),
    (
        # Sentinel Hub OAuth client secrets have no format
        # prefix of their own: the sentinelhub-py
        # configuration documentation (verified 2026-12-12)
        # states the client reads ~/.config/sentinelhub/
        # config.toml, whose profile sections hold
        # sh_client_id / sh_client_secret in cleartext.
        # This pattern is anchored on the sh_client_secret
        # TOML line shape; the scan_bytes path guard
        # restricts it to that exact config path only.
        "sentinelhub_client_secret",
        re.compile(
            rb"(?im)^[ \t]*sh_client_secret[ \t]*=[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-]{15,})\"[ \t]*\r?$"
        ),
        1,
    ),
    (
        # Copernicus CDS API keys have no format prefix of
        # their own: the CDS API setup documentation
        # (Copernicus Atmosphere / Climate Data Store
        # "How to use the CDS API" pages and the cdsapi
        # package readme, verified 2026-12-12) instructs
        # users to write the personal access token (legacy
        # form: `<UID>:<API key>`) in cleartext on the
        # `key:` line of ~/.cdsapirc. The value is separated
        # from the keyword by ':' and whitespace, and the
        # bare word `key` is not a secret-bearing name for
        # generic_assignment, so this pattern is anchored
        # on that exact line shape; the scan_bytes path
        # guard restricts it to .cdsapirc files only.
        "cdsapi_key",
        re.compile(
            rb"(?im)^[ \t]*key[ \t]*:[ \t]*([A-Za-z0-9][A-Za-z0-9._\-:+/]{15,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # twurl (the Twitter/X API command-line client)
        # stores OAuth credentials in cleartext in
        # ~/.twurlrc: per the twurl README (verified
        # 2026-12-13), the first authorization stores the
        # access token information in its .twurlrc file,
        # whose YAML profiles hold consumer_secret, token
        # and secret values for each authorized account.
        # Those lines are also caught by generic_assignment
        # once the file is scanned; this dedicated pattern
        # is anchored on the exact YAML credential line
        # shapes so the target is explicitly identified,
        # and the scan_bytes path guard restricts it to
        # .twurlrc files only.
        "twurl_credential",
        re.compile(
            rb"(?im)^[ \t]*(?:consumer_secret|token|secret)[ \t]*:[ \t]*([A-Za-z0-9][A-Za-z0-9._\-]{15,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        "semgrep_api_token",
        re.compile(
            rb"""(?im)^[ \t]*api_token[ \t]*:[ \t]*(?!(?:null|~)(?:[ \t]*(?:\#.*)?\r?$))(["']?)([^ \t\r\n"'#](?:[^\r\n]*?[^ \t\r\n"'])??)\1[ \t]*(?:[ \t]+\#.*)?\r?$"""
        ),
        2,
    ),
    (
        "semgrep_guardian_oauth_token",
        re.compile(
            rb"""(?im)^[ \t]*(?:access_token|refresh_token|id_token|oauth_token)[ \t]*:[ \t]*(?!(?:null|~)(?:[ \t]*(?:\#.*)?\r?$))(["']?)([^ \t\r\n"'#](?:[^\r\n]*?[^ \t\r\n"'])??)\1[ \t]*(?:[ \t]+\#.*)?\r?$"""
        ),
        2,
    ),
    (
        # MySQL client history passwords have no format
        # prefix of their own: MySQL's official mysql
        # client logging documentation (verified
        # 2026-12-13) states that on Unix the client
        # writes interactively executed statements to
        # ~/.mysql_history by default and warns that the
        # file should be protected because statements
        # containing passwords may be written to it. The
        # canonical such statement is CREATE USER /
        # ALTER USER ... IDENTIFIED BY 'password' (or
        # IDENTIFIED WITH <plugin> BY 'password'). This
        # pattern is anchored on that IDENTIFIED BY
        # shape; the scan_bytes path guard restricts it
        # to .mysql_history only. A pre-implementation
        # probe confirmed no existing pattern fires on
        # such lines.
        "mysql_identified_by",
        re.compile(
            rb"(?im)\bIDENTIFIED(?:[ \t]+WITH[ \t]+[A-Za-z0-9_]+)?[ \t]+BY[ \t]+'([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})'"
        ),
        1,
    ),
    (
        # cqlsh history passwords have no format prefix
        # of their own: the DataStax / Apache Cassandra
        # cqlsh documentation (verified 2026-12-14) says
        # that when a cqlsh session exits, the command
        # history is appended in plaintext, exactly as
        # entered, to ~/.cassandra/cqlsh_history by
        # default, and warns that credentials can be
        # stored in that file. The canonical such
        # statements are CREATE ROLE / ALTER ROLE ...
        # WITH PASSWORD = 'password' and the legacy
        # CREATE USER ... WITH PASSWORD 'password'
        # (Apache Cassandra CREATE ROLE documentation,
        # verified 2026-12-14). This pattern is anchored
        # on that WITH PASSWORD shape; the scan_bytes
        # path guard restricts it to
        # .cassandra/cqlsh_history only. A
        # pre-implementation probe confirmed the existing
        # generic_assignment pattern also fires on the
        # WITH PASSWORD = form, so the expected pairs
        # are honestly recorded as two.
        "cqlsh_with_password",
        re.compile(
            rb"(?im)\bWITH[ \t]+PASSWORD[ \t]*=?[ \t]*'([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})'"
        ),
        1,
    ),
    (
        # Neo4j Cypher Shell user-management passwords
        # have no format prefix of their own: the Neo4j
        # Cypher Manual (verified 2026-12-14) documents
        # CREATE USER name SET PASSWORD 'password' and
        # ALTER USER name SET PASSWORD 'password', with
        # the password as a plaintext string literal,
        # and the Neo4j Operations Manual states that
        # cypher-shell saves its statement history by
        # default to <user home>/.neo4j/.cypher_shell_history
        # (older versions used ~/.cypher_shell_history).
        # A user-management statement typed in an
        # interactive session therefore leaves the
        # account password in plaintext in that history
        # file. This pattern is anchored on the
        # CREATE/ALTER USER ... SET PASSWORD '...' shape;
        # the scan_bytes path guard restricts it to the
        # two history paths only. A pre-implementation
        # probe confirmed the same lines are also caught
        # by the fetchmail_password pattern (its
        # password-keyword shape), so the expected pairs
        # are honestly recorded as two.
        "cypher_shell_set_password",
        re.compile(
            rb"(?i)\b(?:CREATE|ALTER)[ \t]+(?:OR[ \t]+REPLACE[ \t]+)?USER\b[^;\n]*?\bSET[ \t]+PASSWORD[ \t]+'([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})'"
        ),
        1,
    ),
    (
        # SQLLine connect passwords have no format
        # prefix of their own: the SQLLine manual
        # (julianhyde.github.io/sqlline, verified
        # 2026-12-14) states that the !connect command
        # takes the JDBC URL of the database, followed
        # by the username and password (followed
        # optionally by the driver class name), with the
        # example !connect
        # jdbc:oracle:thin:@localhost:1521:mydb scott
        # tiger oracle.jdbc.driver.OracleDriver. The
        # SQLLine historyFile variable defaults to
        # $HOME/.sqlline/history on UNIX, Linux and
        # Mac OS (per the same manual's variable
        # reference and the Apache Drill shell
        # documentation, verified 2026-12-14), so a
        # connect typed in a session leaves the account
        # password in plaintext in that file. This
        # pattern is anchored on that !connect jdbc:
        # shape; the scan_bytes path guard restricts it
        # to .sqlline/history only. A pre-implementation
        # probe confirmed no existing pattern fires on
        # such lines, so the expected pair is honestly
        # recorded as one.
        "sqlline_connect_password",
        re.compile(
            rb"(?im)^[ \t]*!connect[ \t]+jdbc:[^ \t]+[ \t]+[^ \t]+[ \t]+([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})"
        ),
        1,
    ),
    (
        # Beeline connect passwords have no format
        # prefix of their own: Apache Hive issue
        # HIVE-13091 (verified 2026-12-14) records that
        # the Beeline client logs the username and
        # password from a connect command into the
        # Beeline history file, usually found at
        # ~/.beeline/history. The canonical such command
        # is !connect jdbc:hive2://host:port/db username
        # password, as shown in the Apache Hive
        # HiveServer2 Clients documentation (verified
        # 2026-12-14), where the password is the third
        # whitespace-separated argument after the JDBC
        # URL. This pattern is anchored on that
        # !connect jdbc: shape; the scan_bytes path
        # guard restricts it to .beeline/history only.
        # A pre-implementation probe confirmed no
        # existing pattern fires on such lines, so the
        # expected pair is honestly recorded as one.
        "beeline_connect_password",
        re.compile(
            rb"(?im)^[ \t]*!connect[ \t]+jdbc:[^ \t]+[ \t]+[^ \t]+[ \t]+([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})"
        ),
        1,
    ),
    (
        "impala_ldap_password_cmd",
        re.compile(
            rb"(?im)^[ \t]*\[impala\][^\r\n]*\r?\n"
            rb"(?:(?!^[ \t]*\[)[^\r\n]*(?:\r?\n|$))*"
            rb"^[ \t]*ldap_password_cmd[ \t]*=[ \t]*echo(?:[ \t]+-n)?[ \t]+"
            rb"(['\"])?([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})(?(1)\1)"
            rb"[ \t]*(?:\#.*)?\r?$"
        ),
        2,
    ),
    (
        # Snowflake user-management passwords typed in
        # SnowSQL have no format prefix of their own:
        # Snowflake's official CREATE USER documentation
        # (verified 2026-12-14) documents CREATE USER
        # name PASSWORD = '<string>', with the password
        # enclosed in single or double quotes (ALTER
        # USER ... SET PASSWORD = '<string>' uses the
        # same shape), and the SnowSQL documentation
        # names the interactive command-line history
        # file "history", located in ~/.snowsql/, so a
        # user-management statement typed in an
        # interactive session leaves the account
        # password in plaintext in that file. This
        # pattern is anchored on the CREATE/ALTER USER
        # ... PASSWORD = '...' shape; the scan_bytes
        # path guard restricts it to .snowsql/history
        # only. A pre-implementation probe confirmed
        # the existing generic_assignment pattern also
        # fires on such lines, so the expected pairs
        # are honestly recorded as two.
        "snowsql_user_password",
        re.compile(
            rb"(?i)\b(?:CREATE|ALTER)[ \t]+(?:OR[ \t]+REPLACE[ \t]+)?USER\b[^;\n]*?\bPASSWORD[ \t]*=[ \t]*'([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})'"
        ),
        1,
    ),
    (
        # SnowSQL connection passwords have no format
        # prefix of their own: Snowflake's official
        # SnowSQL documentation (verified 2026-12-13)
        # says the password for a connection can be
        # defined in the SnowSQL configuration file
        # (~/.snowsql/config) using the `password`
        # option in the [connections] section, stored
        # in plaintext. This pattern is anchored on
        # that INI `password =` shape; the scan_bytes
        # path guard restricts it to .snowsql/config
        # only. A pre-implementation probe confirmed
        # the existing generic_assignment pattern also
        # fires on such lines, so the expected pairs
        # are honestly recorded as two.
        "snowsql_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+~]{7,})"
        ),
        1,
    ),
    (
        # cmus (the C* Music Player) remote-control
        # passwords have no format prefix of their own:
        # the cmus(1) manual page (verified 2026-12-13)
        # names $XDG_CONFIG_HOME/cmus/rc as the static
        # per-user configuration file and
        # $XDG_CONFIG_HOME/cmus/autosave as the file cmus
        # automatically writes on exit; both hold options
        # as `set <option>=<value>` command lines, and the
        # passwd option is documented as "Set the password
        # for TCP/IP connections. Required if listening on
        # host[:port]." This pattern is anchored on that
        # exact `set passwd=` line shape; the scan_bytes
        # path guard restricts it to the two cmus paths
        # only.
        "cmus_passwd",
        re.compile(
            rb"(?im)^[ \t]*set[ \t]+passwd[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # yt-dlp password options have no format prefix
        # of their own: the yt-dlp README (verified
        # 2026-12-13) documents that any command-line
        # option may be placed in a configuration file,
        # one option per line, and its Authentication
        # Options include -p/--password (account
        # password), --video-password (video password)
        # and --ap-password (Adobe Pass password), so a
        # config file can hold those passwords in
        # cleartext as `--password <value>` lines. This
        # pattern is anchored on those exact option line
        # shapes (space or `=` separator); the scan_bytes
        # path guard restricts it to the documented
        # per-user yt-dlp configuration paths only.
        "ytdlp_password",
        re.compile(
            rb"(?im)^[ \t]*(?:--password|--video-password|--ap-password|-p)[ \t=]+([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # mycli DSN passwords have no format prefix of
        # their own: the mycli documentation (mycli.net
        # connection / configuration pages, verified
        # 2026-12-13) documents that server connections
        # can be stored as DSN aliases in the [alias_dsn]
        # section of ~/.myclirc (or the XDG layout
        # ~/.config/mycli/myclirc), in the form
        # mysql://user:password@host:port/db, so the
        # password sits in cleartext in the URL userinfo.
        # This pattern is anchored on that DSN line
        # shape; the scan_bytes path guard restricts it
        # to the documented mycli configuration paths
        # only.
        "mycli_dsn_password",
        re.compile(
            rb"(?im)^[ \t]*[A-Za-z0-9_.-]+[ \t]*=[ \t]*(?:mysql|mariadb)(?:\+[A-Za-z0-9]+)?://[^:/@ \t]+:([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})@"
        ),
        1,
    ),
    (
        # pgcli DSN passwords have no format prefix of
        # their own: the pgcli configuration documentation
        # (pgcli.com/config, verified 2026-12-13) documents
        # that user settings live in ~/.config/pgcli/config
        # and that server connections can be stored as DSN
        # aliases in its [alias_dsn] section in the form
        # postgresql://user:password@host:port/db, so the
        # password sits in cleartext in the URL userinfo.
        # This pattern is anchored on that DSN line
        # shape; the scan_bytes path guard restricts it
        # to the documented pgcli configuration path only.
        "pgcli_dsn_password",
        re.compile(
            rb"(?im)^[ \t]*[A-Za-z0-9_.-]+[ \t]*=[ \t]*(?:postgresql|postgres)(?:\+[A-Za-z0-9]+)?://[^:/@ \t]+:([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})@"
        ),
        1,
    ),
    (
        # Harlequin profile passwords have no format prefix
        # of their own: the Harlequin documentation
        # (harlequin.sh, verified 2026-12-13) documents that
        # Harlequin searches the home directory for a file
        # called .harlequin.toml and that its [profiles.*]
        # sections can carry adapter options including a
        # database `password` in cleartext, so the password
        # sits in a TOML assignment in that file. This
        # pattern is anchored on that bare `password`
        # assignment line shape; the scan_bytes path guard
        # restricts it to the documented home config path
        # only. The line is also caught by
        # generic_assignment once the file is scanned.
        "harlequin_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})\""
        ),
        1,
    ),
    (
        # sq source DSN passwords have no format prefix of
        # their own: the sq documentation (sq.io/docs/source
        # and sq.io/docs/config, verified 2026-12-13)
        # documents that sq stores its main config in a
        # sq.yml file in its config dir (~/.config/sq on
        # Linux) and that a source's `location` can be a
        # database connection string such as
        # postgres://user:password@host/db, so the password
        # sits in cleartext in the URL userinfo (secret
        # placeholders such as ${keyring:...} are an opt-in
        # alternative). This pattern is anchored on that
        # `location:` line shape; the scan_bytes path guard
        # restricts it to the documented sq config path
        # only. The line is also caught by
        # database_connection_url once the file is scanned.
        "sq_dsn_password",
        re.compile(
            rb"(?im)^[ \t]*location[ \t]*:[ \t]*(?:postgres(?:ql)?|mysql|mariadb|sqlserver|mssql)(?:\+[A-Za-z0-9]+)?://[^:/@ \t]+:([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})@"
        ),
        1,
    ),
    (
        # usql connection DSN passwords have no format
        # prefix of their own: the usql documentation
        # (github.com/xo/usql README, Configuration /
        # connections section, verified 2026-12-13)
        # documents that usql reads a YAML config file at
        # ~/.config/usql/config.yaml on Linux and that
        # named connections under `connections:` can be a
        # DSN string such as
        # postgres://user:password@host/db (or a map with
        # a `url:` DSN, or a plain `password:` field), so
        # the password sits in cleartext in the URL
        # userinfo. This pattern is anchored on that
        # connection-entry line shape; the scan_bytes path
        # guard restricts it to the documented usql config
        # path only. The line is also caught by
        # database_connection_url once the file is scanned.
        "usql_dsn_password",
        re.compile(
            rb"(?im)^[ \t]*(?:[A-Za-z0-9_.\-]+|url)[ \t]*:[ \t]*[\"']?(?:postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|couchbase|oracle)(?:\+[A-Za-z0-9]+)?://[^:/@ \t\"']+:([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})@"
        ),
        1,
    ),
    (
        # meli server passwords have no format prefix
        # of their own: the meli documentation
        # (meli.conf(5), verified 2026-12-13) documents
        # that meli reads a plain-text TOML config at
        # $XDG_CONFIG_HOME/meli/config.toml and that an
        # IMAP/JMAP account's `server_password` option
        # holds the server password directly in the file
        # (server_password_command is the documented
        # alternative), so the password sits in
        # cleartext as a TOML string value. This pattern
        # is anchored on that option line shape; the
        # scan_bytes path guard restricts it to the
        # documented meli config path only. The line is
        # also caught by generic_assignment once the
        # file is scanned.
        "meli_server_password",
        re.compile(
            rb"(?im)^[ \t]*server_password[ \t]*=[ \t]*[\"']?([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})[\"']?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # senpai SASL passwords have no format prefix
        # of their own: the senpai documentation
        # (senpai(5), verified 2026-12-13) documents a
        # `password` directive holding the SASL
        # authentication password, and describes
        # `password-cmd` as the alternative to
        # providing that password directly in
        # plaintext, so the password sits in cleartext
        # as the directive's value in the scfg config.
        # This pattern is anchored on that directive
        # line shape (the `password-cmd` line cannot
        # match: a hyphen, not whitespace, follows the
        # word `password`); the scan_bytes path guard
        # restricts it to the documented senpai config
        # path only. The same line is also caught by
        # the msmtp_password, mpop_password,
        # fetchmail_password and sitecopy_password
        # patterns once the file is scanned (verified
        # by a pre-implementation probe).
        "senpai_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]+[\"']?([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})[\"']?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # bip IRC server passwords: the bip.conf(5)
        # man page (verified 2026-12-13) gives the
        # configuration file as ~/.bip/bip.conf
        # (bipdir defaults to $HOME/.bip) and
        # documents the connection sub-section's
        # password option as "the IRC server
        # password, which is sent upon connection
        # to the IRC server only"; assignments are
        # quoted strings terminated with a
        # semicolon, and the same file's
        # sasl_password option holds the
        # connection's SASL password in the same
        # shape. This pattern is anchored on the
        # quoted password assignment shape (at
        # least eight password characters); the
        # scan_bytes path guard restricts it to
        # the documented .bip/bip.conf path only.
        # A pre-implementation probe confirmed the
        # same line is also caught by the
        # irssi_password and generic_assignment
        # patterns once the file is scanned, so
        # all three pairs are recorded as
        # expected.
        "bip_password",
        re.compile(
            rb"(?im)^[ \t]*(?:password|sasl_password)[ \t]*=[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~/+=]{7,})\"[ \t]*;[ \t]*\r?$"
        ),
        1,
    ),
    (
        # Pan NNTP passwords: the pan(1) man page
        # (verified 2026-12-13) documents PAN_HOME
        # defaulting to $HOME/.pan2, and Pan stores
        # each news server in .pan2/servers.xml,
        # whose <password> element holds the server
        # password in cleartext when the desktop
        # keyring is not used (with keyring storage
        # the element instead holds the placeholder
        # HANDLED_BY_GNOME_KEYRING). This pattern is anchored
        # on the <password> element shape (the
        # capture needs at least eight password
        # characters); the scan_bytes path guard
        # restricts it to the documented
        # .pan2/servers.xml path only. A
        # pre-implementation probe confirmed the
        # same line is also caught by the
        # maven_settings_password,
        # clickhouse_password and pidgin_password
        # patterns once the file is scanned, so
        # all four pairs are recorded as expected.
        "pan_password",
        re.compile(
            rb"<password>([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})</password>"
        ),
        1,
    ),
    (
        # tin NNTP passwords have no format prefix
        # of their own: the tin documentation
        # (tin(1) / tin(5) and the tin AUTHINFO
        # authentication note, verified 2026-12-13)
        # documents the file ~/.newsauth in the home
        # directory, whose lines have the shape
        # `nntpserver password [user]`, so the NNTP
        # server password sits in cleartext as the
        # second field of the line (tin warns when
        # the file permissions are not 0600 but
        # still uses it). This pattern is anchored
        # on that line shape (the capture needs at
        # least eight password characters); the
        # scan_bytes path guard restricts it to the
        # documented .newsauth path only. A
        # pre-implementation probe confirmed no
        # existing pattern catches this line once
        # the file is scanned.
        "tin_password",
        re.compile(
            rb"(?im)^[ \t]*\S+[ \t]+[\"']?([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})[\"']?(?:[ \t]+\S+)?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # Sylpheed account passwords have no format prefix
        # of their own: the Sylpheed FAQ (verified
        # 2026-12-13) says Sylpheed creates its
        # configuration files under ~/.sylpheed-2.0/
        # and that accountrc holds the settings for
        # POP/IMAP/NNTP accounts (the legacy
        # ~/.sylpheed/accountrc location is named by
        # the sylpheed-claws(1) manual page), and the
        # password is stored in plaintext in the
        # Sylpheed configuration file (the account
        # preferences source names the accountrc key
        # "password"). This pattern is anchored on
        # that exact password assignment line shape;
        # the scan_bytes path guard restricts it to
        # the two accountrc paths only. A
        # pre-implementation probe confirmed the same
        # line is also caught by the
        # generic_assignment, gftp_password and
        # profanity_password patterns once the file
        # is scanned, so all four pairs are recorded
        # as expected in the dedicated test.
        "sylpheed_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # slrn NNTP passwords have no format prefix
        # of their own: the slrn reference manual
        # (verified 2026-12-13) documents the
        # `nnrpaccess host username password` command
        # in the personal configuration file
        # ~/.slrnrc, and warns that the password is
        # left written on disk unless it is set to an
        # empty string so slrn prompts for it instead,
        # so a non-empty password sits in cleartext as
        # the third argument of the command. This
        # pattern is anchored on that command line
        # shape (an empty quoted password cannot
        # match: the capture needs at least eight
        # password characters); the scan_bytes path
        # guard restricts it to the documented slrn
        # config path only. A pre-implementation probe
        # confirmed no existing pattern catches this
        # line once the file is scanned.
        "slrn_password",
        re.compile(
            rb"(?im)^[ \t]*nnrpaccess[ \t]+\S+[ \t]+\S+[ \t]+[\"']?([A-Za-z0-9][A-Za-z0-9._\-!#%^*+~]{7,})[\"']?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # MPD access passwords have no format prefix of
        # their own: the mpd.conf(5) manual (verified
        # 2026-12-13) shows the password parameter holds
        # `password "PASS@read,add,control,admin"` in
        # cleartext, where the value before the @ is the
        # password and the rest is the permission list.
        # This pattern is anchored on that exact quoted
        # password@permissions line shape; the scan_bytes
        # path guard restricts it to the per-user mpd.conf
        # paths only.
        "mpd_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]+\"([A-Za-z0-9][A-Za-z0-9._\-!#%^*+]{7,}?)@(?:read|add|control|admin)(?:,(?:read|add|control|admin))*\"[ \t]*\r?$"
        ),
        1,
    ),
    (
        # ncmpc MPD passwords have no format prefix of
        # their own: the ncmpc(1) manual page (verified
        # 2026-12-13) shows the client reads its user
        # configuration file from
        # $XDG_CONFIG_HOME/ncmpc/config (usually
        # ~/.config/ncmpc/config; older versions used
        # ~/.ncmpc/config), and the password option
        # ("Use password when connecting") holds the
        # MPD access password in cleartext there. This
        # pattern is anchored on that exact password
        # assignment line shape; the scan_bytes path
        # guard restricts it to the two ncmpc config
        # paths only. A pre-implementation probe
        # confirmed the same line is also caught by
        # the generic_assignment pattern once the file
        # is scanned, so both pairs are recorded as
        # expected in the dedicated test.
        "ncmpc_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # ncmpcpp MPD passwords have no format prefix of
        # their own: the ncmpcpp(1) manual page (verified
        # 2026-12-13) shows the client reads its settings
        # from $XDG_CONFIG_HOME/ncmpcpp/config and
        # $HOME/.ncmpcpp/config, and the mpd_password
        # option ("Use PASSWORD to authenticate to MPD")
        # holds the MPD access password in cleartext
        # there; values may be enclosed in quotation
        # marks or not. This pattern is anchored on that
        # exact mpd_password assignment line shape; the
        # scan_bytes path guard restricts it to the two
        # ncmpcpp config paths only.
        "ncmpcpp_mpd_password",
        re.compile(
            rb"(?im)^[ \t]*mpd_password[ \t]*=[ \t]*\"?([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\"?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # pianobar passwords have no format prefix of
        # their own: the pianobar(1) manual page (verified
        # 2026-12-13) names $XDG_CONFIG_HOME/pianobar/config
        # (usually ~/.config/pianobar/config) as the
        # per-user configuration file, and its password
        # option is documented verbatim as "Your
        # pandora.com password. Plain-text." This pattern
        # is anchored on that exact password assignment
        # line shape (password_command and partner_password
        # lines do not match it); the scan_bytes path
        # guard restricts it to the pianobar config path
        # only.
        "pianobar_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # vdirsyncer passwords have no format prefix
        # of their own: the vdirsyncer documentation
        # (verified 2026-12-13) names ~/.vdirsyncer/config
        # and $XDG_CONFIG_HOME/vdirsyncer/config (normally
        # ~/.config/vdirsyncer/config) as the default
        # configuration locations, storage sections carry
        # the CalDAV/CardDAV password in plain text as
        # password = "secret", and the docs offer
        # password.fetch precisely because the plain form
        # stores it in cleartext. This pattern is anchored
        # on the password assignment with a double-quoted
        # value (password.fetch / password_command lines
        # do not match); the scan_bytes path guard
        # restricts it to the two vdirsyncer config paths.
        "vdirsyncer_password",
        re.compile(
            rb"(?i)\bpassword[ \t]*=[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\""
        ),
        1,
    ),
    (
        # curlrc passwords have no format prefix of
        # their own: the curl(1) man page (verified
        # 2026-12-13) lists $HOME/.curlrc (and
        # $XDG_CONFIG_HOME/curlrc) as the default
        # config file, whose lines are command-line
        # options, and documents -u/--user as
        # <user:password>. A user or proxy-user line
        # in that file therefore holds the password
        # in plain text after the colon. This pattern
        # is anchored on the user/proxy-user option
        # at line start and captures only the
        # password segment; the scan_bytes path guard
        # restricts it to the curlrc paths.
        "curlrc_password",
        re.compile(
            rb"(?m)^[ \t]*(?:--)?(?:proxy-user|user)[ \t]*=?[ \t]*\"?[^:\s\"]+:([^\s\"]+)"
        ),
        1,
    ),
    (
        # taskd credential keys have no format prefix
        # of their own: the taskrc(5) man page
        # (verified 2026-12-13) names $HOME/.taskrc as
        # the Taskwarrior configuration file and
        # documents taskd.credentials as
        # <organization>/<user>/<key>, "User
        # identification for the Taskserver, which
        # includes a private key" (the task-sync(5)
        # examples show the key is a UUID). This
        # pattern is anchored on the taskd.credentials
        # assignment at line start and captures only
        # the third (key) segment; the scan_bytes path
        # guard restricts it to the .taskrc path.
        "taskd_credentials_key",
        re.compile(
            rb"(?m)^taskd\.credentials[ \t]*=[ \t]*[^/\s]+/[^/\s]+/([A-Za-z0-9][A-Za-z0-9\-]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # poezio passwords have no format prefix
        # of their own: the poezio(1) man page
        # (verified 2026-12-13) names
        # ~/.config/poezio/poezio.cfg as the default
        # configuration file, and the shipped
        # default_config.cfg carries the XMPP account
        # password in plain text as a bare
        # password = <value> line (the file itself
        # notes the password is only asked at startup
        # when this is left empty, and eval_password
        # exists as the alternative). This pattern is
        # anchored on the bare password assignment at
        # line start (the eval_password line does not
        # match); the scan_bytes path guard restricts
        # it to the poezio config path.
        "poezio_password",
        re.compile(
            rb"(?m)^password[ \t]*=[ \t]*([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+/]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # redis-cli AUTH passwords have no format
        # prefix of their own: the official Redis CLI
        # documentation (verified 2026-12-13) says the
        # interactive command history is preserved
        # between restarts in ~/.rediscli_history
        # (REDISCLI_HISTFILE can override it), and
        # commands are stored verbatim, so an AUTH
        # command typed in the session -- AUTH
        # [username] password -- leaves the server
        # password in plain text in that file. This
        # pattern is anchored on the AUTH command at
        # line start and captures only the final
        # (password) argument, whether or not a
        # username argument precedes it; the
        # scan_bytes path guard restricts it to the
        # .rediscli_history path only. A
        # pre-implementation probe confirmed no
        # existing pattern fires on such a line under
        # that path.
        "rediscli_auth_password",
        re.compile(
            rb"(?im)^AUTH[ \t]+(?:[^ \t]+[ \t]+)?([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # ArangoDB user passwords typed in arangosh have
        # no format prefix of their own: the official
        # ArangoDB user-management documentation
        # (docs.arango.ai, verified 2026-12-15) shows
        # users.save('JohnSmith', 'mypassword') and
        # warns that running the command like this may
        # store the password literally in ArangoShell's
        # history (history can be disabled with
        # --console.history false), and the ArangoDB
        # repository's client-tools Dockerfile notes
        # arangosh persists .arangosh.history in the
        # home directory. The @arangodb/users methods
        # save / update / replace / isValid all take
        # (user, passwd) as the first two string
        # arguments, so this pattern anchors on those
        # calls (bare users. or the
        # require('@arangodb/users'). form) and
        # captures only the second (password) argument;
        # the scan_bytes path guard restricts it to
        # the .arangosh.history path only. A
        # pre-implementation probe confirmed no
        # existing pattern fires on such a line under
        # that path.
        "arangosh_users_password",
        re.compile(
            rb"(?m)(?:users['\"]\)\.|users\.)(?:save|update|replace|isValid)\([ \t]*['\"][^'\"\r\n]*['\"][ \t]*,[ \t]*['\"]([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+/]{7,})['\"]"
        ),
        1,
    ),
    (
        # Ansible Galaxy tokens have no format prefix
        # of their own: Ansible's configuration
        # documentation (GALAXY_TOKEN_PATH, verified
        # 2026-12-14) says the Galaxy access token is
        # kept in a token file whose default path is
        # ~/.ansible/galaxy_token, and the Galaxy
        # developer guide instructs users to save the
        # token in the path set by GALAXY_TOKEN_PATH --
        # the file holds the bare token alone, with no
        # key name. This pattern matches a line that
        # consists solely of a token-shaped string;
        # the scan_bytes path guard restricts it to
        # the .ansible/galaxy_token path only. A
        # pre-implementation probe confirmed no
        # existing pattern fires on such a file.
        "ansible_galaxy_token",
        re.compile(
            rb"(?m)^([A-Za-z0-9][A-Za-z0-9._\-]{19,})[ \t]*\r?$"
        ),
        1,
    ),
    (
        # Hex (the Elixir/Erlang package manager for
        # Hex.pm) keeps the user's API key / OAuth token
        # in its config file: the Hex team's own guidance
        # names ~/.hex/hex.config (delete it and re-run
        # `mix hex.user auth` to re-login), and the
        # hex_core CVE-2026-141265 advisory names files
        # under ~/.hex/ or ~/.config/hex/ as holding the
        # globally stored token (verified 2026-12-14).
        # The file is an Erlang-term map, e.g.
        # #{api_key => <<"...">>}; a pre-implementation
        # probe confirmed no existing pattern fires on
        # that shape, so this dedicated pattern matches
        # the api_key / oauth_token binary-string entry,
        # and the scan_bytes path guard restricts it to
        # the two documented hex.config locations.
        "hexpm_credential",
        re.compile(
            rb"(?:api_key|oauth_token)\s*(?:=>|,)\s*<<\"([A-Za-z0-9][A-Za-z0-9._\-]{15,})\">>"
        ),
        1,
    ),
    (
        # Leiningen (the Clojure build tool) keeps
        # private-repository credentials in plaintext in
        # its user files under ~/.lein: its Deploying
        # Libraries guide (verified 2026-12-14) documents
        # the :auth profile in ~/.lein/profiles.clj, whose
        # :repository-auth map holds :username / :password
        # pairs in plaintext, and ~/.lein/credentials.clj,
        # the plaintext credentials map the user is told
        # to encrypt into credentials.clj.gpg and then
        # delete -- a leftover plaintext copy is exactly
        # the residue this tool exists to find. A
        # pre-implementation probe confirmed the only
        # existing pattern that fires on the
        # :password "..." shape is the unrelated
        # fetchmail_password, so this dedicated pattern
        # matches the :password / :passphrase string
        # entry, and the scan_bytes path guard restricts
        # it to the two documented files.
        "leiningen_credential",
        re.compile(
            rb":(?:password|passphrase)\s+\"([A-Za-z0-9][A-Za-z0-9._\-+/=]{7,})\""
        ),
        1,
    ),
    (
        # CVS pserver passwords are stored by the
        # client in ~/.cvspass. Per the CVS manual
        # (Concurrent Versions System 1.11.23,
        # section 2.9.3, verified 2026-12-13), after a
        # successful `cvs login` the password is
        # permanently recorded, by default in the file
        # $HOME/.cvspass (the CVS_PASSFILE environment
        # variable can override the location), one
        # repository per line, in the form
        # "/1 :pserver:user@host:/path A<scrambled>"
        # (the "/1" version prefix is absent in the
        # older format). The manual states the
        # passwords are not stored in cleartext but in
        # a trivial encoding of the cleartext that
        # "will not prevent even a naive attacker from
        # gaining the password" -- the scrambled value
        # is prefixed with the letter A. This pattern
        # is anchored on that exact line shape and
        # captures the scrambled value without the A
        # prefix; the scan_bytes path guard restricts
        # it to the .cvspass path only. A
        # pre-implementation probe confirmed that, with
        # the existing path guards applied, no existing
        # pattern fires on such a line under that path.
        "cvs_password",
        re.compile(
            rb"(?m)^(?:/1 )?:pserver:[^ \t\r\n]+ A([!-~]{8,})\r?$"
        ),
        1,
    ),
    (
        # Bazaar (bzr) server passwords are stored in
        # ~/.bazaar/authentication.conf. Per the Bazaar
        # documentation (Authentication Settings /
        # Configuration Settings, verified 2026-12-13),
        # configuration files live in $HOME/.bazaar and
        # authentication.conf describes credential
        # information for remote servers: each section
        # describes one authentication definition and
        # may define a "password" entry, whose
        # password_encoding defaults to plaintext when
        # the field is absent. This pattern is anchored
        # on the documented "password=" assignment line
        # shape; the scan_bytes path guard restricts it
        # to the .bazaar/authentication.conf path only.
        # A pre-implementation probe confirmed that,
        # with the existing path guards applied, the
        # same line is also caught under that path by
        # generic_assignment, gftp_password and
        # profanity_password, and those co-captures are
        # recorded honestly in the fixture expectations.
        "bazaar_password",
        re.compile(
            rb"(?m)^password=([!-~]{8,})\r?$"
        ),
        1,
    ),
    (
        # fdm passwords have no format prefix of their
        # own: the fdm(1) manual page (verified
        # 2026-12-13) names ~/.fdm.conf as the default
        # per-user configuration file, and fdm.conf(5)
        # defines mail accounts with a userpass element
        # of the form user "name" pass "secret", with
        # strings (passwords explicitly included) in
        # double quotes. This pattern is anchored on
        # that exact pass keyword plus double-quoted
        # value shape; the scan_bytes path guard
        # restricts it to the .fdm.conf path only.
        "fdm_password",
        re.compile(
            rb"(?i)\bpass[ \t]+\"([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\""
        ),
        1,
    ),
    (
        # Sublime Music secrets have no format prefix of
        # their own: the sublime-music(1) manual page
        # (verified 2026-12-13) shows the configuration
        # defaults to ~/.config/sublime-music/config.json,
        # and the adapter ConfigurationStore source shows
        # each secret is stored in that JSON as a
        # two-element list [storage_type, value], where
        # the "plaintext" storage type keeps the secret
        # itself as the value (the "keyring" type keeps
        # only a keyring entry id instead). This pattern
        # is anchored on that exact ["plaintext", "..."]
        # list shape; the scan_bytes path guard restricts
        # it to the sublime-music config.json path only.
        "sublime_music_plaintext_secret",
        re.compile(
            rb"\"[A-Za-z0-9_\-]+\"[ \t]*:[ \t]*\[[ \t]*\"plaintext\"[ \t]*,[ \t]*\"([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\"[ \t]*\]"
        ),
        1,
    ),
    (
        # Mopidy extension credentials have no format prefix
        # of their own: the Mopidy configuration
        # documentation and the Mopidy-Spotify extension
        # documentation (verified 2026-12-13) show the
        # per-user config file ~/.config/mopidy/mopidy.conf
        # holds extension sections such as [spotify] with
        # `password = PASS` and `client_secret = ...` in
        # cleartext. This pattern is anchored on the bare
        # `password` assignment line shape; the scan_bytes
        # path guard restricts it to the mopidy.conf path
        # only. The line is also caught by
        # generic_assignment once the file is scanned; the
        # dedicated pattern keeps the target explicitly
        # identified.
        "mopidy_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*\"?([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\"?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # Spotify account passwords have no format prefix of
        # their own: the spotifyd README / configuration
        # documentation (verified 2026-12-13) shows the
        # daemon reads ~/.config/spotifyd/spotifyd.conf,
        # whose [global] section holds `password = PASS` in
        # cleartext (keyring / password_cmd are the documented
        # alternatives). This pattern is anchored on the
        # bare `password` assignment line shape (so
        # `password_cmd = ...` does not match); the
        # scan_bytes path guard restricts it to the
        # spotifyd.conf path only. The line is also caught
        # by generic_assignment once the file is scanned;
        # the dedicated pattern keeps the target explicitly
        # identified.
        "spotifyd_password",
        re.compile(
            rb"(?im)^[ \t]*password[ \t]*=[ \t]*\"?([A-Za-z0-9][A-Za-z0-9._\-!@#%^*+]{7,})\"?[ \t]*\r?$"
        ),
        1,
    ),
    (
        # NeoMutt's neomuttrc accepts literal IMAP, POP and
        # SMTP passwords through set ..._pass assignments.
        # Unlike command-backed values, a quoted literal is
        # present directly in the file; require that exact
        # line shape and exclude shell-expansion markers.
        "neomutt_pass",
        re.compile(
            rb"(?im)^[ \t]*set[ \t]+(?:imap|pop|smtp)_pass[ \t]*=[ \t]*(['\"])([^'\"`$]{8,})\1[ \t]*(?:#.*)?$"
        ),
        2,
    ),
    (
        # Mutt account passwords have no prefix or format of
        # their own: the Mutt manual (configuration variables
        # chapter, verified 2026-12-11) documents imap_pass as
        # "the password for your IMAP account" set in the
        # muttrc, with the warning that the file holds it in
        # cleartext (pop_pass / smtp_pass are the POP and SMTP
        # counterparts). The variable names end in the bare
        # word `pass`, which is not one of the secret-bearing
        # components generic_assignment recognises (it knows
        # password / passwd, not pass), so this pattern is
        # anchored on the imap/pop/smtp _pass variables
        # followed by '=' and a quoted or bare value. A
        # `$imap_pass` variable reference does not fire (the
        # value must start with a value character, not '$').
        "mutt_password",
        re.compile(
            rb"(?i)\b(?:imap|pop|smtp)_pass(?:wd)?[ \t]*=[ \t]*['\"]?([A-Za-z0-9._\-/+]{8,})['\"]?"
        ),
        1,
    ),
    (
        # OfflineIMAP remote passwords have no prefix or format
        # of their own: the OfflineIMAP configuration
        # documentation and examples (verified 2026-12-11)
        # document remotepass in the [Repository ...] section
        # of ~/.offlineimaprc as the IMAP account password
        # stored in cleartext, with remotepasseval /
        # remotepassfile as the non-cleartext alternatives.
        # The key name ends in the bare word `pass`, which is
        # not one of the secret-bearing components
        # generic_assignment recognises (it knows password /
        # passwd, not pass), so this pattern is anchored on
        # the exact `remotepass` key followed by '='.
        # `remotepasseval` and `remotepassfile` do not fire
        # (the key must be followed directly by '=' modulo
        # spaces).
        "offlineimap_password",
        re.compile(
            rb"(?i)\bremotepass[ \t]*=[ \t]*['\"]?([A-Za-z0-9._\-/+%]{8,})['\"]?"
        ),
        1,
    ),
    (
        # isync/mbsync passwords have no prefix or format of
        # their own: the isync mbsync(1) documentation and
        # configuration examples (verified 2026-12-11)
        # document the `Pass` option in an IMAPAccount /
        # IMAPStore section of ~/.mbsyncrc as the IMAP
        # account password stored in cleartext, with
        # `PassCmd` as the non-cleartext alternative that
        # runs a command instead. The key is the bare word
        # `Pass`, which is not one of the secret-bearing
        # components generic_assignment recognises (it knows
        # password / passwd, not pass), and the config shape
        # separates the option and value with whitespace only
        # (no ':' or '='), so this pattern is anchored on a
        # line starting with the exact `Pass` option followed
        # by whitespace. `PassCmd` does not fire (the option
        # must be followed directly by whitespace).
        "mbsync_password",
        re.compile(
            rb"(?im)^[ \t]*Pass[ \t]+['\"]?([A-Za-z0-9._\-/+%]{8,})['\"]?"
        ),
        1,
    ),
    (
        # SourceHut personal access tokens have no documented
        # fixed prefix or length, so this pattern is anchored
        # to the hut config shape instead: the scfg
        # `access-token` directive followed by a quoted token
        # value (hut man page, doc/hut.1.scd, verified
        # 2026-12-11). generic_assignment cannot fire on that
        # line because scfg separates the directive and the
        # value with whitespace only (no ':' or '=').
        "sourcehut_access_token",
        re.compile(
            rb"access-token[ \t]+\"([A-Za-z0-9._\-/+]{20,})\""
        ),
        1,
    ),
    (
        # Elastic Cloud API keys have no documented fixed
        # prefix or length (they are opaque base64), so this
        # pattern is anchored to the ecctl config shape
        # instead: the "apikey" key of the JSON config that
        # `ecctl init` writes to ~/.ecctl/config.json
        # (Elastic Cloud Control documentation, Configuring
        # page, verified 2026-12-11). generic_assignment can
        # also fire on that line, but a dedicated anchored
        # pattern makes the finding attributable to ecctl.
        "elastic_cloud_api_key",
        re.compile(
            rb"\"apikey\"\s*:\s*\"([A-Za-z0-9._\-/+]{20,})\""
        ),
        1,
    ),
    (
        # Infracost API keys are opaque (older keys are
        # plain alphanumeric, current keys carry an "ico-"
        # prefix in examples), so this pattern is anchored
        # to the credentials file shape instead: the
        # top-level "api_key:" line of the YAML file that
        # `infracost auth login` / `infracost register`
        # writes to ~/.config/infracost/credentials.yml
        # (Infracost documentation / Docker Hub page,
        # verified 2026-12-11). generic_assignment can
        # also fire on that line, but a dedicated anchored
        # pattern makes the finding attributable to
        # Infracost.
        "infracost_api_key",
        re.compile(
            rb"(?m)^api_key:\s*([A-Za-z0-9._\-]{20,})\s*$"
        ),
        1,
    ),
    (
        # Lacework (FortiCNAPP) API secrets have no fixed
        # prefix (examples start with "_"), so this pattern
        # is anchored to the config file shape instead: the
        # "api_secret =" line of the TOML profile that
        # `lacework configure` writes to ~/.lacework.toml
        # (Lacework CLI documentation / lwconfig package,
        # verified 2026-12-11). generic_assignment can also
        # fire on that line, but a dedicated anchored
        # pattern makes the finding attributable to
        # Lacework.
        "lacework_api_secret",
        re.compile(
            rb"(?m)^\s*api_secret\s*=\s*\"([^\"]{20,})\""
        ),
        1,
    ),
    (
        # OVHcloud application secrets have no documented
        # fixed prefix or length, so this pattern is anchored
        # to the ovh.conf shape instead: the
        # application_secret key of the INI config that the
        # official OVHcloud API wrappers (python-ovh etc.)
        # read from ~/.ovh.conf (python-ovh documentation /
        # PyPI page, verified 2026-12-11). generic_assignment
        # can also fire on that line, but a dedicated anchored
        # pattern makes the finding attributable to OVHcloud.
        "ovh_application_secret",
        re.compile(
            rb"application_secret\s*=\s*([A-Za-z0-9._\-/+]{20,})"
        ),
        1,
    ),
    (
        # Temporal Cloud API keys have no documented fixed
        # prefix or length, so this pattern is anchored to
        # the temporal.yaml shape instead: the api-key
        # property that `temporal env set --key api-key`
        # stores in plaintext YAML in the CLI env file
        # (Temporal CLI env command reference, verified
        # 2026-12-11). generic_assignment does not fire on
        # the hyphenated api-key property with a YAML colon
        # in the way this file stores it, and a dedicated
        # anchored pattern makes the finding attributable
        # to Temporal.
        "temporal_api_key",
        re.compile(
            rb"api-key\s*:\s*([A-Za-z0-9._\-/+]{20,})"
        ),
        1,
    ),
    (
        # Backblaze B2 application keys have no fixed prefix,
        # so this pattern is anchored to the applicationKey
        # field name stored in the B2 CLI account-info file
        # (see iter_b2_targets). generic_assignment requires
        # an identifier shape this SQLite/JSON blob does not
        # reliably present on one line.
        "b2_application_key",
        re.compile(
            rb"applicationKey\x22?\s*[:=]\s*\x22?([A-Za-z0-9._\-/+]{20,})"
        ),
        1,
    ),
    (
        # ClickHouse client passwords have no prefix or format of
        # their own: the official ClickHouse client documentation
        # (clickhouse.com/docs, verified 2026-12-11) shows the
        # password stored in plaintext as the body of a
        # <password>...</password> element in the client config
        # file (see iter_clickhouse_targets). generic_assignment
        # requires a `password:` / `password =` assignment shape,
        # which the XML element never presents, so this pattern is
        # anchored on the element itself.
        "clickhouse_password",
        re.compile(
            rb"<password>\s*([A-Za-z0-9._\-/+]{8,})\s*</password>"
        ),
        1,
    ),
    (
        # Pidgin / libpurple account passwords have no prefix
        # or format of their own: the Pidgin developers'
        # PlainTextPasswords page (developer.pidgin.im,
        # verified 2026-12-11) states libpurple stores
        # passwords unencrypted in the accounts.xml file as
        # the body of a <password>...</password> element
        # (see iter_pidgin_targets). generic_assignment
        # requires a `password:` / `password =` assignment
        # shape, which the XML element never presents, so
        # this pattern is anchored on the element itself.
        "pidgin_password",
        re.compile(
            rb"<password>\s*([A-Za-z0-9._\-/+]{8,})\s*</password>"
        ),
        1,
    ),
    (
        # WeeChat IRC server passwords have no prefix or
        # format of their own: the WeeChat documentation /
        # user guides (weechat.org, verified 2026-12-11)
        # show the server password stored in plaintext in
        # ~/.config/weechat/irc.conf as
        # `<server>.password = "..."` (and the SASL variant
        # `<server>.sasl_password = "..."`), with secured
        # storage via ${sec.data...} offered as the opt-in
        # alternative. The key is prefixed by the server
        # name, so a dedicated pattern anchored on the
        # `.password` / `.sasl_password` suffix is added
        # (see iter_weechat_targets).
        "weechat_password",
        re.compile(
            rb"\.(?:sasl_)?password\s*=\s*\"([A-Za-z0-9._\-/+]{8,})\""
        ),
        1,
    ),
    (
        # Quassel core account passwords are the value of
        # the numbered `\\Password=` key under
        # [CoreAccounts] in quasselclient.conf: Quassel
        # bug #1448 (verified 2026-12-12) shows the client
        # configuration at ~/.config/quassel-irc.org/
        # quasselclient.conf in plain ASCII with a
        # `1\\Password=...` line holding the core account
        # password in plain text, and bug #1505 (Debian
        # #806500) confirms the same file under the older
        # ~/.config/quasselirc.org/ spelling. The numbered
        # backslash prefix distinguishes this shape from
        # other `Password=` assignments, so a dedicated
        # pattern is anchored on it (see
        # iter_quassel_targets).
        "quassel_password",
        re.compile(
            rb"(?m)^[0-9]+\\Password=([A-Za-z0-9._\-/+]{8,})\s*$"
        ),
        1,
    ),
    (
        # NcFTP bookmark passwords are the fourth
        # comma-separated field of a line in the
        # bookmarks file: the ncftp(1) man page (verified
        # 2026-12-12) states that with `save-passwords`
        # set to yes, passwords are saved in
        # $HOME/.ncftp/bookmarks, are not in clear text
        # but are trivial to decode, and NcFTP's
        # bookmark.c writes each line as bookmark name,
        # host, user, then the password field (base64
        # via ToBase64) before account and directory.
        # A dedicated pattern is anchored on that
        # fourth-field position in that file shape (see
        # iter_ncftp_targets).
        "ncftp_password",
        re.compile(
            rb"(?m)^[^,\r\n]+,[^,\r\n]+,[^,\r\n]+,([A-Za-z0-9+/]{16,}={0,2})(?:,|$)"
        ),
        1,
    ),
    (
        # gFTP bookmark passwords are the value of a
        # `password=` line inside a bookmark section of
        # the bookmarks file: gFTP's own README (verified
        # 2026-12-12) states bookmarks are stored in
        # ~/.gftp/bookmarks, and the gFTP Users Guide /
        # Linux Magazine walkthrough (verified 2026-12-12)
        # show the file holding `password=` entries in
        # plain text (gFTP also offers a scrambled form,
        # which its own source header calls not secure).
        # A dedicated pattern is anchored on the
        # `password=` key at line start in that file
        # shape (see iter_gftp_targets).
        "gftp_password",
        re.compile(
            rb"(?m)^password=([^\s\r\n]{8,})\r?$"
        ),
        1,
    ),
    (
        # Syncthing API keys are the `<apikey>...</apikey>`
        # element value inside the <gui> element of
        # Syncthing's config.xml: the syncthing-config
        # man page (verified 2026-12-12) shows the
        # element in its example config and defines it
        # as "the API key that enables usage of the
        # REST interface". The key is a 32-character
        # alphanumeric string stored in plain text and
        # grants full control of the Syncthing instance
        # through the REST API. A dedicated pattern is
        # anchored on the lowercase apikey element
        # shape so the finding is labelled precisely
        # (see iter_syncthing_targets); the Servarr
        # <ApiKey> element is a different, capitalised
        # shape and does not collide.
        "syncthing_api_key",
        re.compile(
            rb"<apikey>([A-Za-z0-9]{32})</apikey>"
        ),
        1,
    ),
    (
        # qBittorrent WebUI password hashes are the
        # `WebUI\Password_PBKDF2=@ByteArray(...)` value
        # in qBittorrent.conf: the Gentoo wiki
        # (verified 2026-12-12) lists
        # ~/.config/qBittorrent/qBittorrent.conf as the
        # main configuration file and shows the
        # [Preferences] line
        # `WebUI\Password_PBKDF2="..."` as the line to
        # comment out to reset the WebUI login; reset
        # guides verified the same day show the value
        # is a PBKDF2-HMAC-SHA512 hash in @ByteArray
        # form (base64 salt, colon, base64 hash). A
        # salted password hash is an offline-crackable
        # leftover credential. A dedicated pattern is
        # anchored on the Password_PBKDF2 key shape so
        # the finding is labelled precisely (see
        # iter_qbittorrent_targets).
        "qbittorrent_password_hash",
        re.compile(
            rb"WebUI\\Password_PBKDF2=\"?@ByteArray\(([A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+)\)"
        ),
        1,
    ),
    (
        # Transmission RPC passwords are the
        # `"rpc-password"` value in settings.json:
        # guides verified 2026-12-12 (Rocky Linux
        # transmission-daemon docs and the
        # Transmission wiki) show settings.json as
        # the configuration file, state the plain
        # text password is entered in the
        # `rpc-password` entry, and that Transmission
        # replaces it on restart with a salted hash
        # in `{...}` form. A salted SHA1 hash is an
        # offline-crackable leftover credential, and
        # a not-yet-restarted file still holds the
        # plain text. A dedicated pattern is anchored
        # on the rpc-password key shape so the finding
        # is labelled precisely (see
        # iter_transmission_targets).
        "transmission_rpc_password",
        re.compile(
            rb"\"rpc-password\"\s*:\s*\"([^\"]+)\""
        ),
        1,
    ),
    (
        # Listenarr API keys are the top-level
        # `ApiKey` value in Listenarr's
        # config.json: QuickBox docs verified
        # 2026-12-12 read the key back with
        # `jq -r .ApiKey` from
        # ~/.config/Listenarr/config/config.json,
        # and the key Listenarr generates on
        # first start authenticates calls to
        # its API. A dedicated pattern is
        # anchored on the JSON ApiKey shape so
        # the finding is labelled precisely
        # (see iter_listenarr_targets).
        "listenarr_api_key",
        re.compile(
            rb"\"ApiKey\"\s*:\s*\"([A-Za-z0-9]{20,})\""
        ),
        1,
    ),
    (
        # Jellyseerr (now Seerr) API keys are
        # the `apiKey` value in the `main`
        # section of settings.json: the Seerr
        # Helm chart and app profiles verified
        # 2026-12-12 state Seerr generates its
        # API key and keeps it in settings.json,
        # and that settings.json also holds the
        # media-server and *arr connections
        # including their API keys. A dedicated
        # pattern is anchored on the JSON
        # apiKey shape so the finding is
        # labelled precisely (see
        # iter_jellyseerr_targets).
        "jellyseerr_api_key",
        re.compile(
            rb"\"apiKey\"\s*:\s*\"([A-Za-z0-9]{20,})\""
        ),
        1,
    ),
    (
        # gallery-dl passwords are the
        # per-extractor `password` values
        # in config.json: the gallery-dl.conf
        # man page verified 2026-12-12 lists
        # $HOME/.config/gallery-dl/config.json
        # and $HOME/.gallery-dl.conf as the
        # per-user configuration files and
        # its example config stores an
        # extractor username/password pair
        # plus Flickr OAuth access-token /
        # access-token-secret values in
        # plaintext JSON. A dedicated pattern
        # is anchored on the JSON password
        # shape so the finding is labelled
        # precisely (see
        # iter_gallerydl_targets).
        "gallerydl_password",
        re.compile(
            rb"\"password\"\s*:\s*\"([^\"\s]{8,})\""
        ),
        1,
    ),
    (
        # Newsboat external-API passwords are the
        # quoted values of the *-password options
        # in its config file: the newsboat(1) man
        # page verified 2026-12-12 documents
        # freshrss-password / feedhq-password as
        # plaintext <password> options in the
        # config file stored next to the urls file
        # (~/.newsboat, or ~/.config/newsboat),
        # with passwordeval / passwordfile offered
        # as the more secure alternatives. A
        # dedicated pattern is anchored on the
        # freshrss-/feedhq-password option shape
        # so the finding is labelled precisely
        # (see iter_newsboat_targets).
        "newsboat_password",
        re.compile(
            rb"(?:freshrss|feedhq)-password\s+\"([^\"]{8,})\""
        ),
        1,
    ),
    (
        # Overseerr API keys are the
        # `apiKey` value in the `main`
        # section of settings.json: guides
        # verified 2026-12-12 read the Seerr
        # API key from
        # config/overseerr/settings.json ->
        # main.apiKey, the Overseerr API
        # documentation states the generated
        # API key authenticates via the
        # X-Api-Key header, and Overseerr
        # config guides state settings.json
        # in the config folder also holds
        # the integration (Plex / *arr) API
        # keys. A dedicated pattern is
        # anchored on the JSON apiKey shape
        # so the finding is labelled
        # precisely (see
        # iter_overseerr_targets). The regex
        # matches the jellyseerr one under
        # its own name, as the *arr pairs
        # already do.
        "overseerr_api_key",
        re.compile(
            rb"\"apiKey\"\s*:\s*\"([A-Za-z0-9]{20,})\""
        ),
        1,
    ),
    (
        # Kavita TokenKey values are the
        # `TokenKey` value in
        # config/appsettings.json: Kavita's
        # configuration documentation verified
        # 2026-12-12 states the TokenKey is the
        # JWT signing key, auto-generated on
        # first boot (a 256-byte random value,
        # Base64-encoded with forward slashes
        # removed) and persisted in
        # appsettings.json, not exposed in the
        # settings UI for security reasons. A
        # dedicated pattern is anchored on the
        # JSON TokenKey shape so the finding
        # is labelled precisely (see
        # iter_kavita_targets).
        "kavita_token_key",
        re.compile(
            rb"\"TokenKey\"\s*:\s*\"([A-Za-z0-9+/=]{40,})\""
        ),
        1,
    ),
    (
        # Akamai EdgeGrid credentials in ~/.edgerc
        # are plaintext INI values. Match only
        # the three credential keys at the start
        # of a line so unrelated mentions are
        # not reported under this pattern.
        "akamai_edgerc_secret",
        re.compile(
            rb"(?im)^[ \t]*(?:client_secret|access_token|client_token)"
            rb"[ \t]*=[ \t]*([^\s#;]+)"
        ),
        1,
    ),
    (
        "toot_access_token",
        re.compile(
            rb'(?:^|[{,])[ \t\r\n]*"access_token"[ \t\r\n]*:'
            rb'[ \t\r\n]*"((?:[^"\\\r\n]|\\[^\r\n])+)"[ \t\r\n]*(?=[,}]|$)'
        ),
        1,
    ),
    (
        "legendary_token",
        re.compile(
            rb'(?:^|[{,])[ \t\r\n]*"(?:access_token|refresh_token)"[ \t\r\n]*:'
            rb'[ \t\r\n]*"((?:[^"\\\r\n]|\\[^\r\n])+)"[ \t\r\n]*(?=[,}]|$)'
        ),
        1,
    ),
    (
        "bitcoin_rpcpassword",
        re.compile(
            rb"(?m)^[ \t]*rpcpassword[ \t]*=[ \t]*([^ \t\r\n](?:[^\r\n]*?[^ \t\r\n])?)[ \t]*\r?$"
        ),
        1,
    ),
    (
        "borgmatic_passphrase",
        re.compile(
            rb"(?m)^[ \t]*encryption_passphrase:[ \t]*(?P<quote>[\"'])?"
            rb"((?(quote)(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])+"
            rb"|[^ \t\r\n#'\"](?:[^ \t\r\n]|[ \t]+(?=[^ \t\r\n#]))*))"
            rb"(?(quote)(?P=quote))[ \t]*(?:[ \t]+#[^\r\n]*)?\r?$"
        ),
        2,
    ),
    (
        "obs_stream_key",
        re.compile(rb'(?m)^[ \t]*"key"[ \t]*:[ \t]*"((?:[^"\\\r\n]|\\[^\r\n])+)"[ \t]*,?[ \t]*\r?$'),
        1,
    ),
    (
        # Signal Desktop stores its SQLCipher
        # database key as a 64-character hex
        # value in the `key` field of
        # config.json. Anchor on the complete
        # JSON value line so unrelated content
        # is not flagged (see
        # iter_signal_targets).
        "signal_db_key",
        re.compile(
            rb'(?m)^[ \t]*"key"[ \t]*:[ \t]*"([0-9a-fA-F]{64})"[ \t]*,?[ \t]*$'
        ),
        1,
    ),
    (
        # Himalaya stores raw account passwords
        # as `passwd.raw` values in config.toml.
        # Anchor the pattern to that complete
        # line shape so command references such
        # as `passwd.cmd` are not reported.
        "himalaya_passwd",
        re.compile(
            rb'(?m)^[ \t]*passwd\.raw[ \t]*=[ \t]*"([^"\r\n]+)"[ \t]*(?:\#[^\r\n]*)?$'
        ),
        1,
    ),
    (
        # aerc account URLs may embed the mail
        # password in source, outgoing or
        # source-cred settings in accounts.conf.
        # Anchor the pattern to those setting
        # lines so unrelated URLs are ignored.
        "aerc_url_password",
        re.compile(
            rb"(?m)^\s*(?:source|outgoing|source-cred)\s*=\s*"
            rb"[A-Za-z][A-Za-z0-9+.-]*://[^:/@\s]+:([^@\s]+)"
            rb"@[^/\s#]+\s*(?:#.*)?$"
        ),
        1,
    ),
    (
        # Bazarr API keys are the `apikey: ...`
        # value in Bazarr's config.yaml: QuickBox
        # docs verified 2026-12-12 read the key
        # back with `grep -m1 'apikey:'` from
        # ~/.config/Bazarr/config/config.yaml,
        # and the key Bazarr creates on first
        # start authenticates every call to the
        # Bazarr API. A dedicated pattern is
        # anchored on the apikey line shape so
        # the finding is labelled precisely (see
        # iter_bazarr_targets).
        "bazarr_api_key",
        re.compile(
            rb"(?m)^\s*apikey:\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Tautulli API keys are the `api_key = ...`
        # value in Tautulli's config.ini: guides
        # verified 2026-12-12 place the per-user
        # data folder at ~/.config/Tautulli with
        # config.ini inside it (http_port is read
        # back from ~/.config/Tautulli/config.ini),
        # and Tautulli's own source generates the
        # API key with generate_uuid() and writes it
        # to the config file in plain text. The key
        # authenticates every call to the Tautulli
        # API. A dedicated pattern is anchored on
        # the api_key line shape so the finding is
        # labelled precisely (see
        # iter_tautulli_targets).
        "tautulli_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Readarr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Readarr's config.xml:
        # QuickBox docs verified 2026-12-12 read the
        # port back from
        # `~/.config/Readarr/config.xml` with
        # `grep -E '<Port>'`, place the database at
        # `~/.config/Readarr/readarr.db` in the same
        # folder, and note updates auto-detect the
        # channel from config.xml. Readarr is a
        # Servarr app (retired by the Servarr team,
        # with existing installs still in the field),
        # and its config.xml carries the same
        # `<ApiKey>` element as the other Servarr
        # apps. The file holds the auto-generated
        # API key (full admin access to the Readarr
        # instance) in plain text. A dedicated
        # pattern is anchored on the ApiKey element
        # shape so the finding is labelled precisely
        # (see iter_readarr_targets). The element
        # shape is shared with
        # Sonarr/Radarr/Lidarr/Prowlarr, so the regex
        # matches theirs, under its own name (the
        # msmtp/mpop and clickhouse/pidgin pairs
        # already share shapes this way).
        "readarr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # Mylar3 API keys are the `api_key = ...` line
        # in Mylar3's config.ini: QuickBox docs
        # verified 2026-12-12 state the key is the
        # `api_key` value in
        # `~/.config/Mylar3/config.ini` (their
        # install tree lists the same file as
        # "Mylar3 settings and api_key"). Mylar3 is
        # an automated comic book downloader (the
        # *arr-style app for cbr/cbz libraries). The
        # file holds the instance API key in plain
        # text; that key authenticates to the Mylar3
        # HTTP API. A dedicated pattern is anchored
        # on the `api_key =` line shape so the
        # finding is labelled precisely (see
        # iter_mylar3_targets). The line shape is
        # shared with Tautulli, so the regex matches
        # theirs, under its own name (the msmtp/mpop
        # and clickhouse/pidgin pairs already share
        # shapes this way).
        "mylar3_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Whisparr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Whisparr's config.xml:
        # the Pulsed Media wiki verified 2026-12-12
        # builds config.xml with
        # `<ApiKey>%s</ApiKey>` where the key is
        # `openssl rand -hex 16` (32 hex chars), and
        # selfhost.directory's Whisparr FAQ says to
        # edit config.xml in the AppData directory.
        # Whisparr is a community *arr app (v2 is
        # Sonarr-based, v3/Eros is Radarr-based) for
        # adult video libraries, and its config.xml
        # carries the same `<ApiKey>` element as the
        # other *arr apps. The file holds the
        # auto-generated API key (full admin access
        # to the Whisparr instance) in plain text. A
        # dedicated pattern is anchored on the
        # ApiKey element shape so the finding is
        # labelled precisely (see
        # iter_whisparr_targets). The element shape
        # is shared with
        # Sonarr/Radarr/Lidarr/Prowlarr/Readarr, so
        # the regex matches theirs, under its own
        # name (the msmtp/mpop and clickhouse/pidgin
        # pairs already share shapes this way).
        "whisparr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # CouchPotato API keys are the `api_key = ...`
        # line under the [core] section of
        # CouchPotato's settings.conf: guides
        # verified 2026-12-12 read the key back
        # from that file (a FreeNAS init script
        # greps `api_key` out of the [core] section
        # of settings.conf and calls the API as
        # /api/<key>/..., and install guides state
        # settings are saved in the per-user data
        # directory ~/.couchpotato). CouchPotato is
        # an automatic movie downloader. The file
        # holds the instance API key in plain text;
        # that key authenticates every call to the
        # CouchPotato API. A dedicated pattern is
        # anchored on the `api_key =` line shape so
        # the finding is labelled precisely (see
        # iter_couchpotato_targets). The line shape
        # is shared with Tautulli, Mylar3,
        # LazyLibrarian, Headphones and SickChill,
        # so the regex matches theirs, under its
        # own name (the msmtp/mpop and
        # clickhouse/pidgin pairs already share
        # shapes this way).
        "couchpotato_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Notifiarr API keys are the
        # `api_key = "..."` value in
        # notifiarr.conf: the Notifiarr client
        # example configuration (verified
        # 2026-12-12 in the upstream repo's
        # examples/notifiarr.conf.example and
        # its config template) defines api_key
        # as the key copied from the user's
        # notifiarr.com account, used for
        # bi-directional authorization, and the
        # upstream install script matches it as
        # a 36-character hex-and-dash token
        # (UUID shape). A dedicated pattern is
        # anchored on the `api_key =` line
        # shape so the finding is labelled
        # precisely (see iter_notifiarr_targets).
        "notifiarr_api_key",
        re.compile(
            rb'(?m)^\s*api_key\s*=\s*"?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"?\s*$'
        ),
        1,
    ),
    (
        # autobrr session secrets are the
        # `sessionSecret = "..."` value in
        # autobrr's config.toml: autobrr's
        # official configuration documentation
        # and its domain Config struct (verified
        # 2026-12-12) define `sessionSecret`
        # (toml key `sessionSecret`) as the
        # secret for session encryption, randomly
        # generated when not provided and written
        # back into config.toml in plain text.
        # The same file can also hold an OIDC
        # client secret (`oidcClientSecret`).
        # A dedicated pattern is anchored on the
        # `sessionSecret =` line shape so the
        # finding is labelled precisely (see
        # iter_autobrr_targets). The pattern
        # accepts an alphanumeric token of at
        # least 16 characters (dashes and
        # underscores also allowed) in double
        # quotes, the shape autobrr writes.
        "autobrr_session_secret",
        re.compile(
            rb'(?m)^\s*sessionSecret\s*=\s*"([A-Za-z0-9][A-Za-z0-9_-]{15,})"\s*$'
        ),
        1,
    ),
    (
        # NZBHydra2 API keys are the `apiKey: ...`
        # value in NZBHydra2's nzbhydra.yml:
        # QuickBox documentation verified
        # 2026-12-12 states the key shown under
        # Config -> Main -> API Key is stored as
        # `apiKey` in
        # ~/.config/NZBHydra2/nzbhydra.yml, and
        # the same documentation reads other
        # settings back from that file under the
        # `main:` section. The file also holds
        # the API keys of every configured
        # indexer in plain text. A dedicated
        # pattern is anchored on the `apiKey:`
        # line shape so the finding is labelled
        # precisely (see iter_nzbhydra_targets).
        # NZBHydra2 generates the key itself; the
        # pattern accepts an alphanumeric token
        # of at least 16 characters (dashes and
        # underscores also allowed), optionally
        # quoted.
        "nzbhydra_api_key",
        re.compile(
            rb'(?m)^\s*apiKey:\s*["\']?([A-Za-z0-9][A-Za-z0-9_-]{15,})["\']?\s*$'
        ),
        1,
    ),
    (
        # Navidrome Last.fm secrets are the
        # `LastFM.Secret = "..."` line in
        # navidrome.toml: Navidrome's own
        # configuration documentation (verified
        # 2026-12-12) lists the config-file option
        # `LastFM.Secret` (Last.fm API Secret,
        # alongside `LastFM.ApiKey`) and its
        # examples assume a navidrome.toml created
        # in the user's home directory. The secret
        # is stored in plain text in that file. A
        # dedicated pattern is anchored on the
        # `LastFM.Secret =` line shape so the
        # finding is labelled precisely (see
        # iter_navidrome_targets). Last.fm API
        # secrets are 32 hexadecimal characters;
        # the pattern accepts exactly that shape
        # behind a double or single quote.
        "navidrome_lastfm_secret",
        re.compile(
            rb'LastFM\.Secret\s*=\s*["\']([0-9a-fA-F]{32})["\']'
        ),
        1,
    ),
    (
        # Plex tokens are the `PlexOnlineToken="..."`
        # attribute in Plex Media Server's
        # Preferences.xml: Plex's own token
        # documentation (via Plexopedia, verified
        # 2026-12-12) states the Linux location is
        # $PLEX_HOME/Library/Application Support/
        # Plex Media Server/Preferences.xml and the
        # value is PlexOnlineToken. The token is
        # the account credential that authenticates
        # the server (and API clients using the
        # X-Plex-Token header) and is stored in
        # plain text as an XML attribute. A
        # dedicated pattern is anchored on the
        # `PlexOnlineToken="` attribute shape so
        # the finding is labelled precisely (see
        # iter_plex_targets). Documented example
        # tokens are 20 alphanumeric characters;
        # the pattern accepts 20 characters of
        # alphanumerics, underscore or hyphen.
        "plex_token",
        re.compile(
            rb'PlexOnlineToken="([A-Za-z0-9_-]{20})"'
        ),
        1,
    ),
    (
        # Medusa API keys are the `api_key = ...`
        # line in Medusa's config.ini: QuickBox
        # docs verified 2026-12-12 state Medusa
        # stores its configuration in
        # ~/.config/Medusa/config.ini and the key
        # is the `api_key` value in that file
        # (their dashboard reads it back from the
        # same file). Medusa is a video file
        # manager for TV shows (a SickBeard fork).
        # The file holds the instance API key in
        # plain text; that key authenticates
        # every call to the Medusa API. A
        # dedicated pattern is anchored on the
        # `api_key =` line shape so the finding
        # is labelled precisely (see
        # iter_medusa_targets). The line shape is
        # shared with Tautulli, Mylar3,
        # LazyLibrarian, Headphones, SickChill
        # and CouchPotato, so the regex matches
        # theirs, under its own name (the
        # msmtp/mpop and clickhouse/pidgin pairs
        # already share shapes this way).
        "medusa_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # SickChill API keys are the `api_key = ...`
        # line in SickChill's config.ini: QuickBox
        # docs verified 2026-12-12 state the per-user
        # configuration lives in
        # ~/.config/SickChill/config.ini and the key
        # is the `api_key` value in that file (their
        # dashboard reads it back from the same
        # file, and their nginx API route disables
        # basic auth so API access relies on this
        # key). SickChill is an automatic video
        # library manager for TV shows. The file
        # holds the instance API key in plain text;
        # that key authenticates every call to the
        # SickChill API. A dedicated pattern is
        # anchored on the `api_key =` line shape so
        # the finding is labelled precisely (see
        # iter_sickchill_targets). The line shape is
        # shared with Tautulli, Mylar3,
        # LazyLibrarian and Headphones, so the regex
        # matches theirs, under its own name (the
        # msmtp/mpop and clickhouse/pidgin pairs
        # already share shapes this way).
        "sickchill_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Headphones API keys are the `api_key = ...`
        # line in Headphones' config.ini: QuickBox
        # docs verified 2026-12-12 state the service
        # runs with working directory
        # ~/.config/Headphones and the key is the
        # `api_key` value in config.ini there (their
        # docs read it back with
        # `grep -m1 '^api_key' .../.config/Headphones/config.ini`).
        # Headphones is an automated music downloader
        # for NZB and torrent sources (the application
        # LazyLibrarian describes itself as
        # Headphones-like for books). The file holds
        # the instance API key in plain text; that key
        # authenticates every call to the Headphones
        # API. A dedicated pattern is anchored on the
        # `api_key =` line shape so the finding is
        # labelled precisely (see
        # iter_headphones_targets). The line shape is
        # shared with Tautulli, Mylar3 and
        # LazyLibrarian, so the regex matches theirs,
        # under its own name (the msmtp/mpop and
        # clickhouse/pidgin pairs already share shapes
        # this way).
        "headphones_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # LazyLibrarian API keys are the `api_key = ...`
        # line in LazyLibrarian's config.ini: QuickBox
        # docs verified 2026-12-12 state configuration
        # lives at ~/.config/LazyLibrarian/config.ini
        # and the key is the `api_key =` line in that
        # file (their dashboard reads it back from the
        # same line). LazyLibrarian is a SickBeard /
        # CouchPotato / Headphones-like application for
        # ebooks, audiobooks and magazines. The file
        # holds the instance API key in plain text;
        # that key authenticates every call to the
        # LazyLibrarian API (api?apikey=...&cmd=...).
        # A dedicated pattern is anchored on the
        # `api_key =` line shape so the finding is
        # labelled precisely (see
        # iter_lazylibrarian_targets). The line shape
        # is shared with Tautulli and Mylar3, so the
        # regex matches theirs, under its own name
        # (the msmtp/mpop and clickhouse/pidgin pairs
        # already share shapes this way).
        "lazylibrarian_api_key",
        re.compile(
            rb"(?m)^api_key\s*=\s*([0-9a-fA-F]{32})\s*$"
        ),
        1,
    ),
    (
        # Prowlarr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Prowlarr's config.xml:
        # QuickBox docs verified 2026-12-12 read the
        # branch and port back from
        # `~/.config/Prowlarr/config.xml`, and other
        # guides verified the same day show
        # `grep ApiKey .../prowlarr/config/config.xml`
        # as the way to read the key back when the web
        # UI is unreachable. The file holds the
        # auto-generated API key (full admin access
        # to the Prowlarr instance, and through it the
        # synced indexers) in plain text. A dedicated
        # pattern is anchored on the ApiKey element
        # shape so the finding is labelled precisely
        # (see iter_prowlarr_targets). The element
        # shape is shared with Sonarr/Radarr/Lidarr,
        # so the regex matches theirs, under its own
        # name (the msmtp/mpop and clickhouse/pidgin
        # pairs already share shapes this way).
        "prowlarr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # Lidarr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Lidarr's config.xml:
        # QuickBox docs verified 2026-12-12 locate the
        # port in `~/.config/Lidarr/config.xml` and its
        # full backup holds the config folder
        # `/home/username/.config/Lidarr/` including
        # config.xml; Servarr-suite examples show the
        # config.xml contents carrying an
        # `<ApiKey>...</ApiKey>` element. The file holds
        # the auto-generated API key (full admin access
        # to the Lidarr instance) in plain text. A
        # dedicated pattern is anchored on the ApiKey
        # element shape so the finding is labelled
        # precisely (see iter_lidarr_targets). The
        # element shape is shared with Sonarr/Radarr,
        # so the regex matches theirs, under its own
        # name (the msmtp/mpop and clickhouse/pidgin
        # pairs already share shapes this way).
        "lidarr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # Radarr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Radarr's config.xml:
        # guides verified 2026-12-12 show
        # `grep -i apikey ~/.config/Radarr/config.xml`
        # as the way to read the key back, and the
        # Servarr config.xml holds the auto-generated
        # API key (full admin access to the Radarr
        # instance) in plain text. A dedicated pattern
        # is anchored on the ApiKey element shape so
        # the finding is labelled precisely (see
        # iter_radarr_targets). The element shape is
        # shared with Sonarr, so the regex matches
        # sonarr_api_key's, under its own name (the
        # msmtp/mpop and clickhouse/pidgin pairs
        # already share shapes this way).
        "radarr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # Sonarr API keys are the `<ApiKey>...</ApiKey>`
        # element value in Sonarr's config.xml:
        # multiple guides verified 2026-12-12 show
        # `grep -i apikey ~/.config/Sonarr/config.xml`
        # as the way to read the key back, and the
        # Servarr config.xml holds the auto-generated
        # API key (full admin access to the Sonarr
        # instance) in plain text. A dedicated pattern
        # is anchored on the ApiKey element shape so
        # the finding is labelled precisely (see
        # iter_sonarr_targets).
        "sonarr_api_key",
        re.compile(
            rb"<ApiKey>([0-9a-fA-F]{32})</ApiKey>"
        ),
        1,
    ),
    (
        # NZBGet passwords are the `ControlPassword=`,
        # `RestrictedPassword=` and `ServerN.Password=`
        # values in the NZBGet configuration file:
        # NZBGet's sample configuration file (verified
        # 2026-12-12) states that on POSIX the file is
        # put at ~/.nzbget (or /etc/nzbget.conf), that
        # Server1.Password is the password used for
        # news-server authentication, and that
        # ControlPassword is the password the NZBGet
        # server and remote clients (including the web
        # interface) use -- all in plain text. A
        # dedicated pattern is anchored on those line
        # shapes so the finding is labelled precisely
        # (see iter_nzbget_targets).
        "nzbget_password",
        re.compile(
            rb"(?m)^(?:ControlPassword|RestrictedPassword|Server\d+\.Password)\s*=\s*(\S+)\r?$"
        ),
        1,
    ),
    (
        # SABnzbd API keys are the `api_key =` (and
        # `nzb_key =`) values in the [misc] section of
        # sabnzbd.ini: SABnzbd's official wiki (verified
        # 2026-12-12) states the API key lives in
        # sabnzbd.ini under [misc] as `api_key =`, that
        # the same file also holds the web-interface
        # username/password in plain text, and that on
        # Linux the file sits in ~/.sabnzbd (the wiki's
        # HTTPS page gives ~/.sabnzbd/admin/ as the
        # admin folder inside the folder holding
        # sabnzbd.ini). The keys are 32 hexadecimal
        # characters. A dedicated pattern is anchored on
        # the api_key / nzb_key line shape so the finding
        # is labelled precisely (see
        # iter_sabnzbd_targets).
        "sabnzbd_api_key",
        re.compile(
            rb"(?m)^(?:api_key|nzb_key)\s*=\s*([0-9a-fA-F]{32})\r?$"
        ),
        1,
    ),
    (
        # Deluge daemon passwords are the second field of
        # each line of the Deluge auth file: Deluge's
        # official UserGuide/Authentication page
        # (dev.deluge-torrent.org, verified 2026-12-12)
        # states the daemon authenticates against the
        # `auth` file in the config folder, that each
        # line is a username:password:level tuple in
        # plaintext, and the ThinClient guide shows
        # appending entries to ~/.config/deluge/auth.
        # The password is separated by colons only, with
        # no `=` or quote, so generic_assignment cannot
        # fire on it; a dedicated pattern is anchored on
        # the username:password:level line shape and
        # captures the second field (see
        # iter_deluge_targets).
        "deluge_password",
        re.compile(
            rb"(?m)^[A-Za-z0-9._\-]+:([A-Za-z0-9._\-/+]{8,}):(?:0|1|5|10)\r?$"
        ),
        1,
    ),
    (
        # davfs2 server passwords are the third field of
        # each line of the davfs2 secrets file: the
        # davfs2.conf(5) man page (verified 2026-12-12)
        # states the secrets file holds the credentials
        # for servers and the proxy, must be readable
        # and writable by the owner only (mode 600),
        # and defaults to ~/.davfs2/secrets; the ArchWiki
        # davfs2 page shows the line shape as
        # `https://webdav.example/path davusername
        # davpassword`, i.e. URL, username and password
        # separated by whitespace only, in plain text.
        # No `=` or quote is present, so
        # generic_assignment cannot fire on it; a
        # dedicated pattern is anchored on the
        # line-initial URL and captures the third field
        # (see iter_davfs2_targets).
        "davfs2_password",
        re.compile(
            rb"(?m)^https?://\S+[ \t]+\S+[ \t]+([A-Za-z0-9._\-/+]{8,})\r?$"
        ),
        1,
    ),
    (
        # sitecopy site passwords are the value of the
        # indented `password ...` line inside a site
        # definition in the sitecopy rcfile: the
        # sitecopy(1) man page (verified 2026-12-12)
        # states the rcfile defaults to ~/.sitecopyrc
        # (mode 600, because it holds credentials) and
        # its CONFIGURATION section shows each site
        # definition carrying an indented
        # `password password` line in plain text (the
        # man page's --debug keyword list even names
        # `cleartext` as "Display passwords in plain
        # text"). The value is separated from the
        # keyword by whitespace only, with no `=` or
        # quote, so generic_assignment cannot fire on
        # it; a dedicated pattern is anchored on the
        # line-initial `password` keyword in that file
        # shape (see iter_sitecopy_targets).
        "sitecopy_password",
        re.compile(
            rb"(?m)^[ \t]*password[ \t]+([A-Za-z0-9._\-/+]{8,})\r?$"
        ),
        1,
    ),
    (
        # ZNC user password hashes are the `Hash = ...`
        # line inside the `<Pass password>` block of
        # znc.conf: the znc(1) man page (verified
        # 2026-12-12) lists ~/.znc/configs/znc.conf as
        # the configuration file, and the ZNC
        # configuration documentation shows each user
        # carrying a `<Pass password>` block with
        # `Method = sha256`, a 64-hex-digit salted
        # `Hash` and a `Salt`. A salted SHA-256 hash of
        # a login password is a leftover credential
        # (offline-crackable), so a dedicated pattern is
        # anchored on the whole block shape in that file
        # (see iter_znc_targets).
        "znc_password_hash",
        re.compile(
            rb"(?s)<Pass password>\s+Method = sha256\s+Hash = ([0-9a-f]{64})"
        ),
        1,
    ),
    (
        # Psi account passwords are the body of the
        # `<password>` element in accounts.xml: Psi's
        # encodePassword() (src/common.cpp, algorithm
        # published and verified 2026-12-12) XORs each
        # password character with a key character and
        # prints the result as a 4-digit hexadecimal
        # number, so the stored value is a lowercase hex
        # string that is trivially reversible and is a
        # leftover credential. A dedicated pattern is
        # anchored on the `<password>` element with a
        # hex-only body in that file shape (see
        # iter_psi_targets).
        "psi_password",
        re.compile(
            rb"<password>([0-9a-f]{16,})</password>"
        ),
        1,
    ),
    (
        # Profanity account passwords are the value of the
        # `password=` key in the accounts file: the
        # profanity-account(1) man page (verified
        # 2026-12-12) states for `/account set <account>
        # password <password>` that the password is
        # currently stored in plaintext if set, and the
        # accounts are kept as a GKeyFile-style INI file
        # named `accounts` under the XDG data directory
        # (~/.local/share/profanity/accounts, the same
        # data directory Profanity uses for its logs and
        # chat database per the 0.9.0 release notes). A
        # dedicated pattern is anchored on the bare
        # `password=` key at line start in that file
        # shape (see iter_profanity_targets).
        "profanity_password",
        re.compile(
            rb"(?m)^password=([A-Za-z0-9._\-/+]{8,})\s*$"
        ),
        1,
    ),
    (
        # Mcabber account passwords are the value of the
        # `set password = ...` line in mcabberrc: the
        # mcabber(1) man page (verified 2026-12-12) lists
        # ~/.mcabber/mcabberrc as the default configuration
        # file, and the sample mcabberrc sets the Jabber
        # password in plaintext with `set password = ...`
        # (the sample itself notes password_eval exists to
        # avoid writing plain passwords into config files).
        # The `set ` prefix distinguishes this shape from
        # other `password = ...` assignments, so a
        # dedicated pattern is anchored on it (see
        # iter_mcabber_targets).
        "mcabber_password",
        re.compile(
            rb"(?m)^set\s+password\s*=\s*\"?([A-Za-z0-9._\-/+]{8,})\"?\s*$"
        ),
        1,
    ),
    (
        # lftp bookmark passwords are the userinfo segment
        # of the bookmark URL: the lftp man page (verified
        # 2026-12-12) states bmk:save-passwords saves
        # plain text passwords in the bookmarks file on
        # `bookmark add`, and each bookmark line is
        # `<name> <scheme>://<user>:<password>@<host>...`.
        # The line does not start with the URL and the
        # schemes are transfer schemes (ftp/ftps/sftp/
        # http/https/fish), so neither
        # git_credentials_password (line-initial http)
        # nor database_connection_url (database schemes)
        # fires. A dedicated pattern is anchored on the
        # bookmark name plus a transfer-scheme URL (see
        # iter_lftp_targets).
        "lftp_password",
        re.compile(
            rb"(?m)^\S+\s+(?:ftp|ftps|sftp|https?|fish)://[^:\s/@]+:([^\s/@]{8,})@"
        ),
        1,
    ),
    (
        # FileZilla site passwords are the body of a
        # `<Pass>` element in the Site Manager /
        # recent-servers XML files (see
        # iter_filezilla_targets). By default (no
        # master password) the value is only
        # base64-encoded, and older versions stored it
        # in plaintext; either way it is a bare
        # base64-alphabet string with no assignment
        # shape, so generic_assignment cannot fire on
        # it. A dedicated pattern is anchored on the
        # `<Pass>` element itself, admitting the
        # documented `encoding="base64"` attribute.
        "filezilla_password",
        re.compile(
            rb"<Pass(?:\s[^>]*)?>([A-Za-z0-9+/=]{8,})</Pass>"
        ),
        1,
    ),
    (
        # HexChat network passwords have no prefix or
        # format of their own: the network list file
        # ~/.config/hexchat/servlist.conf stores each
        # network's password in plaintext as a bare
        # `P=<password>` line (the field written by
        # servlist_save in HexChat's src/common/
        # servlist.c, verified 2026-12-12; the HexChat
        # settings documentation states the config files
        # are plaintext and that the password field takes
        # a `username:password` or bare password value).
        # No other servlist key starts a line with `P=`,
        # so a dedicated pattern is anchored on the
        # line-initial `P=` key (see
        # iter_hexchat_targets). The colon is admitted
        # so the documented username:password form is
        # captured whole.
        "hexchat_password",
        re.compile(
            rb"(?m)^P=([A-Za-z0-9._\-/+:]{8,})\r?$"
        ),
        1,
    ),
    (
        # Irssi server passwords have no prefix or format
        # of their own: the Irssi configuration file
        # ~/.irssi/config stores each server entry in the
        # `servers` list as `password = "...";` in
        # plaintext (documented in the Irssi documentation
        # and configuration examples, verified
        # 2026-12-12). The entry is terminated by a
        # semicolon, which distinguishes this shape from
        # other `password = "..."` assignments, so a
        # dedicated pattern is anchored on the quoted
        # value plus the terminating semicolon (see
        # iter_irssi_targets).
        "irssi_password",
        re.compile(
            rb"\bpassword\s*=\s*\"([A-Za-z0-9._\-/+]{8,})\"\s*;"
        ),
        1,
    ),
    (
        # Travis CI CLI's user config (~/.travis/config.yml)
        # stores each endpoint's access token in plaintext
        # YAML as endpoints -> https://api.travis-ci.<tld>/ ->
        # access_token (the Travis CLI login flow writes it;
        # the structure is documented by the ropenscilabs
        # travis package docs mirroring the CLI layout,
        # verified 2026-12-11). Travis tokens are exactly 22
        # alphanumeric characters with no prefix, and the
        # existing travisci_access_token pattern requires a
        # "travis" identifier on the same line as the
        # assignment, which the config file's shape never
        # has (the endpoint URL sits on the previous line).
        # This pattern is anchored on that two-line shape.
        "generic_assignment",

        re.compile(
            # Variable name: any prefix segments (e.g. OPENAI_, MY_SERVICE_)
            # followed by a secret-bearing component, optionally
            # followed by a _key / _token suffix (so `secret_key:`
            # assignments, e.g. Scaleway config.yaml, are covered).
            # v0.2: bare `token`
            # included, so *_TOKEN / api_token / auth_token assignments are
            # covered too (measured miss in v0.1.1).
            rb"(?i)(?:[A-Za-z0-9]+[_-])*"
            rb"(?:api[_-]?key|apikey|password|passwd|secret|access[_-]?token"
            rb"|api[_-]?token|auth[_-]?token|token)(?:[_-](?:key|token|access[_-]key))?"
            rb"(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?([A-Za-z0-9._\-/+]{20,})"
        ),
        1,
    ),
]

MAX_FILE_BYTES = 1 << 30  # skip files larger than 1 GiB (note on stderr)
MAX_SAMPLES_PER_PATTERN = 3


NETRC_TOKEN = re.compile(
    rb'(?P<comment>#[^\r\n]*)|"(?P<quoted>(?:\\.|[^"\\])*)"|(?P<word>[^\s#"][^\s"]*)'
)


def iter_netrc_passwords(data: bytes):
    """Yield password value matches from classic netrc entries."""
    active = False
    field = None
    skip_until = 0
    for match in NETRC_TOKEN.finditer(data):
        if match.start() < skip_until or match.group("comment") is not None:
            continue
        group = "quoted" if match.group("quoted") is not None else "word"
        token = match.group(group)
        if field:
            if field == b"machine":
                active = True
            elif field == b"password" and token:
                yield match, group
            field = None
        elif group == "word" and token == b"machine":
            active = False
            field = token
        elif group == "word" and token == b"default":
            active = True
        elif group == "word" and token == b"macdef":
            active = False
            end = re.search(rb"\r?\n[ \t]*\r?\n", data[match.end():])
            skip_until = match.end() + end.end() if end else len(data)
        elif active and group == "word" and token in (b"login", b"account", b"password"):
            field = token
        else:
            active = False


CONDARC_CHANNEL_SECRET_PATTERNS = (
    re.compile(
        rb"(?i:[a-z][a-z0-9+.-]*)://[^/\s?#'\"{},]+"
        rb"(?:/[^/\s?#'\"\[\]{},]+)*/t/([^/\s?#'\"\[\]{},]+)/"
    ),
    re.compile(
        rb"(?i:[a-z][a-z0-9+.-]*)://[^:/@\s?#'\"\[\]{},]*:"
        rb"([^/@\s?#'\"\[\]{},]+)@(?=[^:/@\s?#'\"\]{},])"
    ),
)

NIX_ACCESS_TOKENS_LINE = re.compile(rb"^[ \t]*access-tokens[ \t]*=[ \t]*([^#\r\n]*)", re.MULTILINE)
NIX_ACCESS_TOKEN = re.compile(rb"(?:^|[ \t])([^ \t=#]+)=([^ \t#]+)(?=[ \t]|$)")


def iter_nix_access_tokens(data: bytes):
    for line in NIX_ACCESS_TOKENS_LINE.finditer(data):
        for match in NIX_ACCESS_TOKEN.finditer(line.group(1)):
            yield match, 2


CLASH_PASSWORD = re.compile(
    rb"""(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)(?:password|"password"|'password')[ \t]*:[ \t]*"""
    rb"""(?:"((?:\\.|[^"\\\r\n])+)"|'((?:''|[^'\r\n])+)'|([^ \t\r\n#'"\[\]{},][^\r\n,}\]]*?))"""
    rb"""(?=[ \t]+#|[ \t]*(?:[,}\]]|$))"""
    rb"""|"(?:\\.|[^"\\\r\n])*"|'(?:''|[^'\r\n])*'|(?<!\S)\#.*"""
)


def iter_clash_proxy_passwords(data: bytes):
    """Yield password values from the top-level Clash proxies list."""
    in_proxies = False
    in_entry = False
    for line in data.splitlines():
        if not in_proxies:
            if re.match(rb"^proxies:[ \t]*(?:#.*)?$", line):
                in_proxies = True
            elif re.match(rb"^proxies:[ \t]*\[", line):
                in_proxies = in_entry = True
                for match in CLASH_PASSWORD.finditer(line):
                    if match.lastindex:
                        yield match, match.lastindex
            continue
        stripped = line.lstrip(b" \t")
        if not stripped or stripped.startswith(b"#"):
            continue
        if not line.startswith((b" ", b"\t")) and not stripped.startswith(b"- "):
            break
        if stripped.startswith(b"- "):
            in_entry = True
        if in_entry:
            for match in CLASH_PASSWORD.finditer(line):
                if match.lastindex:
                    yield match, match.lastindex


KAFKACTL_LINE = re.compile(
    rb"""^( *)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^:#\s][^:]*?)):[ \t]*(.*)$"""
)
KAFKACTL_VALUE = re.compile(
    rb"""^(?:"((?:\\.|[^"\\])*)"|'((?:''|[^'])*)'|([^#].*?))"""
    rb"""[ \t]*(?:[ \t]+#.*)?$"""
)
KAFKACTL_FLOW_TOKEN = re.compile(
    rb"""(?P<space>\s+|\#[^\r\n]*)|"""
    rb""""(?P<double>(?:\\.|[^"\\])*)"|'(?P<single>(?:''|[^'])*)'|"""
    rb"""(?P<punct>[{}\[\],:])|"""
    rb"""(?P<plain>(?:[^\s{}\[\],:'"]|:(?![\s{}\[\],]))+"""
    rb"""(?:[ \t]+(?![#{}\[\],:])(?:[^\s{}\[\],:'"]|:(?![\s{}\[\],]))+)*)"""
)


def is_kafkactl_credential(parents: list[bytes], key: bytes) -> bool:
    return (
        len(parents) == 3 and parents[0] == b"contexts"
        and ((parents[2] in (b"sasl", b"registry", b"schemaRegistry") and key == b"password")
             or (parents[2] == b"tls" and key == b"certKeyPassphrase"))
    ) or (
        len(parents) == 4 and parents[0] == b"contexts"
        and parents[2:] == [b"schemaRegistry", b"tls"]
        and key == b"certKeyPassphrase"
    )


def iter_kafkactl_flow(data: bytes, parents: list[bytes]):
    """Yield scalar credentials in a YAML flow mapping."""
    tokens = [m for m in KAFKACTL_FLOW_TOKEN.finditer(data) if m.lastgroup != "space"]
    pos = 0

    def parse_mapping(path):
        nonlocal pos
        if pos >= len(tokens) or tokens[pos].group() != b"{":
            raise ValueError
        pos += 1
        result = []
        while pos < len(tokens) and tokens[pos].group() != b"}":
            key = tokens[pos]
            if key.lastgroup not in ("plain", "single", "double"):
                raise ValueError
            pos += 1
            if pos >= len(tokens) or tokens[pos].group() != b":":
                raise ValueError
            pos += 1
            name = key.group(key.lastgroup)
            if pos < len(tokens) and tokens[pos].group() == b"{":
                result.extend(parse_mapping(path + [name]))
            elif pos < len(tokens) and tokens[pos].group() == b"[":
                depth = 1
                pos += 1
                while pos < len(tokens) and depth:
                    if tokens[pos].group() == b"[":
                        depth += 1
                    elif tokens[pos].group() == b"]":
                        depth -= 1
                    pos += 1
                if depth:
                    raise ValueError
            elif pos < len(tokens) and tokens[pos].lastgroup in ("plain", "single", "double"):
                value = tokens[pos]
                secret = value.group(value.lastgroup)
                if (is_kafkactl_credential(path, name) and secret
                        and (value.lastgroup != "plain" or secret.lower() not in (b"null", b"~"))):
                    result.append((value, value.lastgroup))
                pos += 1
            elif pos < len(tokens) and tokens[pos].group() in (b",", b"}"):
                pass
            else:
                raise ValueError
            if pos < len(tokens) and tokens[pos].group() == b",":
                pos += 1
            elif pos >= len(tokens) or tokens[pos].group() != b"}":
                raise ValueError
        if pos >= len(tokens):
            raise ValueError
        pos += 1
        return result

    try:
        yield from parse_mapping(parents)
    except ValueError:
        return


def iter_kafkactl_credentials(data: bytes):
    """Yield scalar credentials under contexts, preserving the YAML nesting."""
    stack: list[tuple[int, bytes]] = []
    block_indent = None
    block_credential = False
    lines = iter(data.splitlines())
    for line in lines:
        stripped = line.lstrip(b" ")
        if not stripped:
            continue
        indent = len(line) - len(stripped)
        if block_indent is not None:
            if indent > block_indent:
                if block_credential:
                    value = re.match(rb"^ *(.*\S)", line)
                    if value:
                        yield value, 1
                        block_credential = False
                continue
            block_indent = None
        if stripped.startswith(b"#"):
            continue
        match = KAFKACTL_LINE.match(line)
        if not match:
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key = next(part for part in match.group(2, 3, 4) if part is not None).strip()
        value = match.group(5).strip()
        parents = [entry[1] for entry in stack]
        credential = is_kafkactl_credential(parents, key)
        if re.fullmatch(rb"[|>][+-]?[1-9]?(?:[ \t]+#.*)?", value):
            block_indent, block_credential = indent, credential
        elif value.startswith(b"{"):
            flow_lines = [value]
            depth = 0
            while flow_lines:
                depth += sum(1 if m.group() == b"{" else -1 if m.group() == b"}" else 0
                             for m in KAFKACTL_FLOW_TOKEN.finditer(flow_lines[-1])
                             if m.lastgroup == "punct")
                if depth <= 0:
                    break
                try:
                    flow_lines.append(next(lines))
                except StopIteration:
                    break
            yield from iter_kafkactl_flow(b"\n".join(flow_lines), parents + [key])
        elif not value or value.startswith(b"#"):
            stack.append((indent, key))
        elif credential:
            scalar = KAFKACTL_VALUE.match(value)
            if scalar:
                group = next(i for i in (1, 2, 3) if scalar.group(i) is not None)
                secret = scalar.group(group)
                if group == 3:
                    secret = secret.strip()
                if secret and (group != 3 or (
                    secret.lower() not in (b"null", b"~") and not secret.startswith((b"[", b"{"))
                )):
                    yield scalar, group


def mask(value: bytes) -> str:
    """Mask a secret value: keep first 4 and last 2 chars only."""
    try:
        text = value.decode("ascii", errors="replace")
    except Exception:
        text = ""
    if len(text) <= 6:
        return "****"
    return f"{text[:4]}…{text[-2:]} (len {len(text)})"


def iter_xh_session_values(data: bytes):
    """Yield credential values from current and legacy xh session JSON."""
    try:
        session = json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return
    if not isinstance(session, dict):
        return
    headers = session.get("headers")
    if isinstance(headers, dict):
        headers = headers.items()
    elif isinstance(headers, list):
        headers = ((item.get("name"), item.get("value"))
                   for item in headers if isinstance(item, dict))
    else:
        headers = ()
    for name, value in headers:
        if isinstance(name, str) and name.lower() == "authorization" and isinstance(value, str) and value:
            yield "xh_session_authorization", value

    cookies = session.get("cookies")
    if isinstance(cookies, dict):
        cookies = cookies.values()
    elif not isinstance(cookies, list):
        cookies = ()
    for cookie in cookies:
        if isinstance(cookie, dict) and isinstance(cookie.get("value"), str) and cookie["value"]:
            yield "xh_session_cookie", cookie["value"]

    auth = session.get("auth")
    if isinstance(auth, dict) and isinstance(auth.get("raw_auth"), str) and auth["raw_auth"]:
        yield "xh_session_auth", auth["raw_auth"]


def scan_bytes(
    data: bytes,
    path: str = "",
    baseline: set[tuple[str, str, str]] | None = None,
    recorded: set[tuple[str, str, str]] | None = None,
    netrc: bool = False,
    kafkactl: bool = False,
) -> dict[str, dict]:
    """Return {pattern_name: {"count": int, "samples": [masked, ...]}}."""
    found: dict[str, dict] = {}
    patterns = [(name, regex.finditer(data), group) for name, regex, group in PATTERNS]
    if netrc:
        patterns.append(("netrc_password", iter_netrc_passwords(data), None))
    if path == ".config/clash/config.yaml":
        patterns.append(("clash_proxy_password", iter_clash_proxy_passwords(data), None))
    if kafkactl or path in (".config/kafkactl/config.yml", ".kafkactl/config.yml",
                           "AppData/Roaming/kafkactl/config.yml"):
        patterns.append(("kafkactl_credential", iter_kafkactl_credentials(data), None))
    if path == ".condarc":
        patterns.append((
            "condarc_channel_secret",
            ((match, 1) for regex in CONDARC_CHANNEL_SECRET_PATTERNS
             for match in regex.finditer(data)),
            None,
        ))
    parts = Path(path).parts
    if len(parts) == 5 and parts[:3] == (".config", "xh", "sessions") and parts[-1].endswith(".json"):
        xh_values: dict[str, list[str]] = {}
        for name, value in iter_xh_session_values(data):
            xh_values.setdefault(name, []).append(value)
        for name, values in xh_values.items():
            patterns.append((
                name,
                (match for value in values
                 for match in re.finditer(rb"([\s\S]+)", value.encode("utf-8", errors="replace"))),
                1,
            ))
    if path == ".config/nix/nix.conf":
        patterns.append(("nix_access_token", iter_nix_access_tokens(data), None))
    for name, matches, group in patterns:
        if name in ("cloudmonkey_apikey", "cloudmonkey_secretkey", "cloudmonkey_password") and path not in (".cloudmonkey/config", ".cloudmonkey_config"):
            continue
        if name == "obs_stream_key":
            parts = Path(path).parts
            if not (parts[-1:] == ("service.json",) and
                    (len(parts) == 6 and parts[:4] == (".config", "obs-studio", "basic", "profiles")
                     or len(parts) == 7 and parts[:5] == ("Library", "Application Support", "obs-studio", "basic", "profiles"))):
                continue
        if name == "toot_access_token" and path != ".config/toot/config.json":
            continue
        if name == "legendary_token" and path != ".config/legendary/user.json":
            continue
        if name == "cloudflared_tunnel_secret":
            parts = Path(path).parts
            if len(parts) != 2 or parts[0] != ".cloudflared" or not parts[1].endswith(".json"):
                continue
        if name == "remmina_password":
            parts = Path(path).parts
            if len(parts) != 4 or parts[:3] != (".local", "share", "remmina") or not parts[3].endswith(".remmina"):
                continue
        if name == "mailrc_password" and path != ".mailrc":
            continue
        if name == "kodi_source_password" and path != ".kodi/userdata/passwords.xml":
            continue
        if name == "pip_index_password" and path not in (".config/pip/pip.conf", ".pip/pip.conf"):
            continue
        if name == "cdsapi_key" and path != ".cdsapirc":
            continue
        if name == "ecmwfapi_key" and path != ".ecmwfapirc":
            continue
        if name == "twurl_credential" and path != ".twurlrc":
            continue
        if name == "semgrep_api_token" and path != ".semgrep/settings.yml":
            continue
        if name == "semgrep_guardian_oauth_token" and path != ".semgrep/guardian.yml":
            continue
        if name == "mysql_identified_by" and path not in (".mysql_history", ".mariadb_history", ".clickhouse-client-history", ".vsql_history", ".vsql_hist", ".mysqlsh/history.sql", ".mysqlsh/history", ".mycli-history"):
            continue
        if name == "pgservice_password" and path not in (".pg_service.conf", "AppData/Roaming/postgresql/.pg_service.conf"):
            continue
        if name == "snowsql_password" and path != ".snowsql/config":
            continue
        if name == "snowsql_user_password" and path != ".snowsql/history":
            continue
        if name == "cqlsh_with_password" and path not in (".cassandra/cqlsh_history", ".cockroachsql_history", ".influx_history"):
            continue
        if name == "beeline_connect_password" and path != ".beeline/history":
            continue
        if name == "sqlline_connect_password" and path != ".sqlline/history":
            continue
        if name == "impala_ldap_password_cmd" and path != ".impalarc":
            continue
        if name == "cypher_shell_set_password" and path not in (".neo4j/.cypher_shell_history", ".cypher_shell_history"):
            continue
        if name == "cmus_passwd" and path not in (".config/cmus/rc", ".config/cmus/autosave"):
            continue
        if name == "ytdlp_password" and path not in (".config/yt-dlp/config", ".config/yt-dlp.conf", "yt-dlp.conf", "yt-dlp.conf.txt"):
            continue
        if name == "mycli_dsn_password" and path not in (".myclirc", ".config/mycli/myclirc"):
            continue
        if name == "pgcli_dsn_password" and path != ".config/pgcli/config":
            continue
        if name == "harlequin_password" and path != ".harlequin.toml":
            continue
        if name == "sq_dsn_password" and path != ".config/sq/sq.yml":
            continue
        if name == "meli_server_password" and path != ".config/meli/config.toml":
            continue
        if name == "senpai_password" and path != ".config/senpai/senpai.scfg":
            continue
        if name == "sylpheed_password" and path not in (".sylpheed-2.0/accountrc", ".sylpheed/accountrc"):
            continue
        if name == "slrn_password" and path != ".slrnrc":
            continue
        if name == "tin_password" and path != ".newsauth":
            continue
        if name == "pan_password" and path != ".pan2/servers.xml":
            continue
        if name == "bip_password" and path != ".bip/bip.conf":
            continue
        if name == "usql_dsn_password" and path != ".config/usql/config.yaml":
            continue
        if name == "httpie_session_authorization":
            parts = Path(path).parts
            in_sessions_tree = parts[:3] == (".config", "httpie", "sessions")
            if len(parts) < 5 or not in_sessions_tree or parts[-1] != "session.json":
                continue
        if name == "sentinelhub_client_secret" and path != ".config/sentinelhub/config.toml":
            continue
        if name == "mpd_password" and path not in (".config/mpd/mpd.conf", ".mpdconf", ".mpd/mpd.conf"):
            continue
        if name == "ncmpc_password" and path not in (".config/ncmpc/config", ".ncmpc/config"):
            continue
        if name == "ncmpcpp_mpd_password" and path not in (".config/ncmpcpp/config", ".ncmpcpp/config"):
            continue
        if name == "pianobar_password" and path != ".config/pianobar/config":
            continue
        if name == "vdirsyncer_password" and path not in (
            ".vdirsyncer/config",
            ".config/vdirsyncer/config",
        ):
            continue
        if name == "curlrc_password" and path not in (".curlrc", ".config/curlrc"):
            continue
        if name == "taskd_credentials_key" and path != ".taskrc":
            continue
        if name == "poezio_password" and path != ".config/poezio/poezio.cfg":
            continue
        if name == "rediscli_auth_password" and path not in (".rediscli_history", ".iredis_history", ".valkeycli_history"):
            continue
        if name == "arangosh_users_password" and path != ".arangosh.history":
            continue
        if name == "ansible_galaxy_token" and path != ".ansible/galaxy_token":
            continue
        if name == "hexpm_credential" and path not in (".hex/hex.config", ".config/hex/hex.config"):
            continue
        if name == "leiningen_credential" and path not in (".lein/profiles.clj", ".lein/credentials.clj"):
            continue
        if name == "cvs_password" and path != ".cvspass":
            continue
        if name == "bazaar_password" and path != ".bazaar/authentication.conf":
            continue
        if name == "fdm_password" and path != ".fdm.conf":
            continue
        if name == "sublime_music_plaintext_secret" and path != ".config/sublime-music/config.json":
            continue
        if name == "mopidy_password" and path != ".config/mopidy/mopidy.conf":
            continue
        if name == "spotifyd_password" and path != ".config/spotifyd/spotifyd.conf":
            continue
        if name == "authinfo_password" and path != ".authinfo":
            continue
        if name == "opennebula_auth_secret" and path != ".one/one_auth":
            continue
        samples: list[str] = []
        seen: set[str] = set()
        count = 0
        for match in matches:
            m, value_group = match if group is None else (match, group)
            if baseline is not None or recorded is not None:
                fingerprint = (path, name, hashlib.sha256(m.group(value_group)).hexdigest())
                if recorded is not None:
                    recorded.add(fingerprint)
                if baseline is not None and fingerprint in baseline:
                    continue
            count += 1
            masked = mask(m.group(value_group))
            if name == "nix_access_token":
                masked = m.group(1).decode("ascii", errors="replace") + "=" + masked
            if masked not in seen and len(samples) < MAX_SAMPLES_PER_PATTERN:
                seen.add(masked)
                samples.append(masked)
        if count:
            found[name] = {"count": count, "samples": samples}
    return found


def _iter_tree(dir_path: Path):
    """Yield every file under a directory, recursively, sorted."""
    if dir_path.is_dir():
        for path in sorted(dir_path.rglob("*")):
            if path.is_file():
                yield path


def iter_codex_targets(codex_dir: Path):
    """Yield files to scan under ~/.codex."""
    sessions = codex_dir / "sessions"
    if sessions.is_dir():
        for path in sorted(sessions.rglob("*")):
            if path.is_file():
                yield path
    # Extra record stores measured on a real install (2026-12-02):
    # log/ holds TUI/login logs, shell_snapshots/ holds captured shell
    # environments (exported variables included). Both can carry secrets
    # pasted or exported during a session, and neither is under sessions/.
    yield from _iter_tree(codex_dir / "log")
    yield from _iter_tree(codex_dir / "shell_snapshots")
    # cache/ holds per-server JSON caches written while resolving the
    # apps/tools available to a session (measured 2026-12-03 on two
    # installs: cache/codex_apps_tools/<hash>.json and
    # cache/codex_apps_server_info/<hash>.json). Server definitions are
    # session-derived records -- they can carry env values and auth
    # headers -- and the tree sits outside sessions/, so the scans
    # above never reached it.
    yield from _iter_tree(codex_dir / "cache")
    if codex_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal)?$")
        for path in sorted(codex_dir.iterdir()):
            if not path.is_file():
                continue
            # SQLite databases (incl. WAL) and top-level text records.
            # auth.json -- Codex's plaintext credential store -- is a
            # top-level JSON file, so the suffix check is what covers it.
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_claude_targets(claude_dir: Path):
    """Yield files to scan under ~/.claude."""
    projects = claude_dir / "projects"
    if projects.is_dir():
        for path in sorted(projects.rglob("*")):
            if path.is_file():
                yield path
    # Extra record stores measured on a real install (2026-12-02):
    # sessions/ and shell-snapshots/ sit next to projects/, and backups/
    # holds timestamped copies of the main config (file names have no
    # .json suffix, e.g. .claude.json.backup.<ts>), which can embed MCP
    # env values and tokens. None are reached by the scans above.
    yield from _iter_tree(claude_dir / "sessions")
    yield from _iter_tree(claude_dir / "shell-snapshots")
    yield from _iter_tree(claude_dir / "backups")
    # More record stores measured on real installs (2026-12-03, two
    # machines): session-env/ holds per-session environment captures,
    # state/ holds JSON state records (e.g. mcp-discover-verdicts.json),
    # and telemetry/ holds queued event payloads that failed to send
    # (1p_failed_events.*.json) -- session-derived records all three,
    # and none are reached by the scans above either.
    yield from _iter_tree(claude_dir / "session-env")
    yield from _iter_tree(claude_dir / "state")
    yield from _iter_tree(claude_dir / "telemetry")
    if claude_dir.is_dir():
        # Top-level text records (e.g. history.jsonl, settings JSON).
        # Timestamped backups of those same records also sit at the top
        # level on a real install (measured 2026-12-03:
        # settings.json.bak-20261119-0423 next to settings.json); their
        # names end in .bak-<timestamp>, so the suffix check alone never
        # reaches them even though they snapshot the same env/config
        # content as the live files.
        # Stale temp copies are the same blind spot in a sharper form:
        # a real install held .credentials.json.tmp.<hash> (14,678 bytes,
        # weeks old) -- a leftover snapshot of the plaintext credential
        # store itself, named with a trailing hash instead of a plain
        # suffix, so the .bak-only pattern never reached it either.
        backup_name = re.compile(r"\.(jsonl|json|txt|md|log)\.(bak|tmp)($|[-.])")
        for path in sorted(claude_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"} or backup_name.search(path.name):
                yield path


def iter_claude_main_config(home: Path):
    """Yield ~/.claude.json, Claude Code's main config file.

    The live config sits in the home root, outside ~/.claude, so the
    ~/.claude scans never reach it -- even though timestamped backups
    of this same file under ~/.claude/backups are scanned. It holds
    user-scope and per-project mcpServers definitions, whose env
    blocks are a common place for plaintext API keys.
    """
    config = home / ".claude.json"
    if config.is_file():
        yield config


def iter_claude_mcp_log_targets(home: Path):
    """Yield Claude Code MCP logs under ~/.cache/claude-cli-nodejs.

    Measured on two real installs (2026-12-03): Claude Code writes
    per-project MCP server logs to
    ~/.cache/claude-cli-nodejs/<project>/mcp-logs-<server>/<timestamp>.jsonl
    -- 2,821 files on one install, 4,609 on another. They record the
    MCP traffic of live sessions (tool calls and responses), so they
    are session-derived records in the same sense as ~/.claude/projects,
    but the ~/.claude scans never reach the cache tree.
    """
    yield from _iter_tree(home / ".cache" / "claude-cli-nodejs")


def iter_claude_mem_targets(mem_dir: Path):
    """Yield files to scan under ~/.claude-mem (claude-mem plugin).

    claude-mem is a Claude Code memory plugin whose store lives outside
    ~/.claude, so the Claude Code scans never reach it. Measured on a
    real install (2026-12-02): claude-mem.db (SQLite, ~1.1 MB) holds the
    captured session observations, work-view-reviews.db the review
    records, settings.json the plugin config (observer LLM keys can live
    there), logs/ the worker logs, observer-sessions/ and backups/
    further session records, chroma/ the vector store, state/ the
    hook-spool and context-cache records, and work-view/ the generated
    prompt/goal views,
    (chroma.sqlite3 plus its data files).
    """
    if mem_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal)?$")
        for path in sorted(mem_dir.iterdir()):
            if not path.is_file():
                continue
            # SQLite databases (incl. WAL) and top-level text records.
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(mem_dir / "logs")
    yield from _iter_tree(mem_dir / "observer-sessions")
    yield from _iter_tree(mem_dir / "backups")
    yield from _iter_tree(mem_dir / "chroma")
    # More session-derived trees measured on a real install
    # (2026-12-03): state/ holds hook-spool session payloads
    # (session_end-*.json) and context-cache records, and work-view/
    # holds generated views of the owner's own prompts and goals
    # (owner-prompts.md / owner-goals.json). Neither tree was reached
    # by the scans above. corpora/ and run/ held no files on the
    # measured install, so they stay out of scope.
    yield from _iter_tree(mem_dir / "state")
    yield from _iter_tree(mem_dir / "work-view")


def iter_gemini_targets(gemini_dir: Path):
    """Yield files to scan under ~/.gemini."""
    tmp = gemini_dir / "tmp"
    if tmp.is_dir():
        # Session chats live under tmp/<project>/chats/ as JSON records.
        for path in sorted(tmp.rglob("*")):
            if path.is_file():
                yield path
    # history/ sits next to tmp/ on a real install (2026-12-02) and holds
    # per-project history records; it is not part of the tmp/ tree.
    yield from _iter_tree(gemini_dir / "history")
    if gemini_dir.is_dir():
        # Top-level text records (e.g. settings / history files).
        # Backup and temp copies of those same records also sit at the
        # top level on a real install (measured 2026-12-03:
        # state.json.bak and projects.json.<uuid>.tmp next to the live
        # files); their names do not end in a plain text suffix, so the
        # suffix check alone never reaches them even though they
        # snapshot the same settings/state content as the live files.
        backup_name = re.compile(
            r"\.(jsonl|json|txt|md|log)"
            r"(\.(bak|tmp)($|[-.])|\.[A-Za-z0-9_-]+\.tmp$)"
        )
        for path in sorted(gemini_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"} or backup_name.search(path.name):
                yield path


def iter_antigravity_targets(antigravity_dir: Path):
    """Yield files to scan under ~/.gemini/antigravity-cli (Antigravity CLI).

    Measured on a real install (2026-12-02): agy keeps its records in a
    dedicated subtree that the Gemini CLI targets never reach --
    conversations/ holds SQLite conversation databases, log/ the CLI
    logs, brain/ the agent's session artifacts. The top level holds
    small record files of its own, including a plaintext OAuth token
    file (antigravity-oauth-token) whose name carries no suffix a
    suffix-based filter could match, so every top-level regular file
    is in scope, whatever its name.
    """
    yield from _iter_tree(antigravity_dir / "conversations")
    yield from _iter_tree(antigravity_dir / "log")
    yield from _iter_tree(antigravity_dir / "brain")
    if antigravity_dir.is_dir():
        for path in sorted(antigravity_dir.iterdir()):
            if path.is_file():
                yield path


def iter_grok_targets(grok_dir: Path):
    """Yield files to scan under ~/.grok (Grok Build)."""
    yield from _iter_tree(grok_dir / "sessions")
    # Extra record stores measured on a real install (2026-12-02):
    # logs/ holds a unified JSONL log, memtrace/ per-run trace JSONLs.
    yield from _iter_tree(grok_dir / "logs")
    yield from _iter_tree(grok_dir / "memtrace")
    # memory-v2/ is Grok Build's memory store, measured on a real install
    # (2026-12-02): SQLite state under global/ (memory_state.sqlite and
    # index.sqlite, plus WAL sidecars) and per-project subdirs. It holds
    # session-derived memory records, so it is a record store like
    # sessions/ -- and the scans above never reach it.
    yield from _iter_tree(grok_dir / "memory-v2")
    if grok_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal)?$")
        for path in sorted(grok_dir.iterdir()):
            if not path.is_file():
                continue
            # SQLite databases (incl. WAL) and top-level text records.
            # auth.json -- Grok Build's plaintext credential store -- is
            # a top-level JSON file, so the suffix check is what covers
            # it; config.toml can embed env values and tokens as well.
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".toml"}:
                yield path


def iter_cursor_targets(cursor_dir: Path):
    """Yield files to scan under ~/.cursor (Cursor agent).

    Measured on a real install (2026-12-02): the agent keeps per-project
    records under projects/<slug>/ -- agent-transcripts/ holds JSONL
    transcripts, mcp-auth.json holds per-project MCP credentials, and
    worker.log the worker logs. chats/ holds chat records of its own.
    The top level holds JSON state/config files (agent-cli-state.json,
    cli-config.json, statsig-cache.json) that can embed tokens.
    plugins/ and skills-cursor/ hold extension/skill code, not session
    records, so they stay out of scope.
    """
    yield from _iter_tree(cursor_dir / "projects")
    yield from _iter_tree(cursor_dir / "chats")
    if cursor_dir.is_dir():
        # Top-level text records (state / config JSON).
        for path in sorted(cursor_dir.iterdir()):
            if path.is_file() and path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_cursor_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/cursor (Cursor agent CLI).

    Measured on a real install (2026-12-02): the CLI keeps its login in
    ~/.config/cursor/auth.json -- plaintext accessToken / refreshToken --
    which the ~/.cursor scans never reach. The CLI's other home,
    ~/.local/share/cursor-agent, holds only versioned program code
    (JS bundles), so it stays out of scope like plugins/.
    """
    if config_dir.is_dir():
        # Top-level text records (auth.json is the known resident).
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_cursor_app_targets(global_storage_dir: Path):
    """Yield the Cursor IDE global state database holding its chats.

    The Cursor desktop IDE (a VS Code fork) does not keep its
    composer / agent chat history in files under ~/.cursor -- that
    home belongs to the agent CLI. The IDE stores every
    conversation in the ``cursorDiskKV`` table of
    ``User/globalStorage/state.vscdb`` under its own ``Cursor``
    user-data root (Linux ~/.config/Cursor, macOS
    ~/Library/Application Support/Cursor, Windows
    %APPDATA%/Cursor): ``composerData:<id>`` rows carry the
    session headers and ``bubbleId:<id>:<bubble>`` rows the
    individual messages (layout verified 2026-12-09 against the
    Cursor forum's chat-recovery write-ups and independent
    state.vscdb readers). A secret pasted into a Cursor chat
    therefore sits in that SQLite database (and its -wal sidecar),
    which no existing target reaches: the cursor target scans only
    ~/.cursor and the CLI's ~/.config/cursor, and the cody / void
    targets check other editors' roots beside it. No local Cursor
    IDE install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if global_storage_dir.is_dir():
        for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
            path = global_storage_dir / name
            if path.is_file():
                yield path


def iter_opencode_targets(data_dir: Path):
    """Yield files to scan under ~/.local/share/opencode (OpenCode).

    OpenCode keeps its application data outside every existing target:
    the data directory (XDG_DATA_HOME/opencode, default
    ~/.local/share/opencode) holds auth.json -- the plaintext provider
    credential store (API keys and OAuth tokens added with /connect) --
    opencode.db, the SQLite database that holds projects, sessions and
    messages (and, in OpenCode 2, the credentials themselves), log/
    with the application logs, and the v1 session stores under
    storage/ and project/. Layout per the official OpenCode docs
    (providers / troubleshooting pages, verified 2026-12-08); no local
    install existed on the measured machines, so the fixture layout
    follows the docs rather than a live install. snapshot/ holds git
    snapshots of project code, not session records, so it stays out of
    scope like Cursor's plugins/.
    """
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            # SQLite databases (incl. WAL/SHM sidecars) and top-level
            # text records. auth.json -- the plaintext credential
            # store -- is a top-level JSON file, so the suffix check
            # is what covers it.
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(data_dir / "log")
    yield from _iter_tree(data_dir / "storage")
    yield from _iter_tree(data_dir / "project")


def iter_opencode_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/opencode (OpenCode config).

    The global config (opencode.json / opencode.jsonc) lives under
    ~/.config/opencode, outside the data directory, and a provider
    entry in it can carry its own apiKey; service.json holds the
    variables handed to the background service in plaintext JSON.
    Neither is reached by the data-directory scans.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".json", ".jsonc", ".txt", ".md", ".log"}:
                yield path


def iter_kilo_targets(data_dir: Path):
    """Yield files to scan under ~/.local/share/kilo (Kilo Code).

    Kilo Code (the Kilo CLI, an OpenCode fork) keeps its application
    data in the XDG data directory (default ~/.local/share/kilo),
    outside the OpenCode target: auth.json -- the plaintext provider
    credential store written by /connect (0600 permissions, but still
    plaintext) -- kilo.db, the SQLite database that holds projects,
    sessions and messages, log/ with the application logs, and the
    session stores under storage/. Layout per the official Kilo blog
    and documentation (blog.kilo.ai / docs, verified 2026-12-08); no
    local install existed on the measured machines, so the fixture
    layout follows the docs rather than a live install. worktree/
    holds agent worktrees of project code, not session records, so
    it stays out of scope like OpenCode's snapshot/.
    """
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(data_dir / "log")
    yield from _iter_tree(data_dir / "storage")


def iter_kilo_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/kilo (Kilo Code config).

    The global config (kilo.json / kilo.jsonc, plus the legacy
    opencode.json name Kilo still reads in this directory) lives
    under ~/.config/kilo, outside the data directory, and its
    provider / MCP entries can carry plaintext API keys; tui.json
    sits beside it. Neither is reached by the data-directory scans.
    The agent / skills / command definition trees that can also live
    under the config directory stay out of scope.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".json", ".jsonc", ".txt", ".md", ".log"}:
                yield path

def iter_augment_targets(augment_dir: Path):
    """Yield files to scan under ~/.augment (Augment Code / Auggie CLI).

    Auggie (Augment Code's terminal agent) keeps its per-user state
    in ~/.augment, the default config and cache directory (the
    --augment-cache-dir flag relocates it), a directory none of the
    existing targets reach. At the top level sit settings.json, the
    user settings file whose mcpServers entries can carry plaintext
    secrets in env blocks and remote-server headers, session.json,
    the authentication session store written by `auggie login` (it
    holds the access token and tenant URL, per the official SDK
    documentation), and keybindings.json. Saved conversation
    sessions (session files, exportable as .jsonl) and the per-session
    task-manager state are also stored under ~/.augment, but the
    documentation does not fix their subdirectory names, so every
    immediate subtree is scanned except the definition trees --
    rules/, commands/ and skills/ hold agent definitions, not session
    records. Layout follows the official Augment documentation
    (docs.augmentcode.com CLI settings / SDK quickstart / task
    manager pages, verified 2026-12-08); no local install existed on
    the measured machines, so the fixture layout is
    documentation-based.
    """
    if augment_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(augment_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".jsonc", ".txt", ".md", ".log", ".toml", ".yaml", ".yml"}:
                yield path
        for path in sorted(augment_dir.iterdir()):
            if path.is_dir() and path.name not in {"rules", "commands", "skills"}:
                yield from _iter_tree(path)


def iter_openinterpreter_targets(oi_dir: Path):
    """Yield files to scan under ~/.openinterpreter (Open Interpreter).

    The current Open Interpreter is a Rust fork of Muse and
    keeps the same layout in its own home, ~/.openinterpreter --
    a directory none of the existing targets reach (the Codex target
    scans only ~/.codex). Inside sit the session rollouts under
    sessions/ and archived_sessions/, the log/ store, shell_snapshots/
    and cache/, plus top-level records including auth.json, the
    plaintext credential store used when file storage is chosen, and
    config.toml, whose provider and mcp_servers entries can carry
    inline tokens. Layout follows the official Open Interpreter
    configuration documentation (openinterpreter.com, verified
    2026-12-08); no local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    yield from _iter_tree(oi_dir / "sessions")
    yield from _iter_tree(oi_dir / "archived_sessions")
    yield from _iter_tree(oi_dir / "log")
    yield from _iter_tree(oi_dir / "shell_snapshots")
    yield from _iter_tree(oi_dir / "cache")
    if oi_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(oi_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".toml"}:
                yield path


def iter_openinterpreter_legacy_targets(config_dir: Path):
    """Yield files to scan under ~/.config/open-interpreter.

    The legacy Python Open Interpreter (0.x) kept its profiles --
    YAML or Python files whose llm section can carry an inline
    api_key -- under ~/.config/open-interpreter/profiles/, and its
    saved conversations under ~/.config/open-interpreter/
    conversations/. Installs of the Python tool leave these behind
    even after the current Rust tool is adopted, and no existing
    target reaches this directory. Layout follows the legacy
    profile documentation (verified 2026-12-08); the fixture layout
    is documentation-based.
    """
    yield from _iter_tree(config_dir / "profiles")
    yield from _iter_tree(config_dir / "conversations")
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".toml", ".yaml", ".yml"}:
                yield path


def iter_continue_targets(continue_dir: Path):
    """Yield files to scan under ~/.continue (Continue).

    Continue (the VS Code / JetBrains / CLI coding assistant) keeps
    all of its per-user state in ~/.continue, a directory none of the
    existing targets reach. The global config (config.yaml, and the
    legacy config.json) stores model entries with plaintext apiKey
    values, and ~/.continue/.env holds the secrets referenced from
    configs. Session records live under sessions/ (one JSON file per
    session) and telemetry/event records under dev_data/ (JSONL event
    files plus a SQLite database). Layout per the official Continue
    documentation (configuration / paths, verified 2026-12-08); no
    local install existed on the measured machines, so the fixture
    layout follows the docs rather than a live install. The index/
    tree holds codebase indexes (code, not session records), so it
    stays out of scope like Cursor's plugins/.
    """
    if continue_dir.is_dir():
        for path in sorted(continue_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".yaml", ".yml", ".json", ".jsonc", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(continue_dir / "sessions")
    yield from _iter_tree(continue_dir / "dev_data")


def iter_wandb_targets(home: Path):
    """Yield the .netrc file Weights & Biases writes its key into.

    `wandb login` stores the W&B API key in plaintext in
    ~/.netrc (an entry for the W&B host with the key as the
    password) -- the wandb/wandb source (wandb/sdk/lib/wbauth/
    wbnetrc.py, wandb/sdk/wandb_login.py) and the PyPI page both
    state the key is stored in ~/.netrc, verified 2026-12-09.
    The wandb_v1_ API-key pattern already exists, but no target
    reaches the loose home-root .netrc file, so the key sitting
    there was never scanned. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    netrc_file = home / ".netrc"
    if netrc_file.is_file():
        yield netrc_file


def iter_netrc_targets(home: Path):
    """Yield the user's classic plaintext netrc file."""
    netrc_file = home / ".netrc"
    if netrc_file.is_file():
        yield netrc_file


def iter_supabase_targets(home: Path):
    """Yield Supabase CLI's plaintext access-token file under ~/.supabase.

    After `supabase login`, the personal access token is stored
    in the OS keyring; when native credentials storage is
    unavailable it is written to a plain text file at
    ~/.supabase/access-token, per Supabase's own CLI reference
    (verified 2026-12-09). The supabase_access_token pattern
    (sbp_...) already exists, but no target reached the
    ~/.supabase directory, so the file is yielded directly.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    token_file = home / ".supabase" / "access-token"
    if token_file.is_file():
        yield token_file


def iter_netlify_targets(home: Path):
    """Yield Netlify CLI's global config files holding the login token.

    `netlify login` stores the account-level access token in a
    global config.json, per Netlify's own CLI get-started docs
    (verified 2026-12-09): ~/.config/netlify/config.json on
    Linux, ~/Library/Preferences/netlify/config.json on macOS and
    %APPDATA%\\netlify\\Config\\config.json on Windows; older
    installs used ~/.netlify/config.json, which is also yielded
    when present. Recent CLI versions move the token to the OS
    keychain, but leftover plaintext copies in these files remain
    a working credential (and the legacy-storage fallback writes
    them again). The netlify_access_token pattern (nfp_...)
    already exists, but no target reached any of these locations.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    for config_file in (
        home / ".config" / "netlify" / "config.json",
        home / "Library" / "Preferences" / "netlify" / "config.json",
        home / "AppData" / "Roaming" / "netlify" / "Config" / "config.json",
        home / ".netlify" / "config.json",
    ):
        if config_file.is_file():
            yield config_file


def iter_wrangler_targets(home: Path):
    """Yield Wrangler's user auth config files holding OAuth tokens.

    `wrangler login` writes its OAuth credentials (oauth_token /
    refresh_token fields of the UserAuthConfig record) to a
    plaintext TOML user auth config file -- typically
    ~/.config/.wrangler/config/default.toml on Linux/macOS,
    with the legacy home-dir layout at
    ~/.wrangler/config/default.toml (cloudflare/workers-sdk
    packages/workers-auth: config-file/auth.ts defines the
    oauth_token / refresh_token fields, and its CHANGELOG entry
    for the 0600-permissions tightening names the
    ~/.config/.wrangler/config/default.toml location; verified
    2026-12-09). Newer Wrangler versions may keep the token in
    an encrypted store instead, but leftover plaintext copies
    in these files remain a working credential. No existing
    target reached either location. No local install existed
    on the measured machines, so the fixture layout is
    documentation-based.
    """
    for config_file in (
        home / ".config" / ".wrangler" / "config" / "default.toml",
        home / ".wrangler" / "config" / "default.toml",
    ):
        if config_file.is_file():
            yield config_file


def iter_vercel_targets(home: Path):
    """Yield Vercel CLI auth files holding the account access token.

    The Vercel CLI stores its login token in a plaintext JSON
    auth file named auth.json (its AuthConfig record's token
    field) inside the platform data directory for
    com.vercel.cli -- ~/.local/share/com.vercel.cli/auth.json
    on Linux and ~/Library/Application Support/com.vercel.cli/
    auth.json on macOS, with the legacy layout at ~/.now/
    auth.json (vercel/vercel packages/cli-config/src/paths.ts:
    getDataPath() resolves the com.vercel.cli data directory
    via xdg-app-paths, getGlobalPathConfig() lists ~/.now as
    the legacy config location, and getAuthConfigFilePath()
    names the file auth.json; verified 2026-12-09 via gh api).
    No existing target reached any of these locations. No
    local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    for auth_file in (
        home / ".local" / "share" / "com.vercel.cli" / "auth.json",
        home / "Library" / "Application Support" / "com.vercel.cli" / "auth.json",
        home / ".now" / "auth.json",
    ):
        if auth_file.is_file():
            yield auth_file


def iter_railway_targets(home: Path):
    """Yield Railway CLI config files holding the login tokens.

    The Railway CLI stores its browser-login session in a
    plaintext JSON config under ~/.railway: config.json for
    production, with config-staging.json and config-dev.json
    for the other environments (railwayapp/cli src/config.rs:
    get_root_config_file_path() joins the home directory with
    .railway/config.json / config-staging.json /
    config-dev.json by environment, and the RailwayConfig
    record's user section carries the accessToken /
    refreshToken fields; verified 2026-12-09 via gh api).
    No existing target reached the ~/.railway directory.
    No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    for config_file in (
        home / ".railway" / "config.json",
        home / ".railway" / "config-staging.json",
        home / ".railway" / "config-dev.json",
    ):
        if config_file.is_file():
            yield config_file


def iter_kafkactl_targets(home: Path):
    """Yield the documented per-user kafkactl configuration files."""
    paths = [
        home / ".config" / "kafkactl" / "config.yml",
        home / ".kafkactl" / "config.yml",
        home / "AppData" / "Roaming" / "kafkactl" / "config.yml",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        appdata_path = Path(appdata)
        if appdata_path.is_absolute() and (
            home == Path.home() or home in appdata_path.parents
        ):
            paths.append(appdata_path / "kafkactl" / "config.yml")
    for path in dict.fromkeys(paths):
        if path.is_file():
            yield path


def iter_flyctl_targets(home: Path):
    """Yield flyctl's config file holding the access token.

    flyctl (Fly.io's CLI) stores its login access token in a
    plaintext YAML config at ~/.fly/config.yml under the
    access_token key (superfly/flyctl: flyctl/flyctl.go
    returns path.Join(configDir, "config.yml") for the config
    file, internal/config/file.go ReadAccessToken /
    SetAccessToken read and write the access_token field, and
    internal/config/config.go names ConfigAPIToken =
    "access_token"; verified 2026-12-09 via gh api). No
    existing target reached the ~/.fly directory. The
    flyio_token pattern already exists. No local install
    existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    config_file = home / ".fly" / "config.yml"
    if config_file.is_file():
        yield config_file


def iter_neon_targets(home: Path):
    """Yield Neon CLI's credentials files holding login credentials.

    The Neon CLI (neon / neonctl) saves the credentials granted
    by `neon login` (legacy alias `neonctl auth`) to a plaintext
    JSON file named credentials.json: current documentation
    names ~/.config/neon/credentials.json, and the legacy
    neonctl layout is ~/.config/neonctl/credentials.json
    (Neon docs, CLI auth / login pages; verified 2026-12-09).
    A --keyring login keeps the credential in the OS keyring
    instead, but the default file copy remains a working
    credential. No existing target reached either directory.
    The neon_api_key pattern already exists. No local install
    existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    for config_dir in (".config/neon", ".config/neonctl"):
        cred_file = home / config_dir / "credentials.json"
        if cred_file.is_file():
            yield cred_file


def iter_hcloud_targets(home: Path):
    """Yield the hcloud CLI config file holding context API tokens.

    The Hetzner Cloud CLI (hcloud) stores its configuration in a
    plaintext TOML file: ~/.config/hcloud/cli.toml by default
    (Windows: %APPDATA%\\hcloud\\cli.toml). Every context in
    that file always stores its API token in plaintext (hcloud
    configuration reference, hetznercloud/cli docs; verified
    2026-12-09). No existing target reached ~/.config/hcloud.
    The token has no prefix of its own, so it is caught by the
    generic_assignment pattern on the `token = "..."` line.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    config_file = home / ".config" / "hcloud" / "cli.toml"
    if config_file.is_file():
        yield config_file


def iter_linode_targets(home: Path):
    """Yield the Linode CLI config file holding the user's API token.

    The Linode CLI (linode-cli) stores its configuration in a
    plaintext INI file at ~/.config/linode-cli by default (the
    path can be overridden with the LINODE_CLI_CONFIG environment
    variable; linode-cli wiki "Configuration", verified
    2026-12-09). The `linode-cli configure` flow saves the user's
    API token into that file in plaintext. No existing target
    reached ~/.config/linode-cli. The token has no prefix of its
    own, so it is caught by the generic_assignment pattern on
    the `token = "..."` line (and by the linode-specific rule
    when the value is a 64-char lowercase hex token behind a
    linode identifier). No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    config_file = home / ".config" / "linode-cli"
    if config_file.is_file():
        yield config_file


def iter_vultr_targets(home: Path):
    """Yield the Vultr CLI config file holding the user's API key.

    The Vultr CLI (vultr-cli) reads its API key from a plaintext
    YAML config file at ~/.vultr-cli.yaml by default (the
    --config flag default is $HOME/.vultr-cli.yaml; vultr-cli
    README / pkg.go.dev, verified 2026-12-09). The file's only
    field is `api-key`, stored in plaintext. No existing target
    reached ~/.vultr-cli.yaml. The key has no prefix of its own,
    so it is caught by the generic_assignment pattern on the
    `api-key:` line. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    config_file = home / ".vultr-cli.yaml"
    if config_file.is_file():
        yield config_file


def iter_ionosctl_targets(home: Path):
    """Yield the IONOS Cloud CLI (ionosctl) config files.

    Per the ionosctl documentation (pkg.go.dev
    github.com/ionos-cloud/ionosctl, verified
    2026-12-16), `ionosctl login` stores the
    credentials it should reuse in plaintext in a
    config file under the per-user ionosctl
    directory: config.json in the v6 layout and
    config.yaml in the current layout, at
    ~/.config/ionosctl/ on Linux (the
    $XDG_CONFIG_HOME default),
    ~/Library/Application Support/ionosctl/ on
    macOS and %APPDATA%/ionosctl/ on Windows. The
    JSON file carries username / password / token
    fields and the YAML profiles carry
    credentials.password / credentials.token
    entries, all in plaintext. No existing target
    reached those locations. A pre-implementation
    probe confirmed the existing
    generic_assignment pattern is the one that
    fires on the password and token lines at
    these paths, and that ordinary lines (the
    username and the API URL) do not fire. The
    IONOS_CONFIG_FILE / --config overrides are
    out of scope. No local ionosctl config
    existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    for base in (
        home / ".config" / "ionosctl",
        home / "Library" / "Application Support" / "ionosctl",
        home / "AppData" / "Roaming" / "ionosctl",
    ):
        for name in ("config.json", "config.yaml"):
            candidate = base / name
            if candidate.is_file():
                yield candidate


def iter_stackit_targets(home: Path):
    """Yield the STACKIT credentials file.

    Per the STACKIT SDK documentation
    (github.com/stackitcloud/stackit-sdk-go, verified
    2026-12-16), the SDK and CLI read service-account
    credentials from a plaintext JSON credentials file
    at ~/.stackit/credentials.json (the
    STACKIT_CREDENTIALS_PATH override is out of
    scope). The file's keys are environment-variable
    names; the token flow stores a long-lived
    STACKIT_SERVICE_ACCOUNT_TOKEN there in plaintext.
    No existing target reached ~/.stackit/. A
    pre-implementation probe confirmed the existing
    generic_assignment pattern fires on the token
    entry and not on the service-account email entry.
    No local STACKIT credentials file existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".stackit" / "credentials.json"
    if candidate.is_file():
        yield candidate


def iter_aliyun_targets(home: Path):
    """Yield the Alibaba Cloud CLI config file holding AccessKey secrets.

    The Alibaba Cloud CLI (aliyun) stores the credentials saved
    by `aliyun configure` in a plaintext JSON config file at
    ~/.aliyun/config.json (verified 2026-12-09; the profiles in
    that file carry `access_key_id` / `access_key_secret` in
    plaintext). No existing target reached ~/.aliyun/config.json.
    The secret has no prefix of its own, so it is caught by the
    generic_assignment pattern on the `access_key_secret` line.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    config_file = home / ".aliyun" / "config.json"
    if config_file.is_file():
        yield config_file


def iter_yc_targets(home: Path):
    """Yield the Yandex Cloud CLI config file holding profile tokens.

    The Yandex Cloud CLI (yc) stores its profiles in a plaintext
    YAML config file at ~/.config/yandex-cloud/config.yaml
    (verified 2026-12-10; the official CLI configuration docs
    name `token` as the profile parameter used for
    authentication, and the profile values are saved into that
    file). No existing target reached
    ~/.config/yandex-cloud/config.yaml. The token has no prefix
    of its own, so it is caught by the generic_assignment
    pattern on the `token:` line. No local install existed on
    the measured machines, so the fixture layout is
    documentation-based.
    """
    config_file = home / ".config" / "yandex-cloud" / "config.yaml"
    if config_file.is_file():
        yield config_file


def iter_kubeconfig_targets(home: Path):
    """Yield the default kubeconfig file holding cluster credentials.

    kubectl reads its default kubeconfig from ~/.kube/config
    (Kubernetes documentation on organizing cluster access,
    verified 2026-12-10). A kubeconfig's `users:` entries hold
    the credentials used to authenticate to clusters in
    plaintext YAML: a bearer `token:` or a basic-auth
    `password:` sits directly in the file (alongside
    client-certificate-data / client-key-data). No existing
    target reached ~/.kube/config. The token has no prefix of
    its own, so it is caught by the generic_assignment pattern
    on the `token:` line. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    config_file = home / ".kube" / "config"
    if config_file.is_file():
        yield config_file


def iter_upctl_targets(home: Path):
    """Yield UpCloud CLI's config file under ~/.config.

    upctl (the UpCloud CLI) reads its credentials from a
    plaintext YAML config file at $HOME/.config/upctl.yaml
    (UpCloud's own getting-started guide for the CLI and the
    upcloud-cli README, verified 2026-12-10): the file holds
    `username:` / `password:` for a subaccount, or a `token:`
    in the newer token form, all in plaintext. No existing
    target reached ~/.config/upctl.yaml. The password has no
    prefix of its own, so it is caught by the
    generic_assignment pattern on the `password:` line. No
    local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    config_file = home / ".config" / "upctl.yaml"
    if config_file.is_file():
        yield config_file


def iter_exoscale_targets(home: Path):
    """Yield Exoscale CLI's config file under ~/.config/exoscale.

    exo (the Exoscale CLI) saves its configuration to
    exoscale.toml under $HOME/.config/exoscale/ on Linux
    (the exoscale/cli README's Configuration section,
    verified 2026-12-10): each [[accounts]] entry holds
    `key = "API_KEY"` and `secret = "API_SECRET"` in
    plaintext. No existing target reached
    ~/.config/exoscale/exoscale.toml. The secret is caught
    by the generic_assignment pattern on the `secret =`
    line. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    config_file = home / ".config" / "exoscale" / "exoscale.toml"
    if config_file.is_file():
        yield config_file


def iter_scaleway_targets(home: Path):
    """Yield Scaleway CLI's config file under ~/.config/scw.

    The Scaleway configuration file is a config.yaml file
    shared between the Scaleway CLI (scw) and the other
    Scaleway developer tools, at $HOME/.config/scw/config.yaml
    by default (the Scaleway SDK configuration-file
    documentation, verified 2026-12-10): it holds the
    access_key / secret_key pair in plaintext, at the top
    level and under named profiles:. No existing target
    reached ~/.config/scw/config.yaml. The secret is caught
    by the generic_assignment pattern on the `secret_key:`
    line. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    config_file = home / ".config" / "scw" / "config.yaml"
    if config_file.is_file():
        yield config_file


def iter_aws_targets(home: Path):
    """Yield AWS CLI credential stores under ~/.aws.

    The AWS CLI keeps its long-lived credentials in
    ~/.aws/credentials (an INI file whose profiles hold
    aws_access_key_id / aws_secret_access_key pairs in
    plaintext) and its SSO / CLI token caches as JSON files
    under ~/.aws/sso/cache and ~/.aws/cli/cache (AWS CLI
    documentation on configuration files and SSO token
    providers, verified 2026-12-10). No existing target
    reached these files (only the ~/.aws/amazonq subtree
    was scanned). The access key ID is caught by the
    aws_access_key_id pattern; the secret access key is
    caught by generic_assignment, whose suffix rule now
    also accepts _access_key after the secret component.
    No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    aws_dir = home / ".aws"
    for name in ("credentials", "config"):
        f = aws_dir / name
        if f.is_file():
            yield f
    for sub in ("sso/cache", "cli/cache"):
        d = aws_dir / sub
        if d.is_dir():
            for f in sorted(d.glob("*.json")):
                if f.is_file():
                    yield f


def iter_tccli_targets(home: Path):
    """Yield Tencent Cloud CLI (tccli) credential files under ~/.tccli.

    After `tccli configure`, each profile's key pair is saved
    in plaintext JSON in $HOME/.tccli/<profile>.credential
    (the default profile is default.credential; the sibling
    <profile>.configure files hold only region / output
    settings), per Tencent Cloud's TCCLI configuration-file
    documentation (verified 2026-12-10). The credential file
    holds `secretId` / `secretKey`. No existing target reached
    ~/.tccli. The SecretId is caught by the existing
    tencent_secret_id pattern (AKID plus 32 alphanumeric
    characters). No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    tccli_dir = home / ".tccli"
    if tccli_dir.is_dir():
        yield from sorted(tccli_dir.glob("*.credential"))


def iter_azure_targets(home: Path):
    """Yield Azure CLI (az) token-cache files under ~/.azure.

    Azure CLI keeps its local state in ~/.azure (overridable
    via AZURE_CONFIG_DIR). Since 2.30.0 it uses MSAL: the MSAL
    token cache (msal_token_cache.json) and the service
    principal entries (service_principal_entries.json) are
    saved as plaintext files on Linux and macOS, per
    Microsoft Learn's MSAL-based Azure CLI documentation
    (verified 2026-12-10). Pre-2.30 versions saved ADAL tokens
    to the legacy accessTokens.json in the same directory.
    The cached access tokens are JWTs, caught by the existing
    jwt pattern. No existing target reached ~/.azure. No
    local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    azure_dir = home / ".azure"
    if azure_dir.is_dir():
        for name in (
            "msal_token_cache.json",
            "service_principal_entries.json",
            "accessTokens.json",
        ):
            candidate = azure_dir / name
            if candidate.is_file():
                yield candidate


def iter_gcloud_targets(home: Path):
    """Yield gcloud credential stores under ~/.config/gcloud.

    The Google Cloud CLI keeps its configuration in
    ~/.config/gcloud on Linux/macOS (overridable via
    CLOUDSDK_CONFIG; %APPDATA%\\gcloud on Windows), per Google
    Cloud documentation on gcloud CLI properties / credential
    storage (verified 2026-12-10). `gcloud auth login` stores
    refresh tokens in the SQLite credentials.db and cached
    access tokens in access_tokens.db in that directory, and
    `gcloud auth application-default login` writes the
    plaintext application_default_credentials.json there (an
    authorized-user ADC holds client_id / client_secret /
    refresh_token; a service-account ADC holds a PEM private
    key). Per-account legacy credentials sit under
    legacy_credentials/<account>/ as JSON files. No existing
    target reached ~/.config/gcloud. The ADC client_secret is
    caught by the google_oauth_client_secret pattern and a
    service-account private key by private_key_block. No local
    gcloud install existed on kohaku-01, so the fixture layout
    is documentation-based (this VM does hold a real ADC file
    at the same path).
    """
    gcloud_dir = home / ".config" / "gcloud"
    if gcloud_dir.is_dir():
        for name in (
            "application_default_credentials.json",
            "credentials.db",
            "access_tokens.db",
        ):
            candidate = gcloud_dir / name
            if candidate.is_file():
                yield candidate
        legacy_dir = gcloud_dir / "legacy_credentials"
        if legacy_dir.is_dir():
            for f in sorted(legacy_dir.rglob("*.json")):
                if f.is_file():
                    yield f


def iter_oci_targets(home: Path):
    """Yield OCI CLI credential stores under ~/.oci.

    The Oracle Cloud Infrastructure CLI keeps its configuration
    in ~/.oci/config (INI profiles with user / fingerprint /
    tenancy / region and a key_file entry), and the API signing
    private key the config points at defaults to
    ~/.oci/oci_api_key.pem in PEM format, per Oracle's OCI CLI
    configuration documentation (verified 2026-12-10). That
    private key is the credential itself: anyone holding it plus
    the config values can sign API requests as the user. No
    existing target reached ~/.oci. The private key is caught
    by the private_key_block pattern; the companion public key
    file (oci_api_key_public.pem) holds no secret and is
    excluded. No local oci install existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    oci_dir = home / ".oci"
    if oci_dir.is_dir():
        config_file = oci_dir / "config"
        if config_file.is_file():
            yield config_file
        for f in sorted(oci_dir.glob("*.pem")):
            if f.is_file() and not f.name.endswith("_public.pem"):
                yield f


def iter_vault_targets(home: Path):
    """Yield the Vault CLI's token file, which lives in the home root.

    The Vault CLI's default token helper stores the token from
    `vault login` in plaintext in ~/.vault-token (the file
    holds the raw token and nothing else), per HashiCorp's own
    token helper documentation (developer.hashicorp.com/vault
    token-helper docs and the HashiCorp blog post on building a
    token helper, verified 2026-12-10). That token is the
    credential itself: anyone holding it can call the Vault API
    as the user until it expires or is revoked. No existing
    target reaches a loose home-root ~/.vault-token file -- the
    same blind spot ~/.comet.config and ~/.modal.toml had --
    so the file is yielded directly. The token is caught by
    the existing hashicorp_vault_token pattern (hvs. / hvb.
    prefix). No local vault install existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    token_file = home / ".vault-token"
    if token_file.is_file():
        yield token_file


def iter_openstack_targets(home: Path):
    """Yield the OpenStack CLI's clouds.yaml under ~/.config/openstack.

    The unified OpenStack CLI (and every os-client-config
    application) reads cloud definitions from a clouds.yaml
    file, looked up in ~/.config/openstack on Linux, per the
    OpenStackClient / openstacksdk configuration
    documentation (docs.openstack.org, verified 2026-12-10).
    Each entry's auth: section holds the Keystone password
    in plaintext (`password:` under `auth:`) whenever
    password auth is used. No existing target reached
    ~/.config/openstack/clouds.yaml. The password has no
    prefix of its own, so it is caught by the
    generic_assignment pattern on the `password:` line. No
    local openstack install existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    config_file = home / ".config" / "openstack" / "clouds.yaml"
    if config_file.is_file():
        yield config_file


def iter_opennebula_targets(home: Path):
    """Yield the OpenNebula CLI's plaintext auth file."""
    auth_file = home / ".one" / "one_auth"
    if auth_file.is_file():
        yield auth_file


def iter_npm_targets(home: Path):
    """Yield the per-user npm config file ~/.npmrc.

    npm's own npmrc documentation (docs.npmjs.com, verified
    2026-12-10) names ~/.npmrc as the per-user config file,
    and states that the registry-scoped _authToken setting
    stored there is the authentication token, written in
    plaintext as a line such as
    //registry.npmjs.org/:_authToken=<token>. The npm_token
    pattern (npm_ plus 36 characters) already exists, but
    no target reached the loose home-root .npmrc file, so
    a token left there was never scanned. No local npm
    install existed on kohaku-01 (no ~/.npmrc present), so
    the fixture layout is documentation-based.
    """
    config_file = home / ".npmrc"
    if config_file.is_file():
        yield config_file


def iter_pnpm_targets(home: Path):
    """Yield pnpm's per-user auth and config files.

    Per pnpm's own authentication-settings and config
    documentation (verified 2026-12-14), pnpm keeps
    registry credentials in plaintext in its per-user
    config directory -- ~/.config/pnpm on Linux,
    ~/Library/Preferences/pnpm on macOS and
    ~/AppData/Local/pnpm/config on Windows: `pnpm login`
    and `pnpm config set` write the registry-scoped
    _authToken lines to auth.ini there, the global
    config.yaml in the same directory holds the tokens
    under its _auth setting (authToken fields), and the
    legacy global rc file in the same directory uses the
    same _authToken line format. The npm_token pattern
    already exists and a pre-implementation probe
    confirmed it (plus generic_assignment) fires on all
    three file shapes, but no target reached any of
    these locations (~/.npmrc, which the npm target
    covers, is only pnpm's fallback). Only the
    documented default locations are scanned; a
    PNPM_CONFIG_HOME / XDG_CONFIG_HOME override and
    project-local files are out of scope. No local pnpm
    install existed on kohaku-01 (no ~/.config/pnpm), so
    the fixture layout is documentation-based.
    """
    for config_dir in (
        home / ".config" / "pnpm",
        home / "Library" / "Preferences" / "pnpm",
        home / "AppData" / "Local" / "pnpm" / "config",
    ):
        for name in ("auth.ini", "config.yaml", "rc"):
            candidate = config_dir / name
            if candidate.is_file():
                yield candidate


def iter_leiningen_targets(home: Path):
    """Yield Leiningen's per-user credential files.

    Per Leiningen's Deploying Libraries guide (verified
    2026-12-14), Leiningen keeps private-repository
    credentials in plaintext under ~/.lein: the :auth
    profile in ~/.lein/profiles.clj holds :repository-auth
    :username / :password pairs, and ~/.lein/credentials.clj
    is the plaintext credentials map that the guide tells
    the user to encrypt into credentials.clj.gpg and then
    delete (the encrypted .gpg file itself is out of
    scope). No existing target reached either file. Only
    the documented home-level files are scanned; the
    LEIN_HOME override and ~/.lein/profiles.d/ profile
    fragments are out of scope. No local Leiningen install
    existed on kohaku-01 (no ~/.lein), so the fixture
    layout is documentation-based.
    """
    lein_dir = home / ".lein"
    for name in ("profiles.clj", "credentials.clj"):
        candidate = lein_dir / name
        if candidate.is_file():
            yield candidate


def iter_lein_repl_history_targets(home: Path):
    """Yield the Leiningen REPL history file.

    Per Leiningen's own source (src/leiningen/repl.clj,
    verified 2026-12-16), the REPL options set
    :history-file to <project-root>/.lein-repl-history
    when the REPL runs inside a project, and to
    repl-history inside the Leiningen home
    (~/.lein/repl-history) when there is no project
    root. Lines typed at the prompt are stored exactly
    as entered, so a definition typed in a session such
    as (def db-password "...") -- the shape of an ad-hoc
    database credential kept in a REPL var while
    exploring -- or a connection-string literal leaves
    that secret in plaintext in the history file. No
    existing target reached ~/.lein/repl-history (the
    leiningen target covers profiles.clj and
    credentials.clj only). A pre-implementation probe
    confirmed the existing database_connection_url and
    fetchmail_password patterns are the ones that fire
    on such lines at this path, and that ordinary
    expressions do not fire. Only the home-level
    history path is scanned (the project-local
    .lein-repl-history lives outside the home scan, and
    a :repl-options :history-file override in
    project.clj / profiles.clj is out of scope). No
    local ~/.lein/repl-history existed on kohaku-01, so
    the fixture layout is source-based.
    """
    candidate = home / ".lein" / "repl-history"
    if candidate.is_file():
        yield candidate


def iter_scilab_history_targets(home: Path):
    """Yield the Scilab command history files.

    Per the scilab(1) man page (FILES section,
    verified 2026-12-16), the history of commands
    is stored in the file .history.scilab inside
    SCIHOME, and SCIHOME -- the directory holding
    the preferences and history files of a Scilab
    session, per Scilab's own documentation of the
    SCIHOME variable -- is ~/.Scilab/<Scilab_version>
    on Unix (the version component varies, so every
    subdirectory of ~/.Scilab is considered).
    Commands sent to the console are recorded
    verbatim by the history manager, so a statement
    typed at the prompt such as
    conn = "postgres://user:password@host/db" or
    api_key = "..." leaves that credential in
    plaintext in the history file. No existing
    target reached ~/.Scilab. A pre-implementation
    probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at this path, and that ordinary statements do
    not fire. Only the documented default location
    is scanned (a sethistoryfile override is out of
    scope). No local ~/.Scilab existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    scihome_root = home / ".Scilab"
    if scihome_root.is_dir():
        for version_dir in sorted(scihome_root.iterdir()):
            if version_dir.is_dir():
                candidate = version_dir / ".history.scilab"
                if candidate.is_file():
                    yield candidate


def iter_gremlin_history_targets(home: Path):
    """Yield the Apache TinkerPop Gremlin Console history file.

    Per the apache/tinkerpop source
    (gremlin-console/src/main/groovy/org/apache/tinkerpop/
    gremlin/console/ConsoleFs.groovy, verified
    2026-12-15), ConsoleFs.HISTORY_FILE is
    new File(user.home, ".gremlin_groovy_history"),
    and the console persists the lines entered at
    the prompt there verbatim. A Groovy line typed
    in a session such as
    System.setProperty("jdbc.url",
    "postgres://user:password@host/db") or an
    OPENAI_API_KEY = "..." assignment therefore
    leaves the credential in plaintext in that
    history file. No existing target reached
    ~/.gremlin_groovy_history. A pre-implementation
    probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at this path, and that ordinary traversal lines
    do not fire. Only the documented default
    location is scanned. No local
    ~/.gremlin_groovy_history existed on kohaku-01,
    so the fixture layout is source-based.
    """
    candidate = home / ".gremlin_groovy_history"
    if candidate.is_file():
        yield candidate


def iter_gap_history_targets(home: Path):
    """Yield the GAP system command-line history files.

    Per the GAP reference manual (Chapter 6, section
    6.9-2, verified 2026-12-16), GAP saves its
    readline command-line history with
    SaveHistoryToFile / ReadHistoryFromFile, whose
    default file is "history" in the user's GAP
    root path GAPInfo.UserGapRoot, or "~/.gap_hist"
    if that directory does not exist; by default
    the history is saved and restored automatically
    (the HistoryMaxLines / SaveAndRestoreHistory
    user preferences). GAPInfo.UserGapRoot is by
    default ~/.gap (Chapter 3, section 3.2), so the
    two documented default locations are
    ~/.gap/history and ~/.gap_hist. Input lines are
    persisted verbatim, so a line typed in a session
    such as conn := "postgres://user:password@host/db";
    or an OPENAI_API_KEY assignment/comparison line
    leaves the credential in plaintext in that
    history file. No existing target reached either
    location. A pre-implementation probe confirmed
    the existing database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines at this path, and that
    ordinary GAP lines do not fire. Only the
    documented default locations are scanned. No
    local GAP history file existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (home / ".gap" / "history", home / ".gap_hist"):
        if candidate.is_file():
            yield candidate


def iter_gp_history_targets(home: Path):
    """Yield the PARI/GP calculator history file.

    Per the PARI/GP FAQ and the GP defaults
    documentation for histfile (verified
    2026-12-16), gp can keep a history of all
    input commands (results are omitted) in the
    file named by the histfile default, which is
    set in the user's gprc; the FAQ's canonical
    example is histfile = "~/.gp_history", making
    ~/.gp_history the conventional location, and
    the gp(1) man page likewise describes the
    histfile file as where gp keeps a history of
    all input commands. The default is undefined
    (opt-in), so only that conventional location
    is scanned. Input lines are persisted
    verbatim, so a line typed in a session such
    as conn = "postgres://user:password@host/db"
    or an OPENAI_API_KEY assignment line leaves
    the credential in plaintext in that history
    file. No existing target reached that
    location. A pre-implementation probe
    confirmed the existing
    database_connection_url and
    generic_assignment patterns are the ones
    that fire on such lines at this path, and
    that ordinary GP lines do not fire. No local
    GP history file existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".gp_history"
    if candidate.is_file():
        yield candidate


def iter_crash_history_targets(home: Path):
    """Yield the CrateDB crash shell history file.

    Per the crash source (crate/crash,
    src/crate/crash/command.py, verified
    2026-12-16), the shell's default history
    file is HISTORY_PATH =
    user_data_dir("Crate", "Crate") /
    "crash_history" (platformdirs): ~/.local/
    share/Crate/crash_history on Linux,
    ~/Library/Application Support/Crate/
    crash_history on macOS and
    %LOCALAPPDATA%/Crate/Crate/crash_history
    on Windows, and --history defaults to it.
    Entered statements are persisted verbatim,
    so a CREATE USER ... WITH (password =
    '...') statement typed in a session leaves
    the password in plaintext in that history
    file. No existing target reached those
    locations. A pre-implementation probe
    confirmed the existing generic_assignment
    pattern is the one that fires on such
    lines at this path, and that ordinary SQL
    lines do not fire. No local crash history
    file existed on kohaku-01, so the fixture
    layout is source-based.
    """
    for candidate in (
        home / ".local" / "share" / "Crate" / "crash_history",
        home / "Library" / "Application Support" / "Crate" / "crash_history",
        home / "AppData" / "Local" / "Crate" / "Crate" / "crash_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_coursier_targets(home: Path):
    """Yield Coursier's per-user credential property files.

    Per Coursier's official Credentials documentation
    (verified 2026-12-14), credentials for private
    repositories can be stored in plaintext property
    files: by default ~/.config/coursier/credentials.properties
    is read (~/Library/Application Support/Coursier/
    credentials.properties on macOS), and any .properties
    files found in the credentials/ subdirectory next to
    it are also read automatically. Entries are grouped
    by an arbitrary prefix, with prefix.password holding
    the plaintext password. No existing target reached
    either location. A pre-implementation probe confirmed
    the existing generic_assignment pattern fires on the
    prefix.password=... entries, so no dedicated pattern
    is needed. Alternate locations passed via
    COURSIER_CREDENTIALS / --credential-file and the
    Scala CLI config file are out of scope. No local
    Coursier install existed on kohaku-01 (no
    ~/.config/coursier), so the fixture layout is
    documentation-based.
    """
    for base in (home / ".config" / "coursier",
                 home / "Library" / "Application Support" / "Coursier"):
        main = base / "credentials.properties"
        if main.is_file():
            yield main
        cred_dir = base / "credentials"
        if cred_dir.is_dir():
            for candidate in sorted(cred_dir.glob("*.properties")):
                if candidate.is_file():
                    yield candidate


def iter_hexpm_targets(home: Path):
    """Yield Hex's per-user config files.

    Per the Hex team's own guidance and the hex_core
    CVE-2026-141265 advisory (verified 2026-12-14),
    Hex keeps the user's Hex.pm API key / OAuth token
    in its config file, at ~/.hex/hex.config or, in
    the XDG layout, ~/.config/hex/hex.config. The file
    is an Erlang-term map whose api_key / oauth_token
    entries hold the credential as a binary string.
    No existing target reached either location. Only
    the documented home-level files are scanned;
    HEX_HOME / HEX_CONFIG overrides are out of scope.
    No local Hex install existed on kohaku-01 (no
    ~/.hex or ~/.config/hex), so the fixture layout
    is documentation-based.
    """
    for candidate in (home / ".hex" / "hex.config",
                      home / ".config" / "hex" / "hex.config"):
        if candidate.is_file():
            yield candidate


def iter_yarn_targets(home: Path):
    """Yield Yarn's per-user config files.

    Per Yarn's own documentation (verified 2026-12-14),
    Yarn keeps registry credentials in plaintext in the
    home directory: Yarn Classic reads ~/.yarnrc, whose
    npmAuthToken setting (written by `yarn login` /
    `yarn config set npmAuthToken`) holds the registry
    authentication token, and Yarn Berry (2+) reads
    ~/.yarnrc.yml, whose npmRegistries / npmScopes
    entries hold the same token under npmAuthToken.
    The npm_token pattern already exists and a
    pre-implementation probe confirmed it fires on both
    file shapes, but no target reached either location
    (~/.npmrc, which the npm target covers, is a
    different file that Yarn only falls back to for
    some settings). Only the documented home-level
    files are scanned; project-local .yarnrc /
    .yarnrc.yml files are out of scope. No local Yarn
    install existed on kohaku-01 (no ~/.yarnrc or
    ~/.yarnrc.yml), so the fixture layout is
    documentation-based.
    """
    for name in (".yarnrc", ".yarnrc.yml"):
        candidate = home / name
        if candidate.is_file():
            yield candidate


def iter_pypirc_targets(home: Path):
    """Yield the PyPI config file ~/.pypirc.

    The Python Packaging User Guide's .pypirc specification
    (packaging.python.org, verified 2026-12-10) names
    $HOME/.pypirc as the file where twine / distutils read
    the repository username and password, warns that the
    password is stored in plain text, and shows the token
    form (username = __token__, password = <PyPI token>).
    The pypi_token pattern (pypi- plus 50+ characters)
    already exists, but no target reached the loose
    home-root .pypirc file, so a token left there was
    never scanned. No local .pypirc existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    config_file = home / ".pypirc"
    if config_file.is_file():
        yield config_file


def iter_rubygems_targets(home: Path):
    """Yield the RubyGems credentials files.

    The RubyGems Command Reference (guides.rubygems.org,
    verified 2026-12-10) states that `gem push` uses
    ~/.gem/credentials to authenticate to a server, and its
    --key option names ~/.local/share/gem/credentials (the
    XDG location) as the other credentials file. Both hold
    the RubyGems.org API key in plaintext YAML under
    :rubygems_api_key:. The rubygems_api_token pattern
    (rubygems_ plus 48 hex characters) already exists, but
    no target reached either credentials file, so a key
    left there was never scanned. No local .gem directory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for cred_file in (
        home / ".gem" / "credentials",
        home / ".local" / "share" / "gem" / "credentials",
    ):
        if cred_file.is_file():
            yield cred_file


def iter_nuget_targets(home: Path):
    """Yield the user-level NuGet config files.

    Microsoft's NuGet documentation (learn.microsoft.com,
    verified 2026-12-10) places the user-level NuGet.Config
    at ~/.nuget/NuGet/NuGet.Config for the .NET CLI and at
    ~/.config/NuGet/NuGet.Config for Mono-based tooling.
    Its packageSourceCredentials section stores feed
    passwords under ClearTextPassword in plaintext --
    encrypted passwords are only supported on Windows, so
    on Linux and macOS the clear-text form is the portable
    one, and a NuGet API key (oy2...) used as a feed
    password sits there in the clear. The nuget_api_key
    pattern already exists, but no target reached either
    config file, so a key left there was never scanned.
    No local NuGet config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for config_file in (
        home / ".nuget" / "NuGet" / "NuGet.Config",
        home / ".config" / "NuGet" / "NuGet.Config",
    ):
        if config_file.is_file():
            yield config_file


def iter_cargo_targets(home: Path):
    """Yield Cargo's credentials files under ~/.cargo.

    The Cargo Book (doc.rust-lang.org, verified 2026-12-10)
    documents that `cargo login` saves the registry API
    token to $CARGO_HOME/credentials.toml, and CARGO_HOME
    defaults to ~/.cargo in the home directory. The token
    sits in plaintext TOML as `token = "..."` under
    [registry] (or [registries.<name>] for other
    registries); the older extensionless `credentials`
    file holds the same layout. The token has no prefix
    of its own, so it is caught by the generic_assignment
    pattern on the `token =` line. No existing target
    reached either file, so a crates.io token left there
    was never scanned. No local Cargo credentials existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for cred_file in (
        home / ".cargo" / "credentials.toml",
        home / ".cargo" / "credentials",
    ):
        if cred_file.is_file():
            yield cred_file


def iter_stripe_cli_targets(home: Path):
    """Yield the Stripe CLI config file.

    Stripe's official CLI reference (docs.stripe.com,
    verified 2026-12-10) states all configurations are
    stored in ~/.config/stripe/config.toml (overridable
    via XDG_CONFIG_HOME, and %USERPROFILE%/.config/stripe
    on Windows), and `stripe login` / `stripe config --set
    live_mode_api_key|test_mode_api_key` store the account
    API key there in plaintext TOML under a profile table.
    That key is a full Stripe secret key (sk_live_ / sk_test_),
    caught by the existing stripe_secret_key pattern.
    No existing target reached this file, so a live Stripe
    key left by `stripe login` was never scanned. No local
    Stripe CLI config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for config_file in (
        home / ".config" / "stripe" / "config.toml",
    ):
        if config_file.is_file():
            yield config_file


def iter_sentry_cli_targets(home: Path):
    """Yield the Sentry CLI global config file ~/.sentryclirc.

    Sentry's official CLI configuration documentation
    (cli.sentry.dev/configuration, verified 2026-12-10)
    states the CLI reads .sentryclirc files in INI syntax,
    with ~/.sentryclirc as the global fallback, and that
    the [auth] token field there holds the auth token
    (mapped to SENTRY_AUTH_TOKEN); `sentry-cli login`
    saves the token to ~/.sentryclirc. That token is a
    Sentry auth token (sntryu_ / sntrys_ shape), caught by
    the existing sentry_auth_token pattern. No existing
    target reached this loose home-root file, so a Sentry
    token left by `sentry-cli login` was never scanned.
    No local Sentry CLI config existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    config_file = home / ".sentryclirc"
    if config_file.is_file():
        yield config_file


def iter_gh_cli_targets(home: Path):
    """Yield the GitHub CLI (gh) hosts file (hosts.yml).

    gh keeps its configuration in ~/.config/gh on Linux
    and macOS (GH_CONFIG_DIR can override the directory;
    on Windows the root is %APPDATA%\\GitHub CLI). Per
    the gh manual (cli.github.com/manual/gh_auth_login),
    gh prefers the OS keyring, but when no keyring is
    available -- the common case on headless servers and
    in containers -- it falls back to storing the OAuth
    token in plaintext as the `oauth_token:` value under
    each host in ~/.config/gh/hosts.yml. That token is a
    GitHub OAuth access token (gho_ prefix), caught by
    the existing github_token_other pattern. No existing
    target reached this file, so a plaintext gh token
    left on a headless machine was never scanned.
    kohaku-01 itself uses this plaintext fallback (its
    hosts.yml holds a live token), so the layout is
    measured, not only documentation-based.
    """
    candidate = home / ".config" / "gh" / "hosts.yml"
    if candidate.is_file():
        yield candidate


def iter_hub_cli_targets(home: Path):
    """Yield the hub CLI config file (~/.config/hub).

    Per the hub manual (hub(1), verified 2026-12-10), hub
    prompts for GitHub credentials the first time it needs
    API access and saves the exchanged OAuth token in
    ~/.config/hub (or $XDG_CONFIG_HOME/hub when set, which
    defaults to the same path). The file is YAML keyed by
    host, with an oauth_token entry per account in
    plaintext. That token is a GitHub OAuth access token
    (gho_ prefix), caught by the existing
    github_token_other pattern. No existing target reached
    this file: the gh-cli target reaches only
    ~/.config/gh/hosts.yml, a different tool's file, so a
    plaintext hub token was never scanned. No local
    ~/.config/hub existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".config" / "hub"
    if candidate.is_file():
        yield candidate


def iter_semgrep_targets(home: Path):
    """Yield the Semgrep CLI and Guardian credential files."""
    for name in ("settings.yml", "guardian.yml"):
        candidate = home / ".semgrep" / name
        if candidate.is_file():
            yield candidate


def iter_snyk_targets(home: Path):
    """Yield the Snyk CLI configstore file (snyk.json).

    After `snyk auth`, the Snyk CLI stores the account
    API token in plaintext in
    ~/.config/configstore/snyk.json (under
    $XDG_CONFIG_HOME/configstore when set, which
    defaults to the same path), as the value of the
    file's sole "api" key: {"api": "<uuid>"} (Snyk CLI
    documentation and setup guides, verified
    2026-12-10). No existing target reached this file:
    the firebase target reaches only the sibling
    firebase-tools.json in the same configstore
    directory. The token is a bare UUID behind an
    "api" key, so it is caught by the new
    snyk_config_api_token pattern. No local snyk.json
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "configstore" / "snyk.json"
    if candidate.is_file():
        yield candidate


def iter_circleci_targets(home: Path):
    """Yield the CircleCI CLI config files (cli.yml / config.yml).

    The legacy CircleCI CLI stores its settings, including
    the personal API token in plaintext under a `token:` key,
    in ~/.circleci/cli.yml (CircleCI support documentation,
    verified 2026-12-10: "Settings are stored in
    ~/.circleci/cli.yml" and the token is read from that file).
    The current CLI follows the XDG base directory spec and
    uses ~/.config/circleci/config.yml, which likewise holds
    the token in plaintext when secure (keyring) storage is
    unavailable or --insecure-storage is set (circleci-cli
    internal/config package documentation, verified
    2026-12-10). No existing target reached either file.
    Tokens are caught by the existing
    circleci_personal_api_token pattern (CCIPAT_ shape) and
    by generic_assignment for the `token:` line. No local
    CircleCI config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".circleci" / "cli.yml",
        home / ".config" / "circleci" / "config.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_wakatime_targets(home: Path):
    """Yield the WakaTime CLI config file (~/.wakatime.cfg).

    wakatime-cli and the editor plugins read their settings
    from $WAKATIME_HOME/.wakatime.cfg, which defaults to
    ~/.wakatime.cfg (wakatime-cli USAGE documentation,
    verified 2026-12-10). Its [settings] section holds the
    account API key in plaintext under the `api_key` key.
    No existing target reached this home-root INI file.
    Keys are caught by the existing wakatime_api_key
    pattern (waka_ prefix plus a UUID body). No local
    WakaTime config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".wakatime.cfg"
    if candidate.is_file():
        yield candidate


def iter_jfrog_targets(home: Path):
    """Yield the JFrog CLI config file (~/.jfrog/jfrog-cli.conf.v6).

    JFrog CLI (jf) stores its server configurations in
    jfrog-cli.conf.v6 under the JFrog CLI home directory,
    which defaults to ~/.jfrog (JFROG_CLI_HOME_DIR overrides
    it; JFrog CLI configuration reference documentation,
    verified 2026-12-10). The JSON file's server entries
    hold the access token in plaintext under the
    `accessToken` key unless JFROG_CLI_ENCRYPTION_KEY was
    set when the entry was added. No existing target
    reached this file. Tokens are caught by the existing
    generic_assignment pattern on the `accessToken` line.
    No local JFrog CLI config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".jfrog" / "jfrog-cli.conf.v6"
    if candidate.is_file():
        yield candidate


def iter_expo_targets(home: Path):
    """Yield the Expo / EAS CLI session file (~/.expo/state.json).

    Expo CLI and EAS CLI share the ~/.expo directory to store
    authentication sessions (Expo CLI source,
    src/api/user/UserSettings.ts, verified 2026-12-10): the
    session is kept in state.json under the `auth` key, whose
    `sessionSecret` field holds the login session secret in
    plaintext JSON (the file is written with a plain JSON
    file writer, with no encryption layer). No existing
    target reached this file. Secrets are caught by the
    existing generic_assignment pattern on the
    `sessionSecret` line. No local Expo CLI session existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".expo" / "state.json"
    if candidate.is_file():
        yield candidate


def iter_aiven_targets(home: Path):
    """Yield the Aiven CLI credentials file (aiven-credentials.json).

    The Aiven CLI (avn, aiven-client) writes the login
    access token from `avn user login` in plaintext JSON
    to ~/.config/aiven/aiven-credentials.json under the
    `auth_token` key (aiven-client documentation on PyPI,
    verified 2026-12-10: the credentials file is created
    with an `auth_token` entry, and login reports
    "Aiven credentials written to:
    ~/.config/aiven/aiven-credentials.json"). No existing
    target reached this file. Secrets are caught by the
    existing generic_assignment pattern on the
    `auth_token` line. No local Aiven CLI credentials
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "aiven" / "aiven-credentials.json"
    if candidate.is_file():
        yield candidate


def iter_balena_targets(home: Path):
    """Yield the balena CLI token file (~/.balena/token).

    The balena CLI saves the login session token in
    plaintext to ~/.balena/token (balena CLI masterclass /
    documentation, verified 2026-12-10: "Once logged in, a
    JWT session token will be saved in your home directory
    (~/.balena/token)"). The file holds the bare token with
    no key name, so it is caught by the existing jwt
    pattern. No existing target reached this file. No local
    balena CLI token existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".balena" / "token"
    if candidate.is_file():
        yield candidate


def iter_confluent_targets(home: Path):
    """Yield the Confluent CLI config file (~/.confluent/config.json).

    Per Confluent's official CLI troubleshooting
    documentation (verified 2026-12-10), when you log in
    to the Confluent CLI with the `--save` flag, your
    credentials are stored in $HOME/.confluent/config.json,
    and the Confluent developer course material confirms
    the CLI automatically saves created API keys and
    secrets in ~/.confluent/config.json as well. The
    per-context credentials entries hold each API secret
    in plaintext under a `secret` key. Secrets are caught
    by the existing generic_assignment pattern on the
    `secret` line. No existing target reached this file.
    No local Confluent CLI config existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    candidate = home / ".confluent" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_twilio_targets(home: Path):
    """Yield the Twilio CLI config file (~/.twilio-cli/config.json).

    Per Twilio's official CLI documentation (Configuration /
    Profiles pages, verified 2026-12-10), all Twilio CLI
    configurations are stored in ~/.twilio-cli/config.json,
    and `twilio login` (profiles:create) generates an API
    key and stores it in that configuration file associated
    with the profile. Profiles created with an Auth Token
    hold that token there as well. The stored API key SID
    is caught by the existing twilio_api_key pattern and
    the API key secret / auth token by the existing
    generic_assignment pattern. No existing target reached
    this file. No local Twilio CLI config existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".twilio-cli" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_fastly_targets(home: Path):
    """Yield the Fastly CLI config file (config.toml).

    Per Fastly's official CLI documentation (Authenticate
    with the Fastly CLI page, verified 2026-12-11),
    `fastly auth login` stores a default API token in the
    CLI config file so subsequent commands authenticate
    automatically. The config file lives at
    ~/.config/fastly/config.toml on Linux and at
    ~/Library/Application Support/fastly/config.toml on
    macOS. The stored token sits on a `token = ...` line
    and is caught by the existing generic_assignment
    pattern. No existing target reached either file.
    No local Fastly CLI config existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "fastly" / "config.toml",
        home / "Library" / "Application Support" / "fastly" / "config.toml",
    ):
        if candidate.is_file():
            yield candidate


def iter_okta_targets(home: Path):
    """Yield the Okta CLI config file (~/.okta/okta.yaml).

    Per Okta's official developer documentation (Introducing
    the Okta CLI, verified 2026-12-11), when you run
    `okta login` your Okta Org URL and API Token are stored
    in ~/.okta/okta.yaml, and that file is what the CLI uses
    to perform operations on the org. The API (SSWS) token
    sits in plaintext under the `token` key of the
    okta.client section and is caught by the existing
    generic_assignment pattern on the bare `token`
    assignment. No existing target reached this file. No
    local Okta CLI config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".okta" / "okta.yaml"
    if candidate.is_file():
        yield candidate


def iter_salesforce_targets(home: Path):
    """Yield Salesforce CLI auth files (~/.sfdx/*.json, ~/.sf/*.json).

    Per Salesforce CLI documentation and the sfdx-core
    source (verified 2026-12-11), authorizing an org
    (`sf org login web` / legacy `sfdx force:auth:web:login`)
    stores one JSON file per username under ~/.sfdx
    (the newer sf CLI also uses ~/.sf), and each file
    holds the org's accessToken and refreshToken in
    plaintext JSON. The tokens are caught by the existing
    generic_assignment pattern on the accessToken /
    refreshToken assignments. No existing target reached
    these directories. No local Salesforce CLI auth
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for dirname in (".sfdx", ".sf"):
        base = home / dirname
        if base.is_dir():
            for candidate in sorted(base.glob("*.json")):
                if candidate.is_file():
                    yield candidate


def iter_civo_targets(home: Path):
    """Yield the Civo CLI config file (~/.civo.json).

    Per the Civo CLI documentation and its config package
    (verified 2026-12-11), `civo apikey add` saves API keys
    in plaintext JSON in ~/.civo.json (overridable via the
    CIVO_CONFIG environment variable), in an "apikeys" map
    of key-name to key alongside the current-key metadata.
    No existing target reached this file, so a Civo API key
    left in the CLI config was never scanned. The keys are
    caught by the new civo_api_key pattern. No local Civo
    config existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".civo.json"
    if candidate.is_file():
        yield candidate


def iter_contentful_targets(home: Path):
    """Yield the Contentful CLI config file (~/.contentfulrc.json).

    Per Contentful's official CLI configuration documentation
    (verified 2026-12-11), the Contentful CLI stores its config
    parameters in a .contentfulrc.json file in the home directory,
    and `contentful login` / `contentful config add
    --management-token` save the Content Management API token
    there in plaintext JSON under the managementToken key;
    `contentful logout` removes that token from the same file.
    No existing target reached this file, so a Contentful
    management token left in the CLI config was never scanned.
    The token is caught by the existing
    contentful_personal_access_token pattern (CFPAT- form).
    No local Contentful config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".contentfulrc.json"
    if candidate.is_file():
        yield candidate


def iter_dbt_targets(home: Path):
    """Yield the dbt profiles file (~/.dbt/profiles.yml).

    Per dbt's official profiles.yml documentation (verified
    2026-12-11), dbt Core / Fusion read connection credentials
    from a profiles.yml file, and ~/.dbt/ is the recommended
    location shared across all projects; the file holds the
    data platform connection details in plaintext YAML,
    including fields such as account, username and password
    (and token-style credentials for some adapters). No
    existing target reached this file, so warehouse passwords
    left in the dbt profile were never scanned. Credentials
    are caught by the existing generic_assignment pattern on
    the password / token lines. No local dbt profile existed
    on kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".dbt" / "profiles.yml"
    if candidate.is_file():
        yield candidate


def iter_sanity_targets(home: Path):
    """Yield the Sanity CLI config file (~/.config/sanity/config.json).

    Per Sanity's official CLI authentication documentation
    (verified 2026-12-11), the Sanity CLI stores its session
    token in a single JSON file at ~/.config/sanity/config.json
    on every platform; `sanity login` writes the token there
    under the authToken key in plaintext JSON, and robot
    tokens are stored in the same field. No existing target
    reached this file, so a Sanity session or robot token
    left in the CLI config was never scanned. The token is
    caught by the new sanity_auth_token pattern, anchored on
    the authToken key. No local Sanity config existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".config" / "sanity" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_appwrite_targets(home: Path):
    """Yield the Appwrite CLI prefs file (~/.appwrite/prefs.json).

    Per Appwrite's own documentation and blog (verified
    2026-12-11), the Appwrite CLI stores its global
    preferences in ~/.appwrite/prefs.json: `appwrite login`
    writes the session cookie there (CVE-2023-50974 records
    the login credentials were stored in this file in
    plaintext), and `appwrite client --key` saves a server
    API key there. No existing target reached this file, so
    an Appwrite session cookie or saved API key left in the
    CLI prefs was never scanned. The cookie is caught by
    the new appwrite_session_cookie pattern, anchored on
    the cookie key, and saved API keys by the new
    appwrite_api_key pattern (standard_ prefix). No local
    Appwrite prefs existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".appwrite" / "prefs.json"
    if candidate.is_file():
        yield candidate


def iter_convex_targets(home: Path):
    """Yield the Convex CLI credential files under ~/.convex.

    Per Convex's official documentation (verified
    2026-12-11), logging in with the Convex CLI stores a
    user token at ~/.convex/config.json (the accessToken
    value), which is used automatically for all CLI use
    and grants permission to push code to and read/write
    data from any deployment the user can access; named
    account credentials are stored locally under
    ~/.convex/accounts/. No existing target reached these
    files, so a Convex login token left in the CLI config
    was never scanned. The token is caught by the new
    convex_access_token pattern, anchored on the
    accessToken key. No local Convex config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    base = home / ".convex"
    candidate = base / "config.json"
    if candidate.is_file():
        yield candidate
    accounts = base / "accounts"
    if accounts.is_dir():
        for path in sorted(accounts.rglob("*")):
            if path.is_file():
                yield path


def iter_datadog_targets(home: Path):
    """Yield the Datadog dogshell config file (~/.dogrc).

    Per Datadog's official dogshell documentation
    (verified 2026-12-11), dogshell uses a configuration
    file called .dogrc in the home directory to store the
    API key, the application key and the Datadog site in
    plaintext INI form ([Connection] section, `apikey` /
    `appkey` keys). No existing target reached this
    home-root file, so Datadog keys left in a dogshell
    config were never scanned. The keys are caught by the
    new datadog_api_key pattern, anchored on the apikey /
    appkey keys. No local .dogrc existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".dogrc"
    if candidate.is_file():
        yield candidate


def iter_tea_targets(home: Path):
    """Yield the Gitea tea CLI config files.

    Per the tea CLI's config documentation and config
    package (verified 2026-12-11), `tea login add` stores
    each login -- instance URL, user and access token --
    in plaintext YAML in the config file config.yml under
    the OS config directory: ~/.config/tea/config.yml on
    Linux and ~/Library/Application Support/tea/config.yml
    on macOS. The login entries carry the token under a
    `token` key. No existing target reached either file,
    so a Gitea token left in a tea config was never
    scanned. The token is caught by the new
    gitea_tea_token pattern, anchored on the `token:` key.
    No local tea config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "tea" / "config.yml",
        home / "Library" / "Application Support" / "tea" / "config.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_travis_targets(home: Path):
    """Yield the Travis CI CLI user config file.

    The Travis CI CLI (the `travis` Ruby gem) stores its
    login state in ~/.travis/config.yml: under
    `endpoints:`, each API endpoint URL
    (https://api.travis-ci.com/ or
    https://api.travis-ci.org/) maps to an
    `access_token` written in plaintext YAML by
    `travis login` (structure documented by the
    ropenscilabs travis package docs, which mirror the
    CLI's own file, verified 2026-12-11). No existing
    target reached the file, so a Travis token left in
    config.yml was never scanned. The token is caught
    by the new travis_config_access_token pattern,
    anchored on the endpoint-URL line followed by the
    access_token line. No local ~/.travis existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".travis" / "config.yml"
    if candidate.is_file():
        yield candidate


def iter_buildkite_targets(home: Path):
    """Yield the Buildkite CLI user config file (bk.yaml).

    Per Buildkite's official CLI configuration
    documentation (verified 2026-12-11), the user
    configuration is stored in $XDG_CONFIG_HOME/bk.yaml,
    or $HOME/.config/bk.yaml on Linux and macOS when
    XDG_CONFIG_HOME is unset (Windows:
    %AppData%\\Buildkite CLI\\bk.yaml). The legacy
    `bk configure` flow wrote each organization's API
    token into that file in plaintext YAML under
    organizations.<slug>.api_token; current versions no
    longer write tokens there but still read legacy
    plaintext tokens from it (with a deprecation
    warning), so tokens left in the file remain live.
    No existing target reached the file, so a Buildkite
    token left in bk.yaml was never scanned. The token
    is caught by the existing buildkite_api_token
    pattern (the bkua_ prefix form). No local bk.yaml
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "bk.yaml",
        home / "AppData" / "Roaming" / "Buildkite CLI" / "bk.yaml",
    ):
        if candidate.is_file():
            yield candidate


def iter_concourse_targets(home: Path):
    """Yield the Concourse fly CLI target file (~/.flyrc).

    The Concourse fly CLI saves the result of
    `fly login` in ~/.flyrc: under `targets:`, each
    named target holds its API URL, team and a `token`
    mapping whose `value` is the Bearer token written
    in plaintext YAML (the flyrc layout is implemented
    in concourse/fly's rc package and described in
    Concourse tutorials, verified 2026-12-11). No
    existing target reached the file, so a Concourse
    token left in .flyrc was never scanned. The token
    value is a JWT, caught by the existing jwt
    pattern. No local .flyrc existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".flyrc"
    if candidate.is_file():
        yield candidate


def iter_rancher_targets(home: Path):
    """Yield the Rancher CLI config file (~/.rancher/cli2.json).

    The Rancher CLI stores its state in a JSON file named
    cli2.json under ~/.rancher (rancher/cli README and
    config package, verified 2026-12-11). After
    `rancher login`, each entry of the file's `Servers`
    map holds the server URL plus the API token split
    into `accessKey` (the `token-...` part) and
    `secretKey` (the private part), both in plaintext.
    No existing target reached the file, so Rancher
    credentials left in cli2.json were never scanned.
    The pair is caught by the new rancher_access_key /
    rancher_secret_key patterns, anchored on the JSON
    keys. No local .rancher directory existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".rancher" / "cli2.json"
    if candidate.is_file():
        yield candidate


def iter_render_targets(home: Path):
    """Yield the Render CLI config file (~/.render/cli.yaml).

    The Render CLI stores its local configuration in
    ~/.render/cli.yaml (Render CLI docs, verified
    2026-12-11). `render login` writes the generated CLI
    token into that file in plaintext YAML under the
    `token` key, alongside the selected workspace. No
    existing target reached the file, so Render CLI
    tokens left in cli.yaml were never scanned; the
    existing render_api_key pattern cannot match the
    "rnd_cli_" form (the "cli_" infix breaks its
    alphanumeric body) and generic_assignment excludes
    underscores from values. The token is caught by the
    new render_cli_token pattern. No local .render
    directory existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".render" / "cli.yaml"
    if candidate.is_file():
        yield candidate


def iter_stellar_targets(home: Path):
    """Yield Stellar CLI identity files (~/.config/stellar/identity/*.toml).

    Per the Stellar Developer Docs (CLI quickstart and
    architecture pages, verified 2026-12-11), the Stellar
    CLI stores each identity as a TOML file under
    ~/.config/stellar/identity/<NAME>.toml, and without
    --secure-store the identity (seed phrase or secret
    key) is written in unencrypted plaintext; the docs
    state ~/.config/stellar/ should be treated as
    sensitive storage. The secret key is an StrKey
    ("S" plus 55 base32 characters), caught by the new
    stellar_secret_key pattern; the public key in the
    same file starts with "G" and does not match. No
    existing target reached these files, so a Stellar
    secret key left in an identity file was never
    scanned. No local .config/stellar directory existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    identity_dir = home / ".config" / "stellar" / "identity"
    if identity_dir.is_dir():
        for candidate in sorted(identity_dir.glob("*.toml")):
            if candidate.is_file():
                yield candidate


def iter_ipfs_targets(home: Path):
    """Yield the Kubo (IPFS) node config file (~/.ipfs/config).

    Per the kubo config package (pkg.go.dev/github.com/
    ipfs/kubo/config, verified 2026-12-11), the default
    repository root is ~/.ipfs (IPFS_PATH overrides it)
    and the config file inside it is named "config".
    Its Identity object holds PeerID (public) and
    PrivKey: the node's libp2p private key, base64
    encoded and stored in plaintext JSON. The PrivKey
    is caught by the new ipfs_privkey pattern anchored
    on the JSON key; generic_assignment cannot match
    it because bare "key" is not one of its secret
    components. No existing target reached this file,
    so a node private key left in ~/.ipfs/config was
    never scanned. No local .ipfs directory existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".ipfs" / "config"
    if candidate.is_file():
        yield candidate


def iter_grafanactl_targets(home: Path):
    """Yield the grafanactl CLI config files (config.yaml).

    Per Grafana's official grafanactl documentation
    (grafana.com/docs grafana-cli page, verified
    2026-12-11), grafanactl stores its configuration in
    a YAML file at ~/.config/grafanactl/config.yaml on
    Linux ($XDG_CONFIG_HOME/grafanactl/config.yaml when
    set) and ~/Library/Application Support/grafanactl/
    config.yaml on macOS. `grafanactl config set
    contexts.<name>.grafana.token <token>` writes a
    Grafana service account token into that file in
    plaintext under the context's `token:` key (basic
    auth passwords can also be stored under
    `password:`). Service account tokens have the
    glsa_ shape and are caught by the existing
    grafana_service_account_token pattern. No existing
    target reached either file, so a service account
    token left in the grafanactl config was never
    scanned. No local grafanactl config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "grafanactl" / "config.yaml",
        home / "Library" / "Application Support" / "grafanactl" / "config.yaml",
    ):
        if candidate.is_file():
            yield candidate


def iter_hut_targets(home: Path):
    """Yield the SourceHut hut CLI config file (config).

    Per the hut man page (doc/hut.1.scd in the hut
    source, verified 2026-12-11), on startup hut looks
    for a file at $XDG_CONFIG_HOME/hut/config, which
    defaults to ~/.config/hut/config, and each
    `instance` block stores the OAuth2 access token
    generated on meta.sr.ht in plaintext as
    `access-token "<token>"` (unless the
    access-token-cmd indirection is used instead). No
    existing target reached this file, and
    generic_assignment cannot match the line because
    scfg uses whitespace, not ':' or '=', between the
    directive and the value, so the token is caught by
    the new sourcehut_access_token pattern anchored on
    the `access-token` directive. No local hut config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "hut" / "config"
    if candidate.is_file():
        yield candidate


def iter_ecctl_targets(home: Path):
    """Yield the Elastic Cloud Control (ecctl) config files.

    Per Elastic's official ecctl documentation
    (Configuring page, verified 2026-12-11), ecctl reads
    a shared configuration file at
    $HOME/.ecctl/config.<json|toml|yaml|hcl>, and
    `ecctl init` writes the file as
    ~/.ecctl/config.json with the Elastic Cloud API key
    the user pastes in stored in plaintext under the
    "apikey" key (the same file can also hold a "pass"
    password). No existing target reached this file.
    The API key has no documented fixed prefix, so it is
    caught by the new elastic_cloud_api_key pattern
    anchored on the "apikey" JSON key. No local ecctl
    config existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    for name in ("config.json", "config.yaml", "config.toml", "config.hcl"):
        candidate = home / ".ecctl" / name
        if candidate.is_file():
            yield candidate


def iter_infracost_targets(home: Path):
    """Yield the Infracost CLI credentials file.

    Per Infracost's documentation (and its official
    Docker Hub page, verified 2026-12-11), running
    `infracost auth login` or `infracost register`
    saves the user's API key in plaintext YAML under
    the top-level "api_key" key of
    ~/.config/infracost/credentials.yml. No existing
    target reached this file. The API key is opaque,
    so it is caught by the new infracost_api_key
    pattern anchored on the "api_key:" YAML line.
    No local Infracost credentials existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "infracost" / "credentials.yml"
    if candidate.is_file():
        yield candidate


def iter_lacework_targets(home: Path):
    """Yield the Lacework CLI config file.

    Per the Lacework CLI documentation (and the lwconfig
    package of lacework/go-sdk, verified 2026-12-11),
    `lacework configure` generates ~/.lacework.toml in
    the home directory, and each profile stores the
    account's api_key and api_secret in plaintext TOML.
    No existing target reached this file. The API
    secret has no fixed prefix, so it is caught by the
    new lacework_api_secret pattern anchored on the
    "api_secret =" TOML line. No local Lacework config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".lacework.toml"
    if candidate.is_file():
        yield candidate


def iter_ovh_targets(home: Path):
    """Yield the OVHcloud client config file (.ovh.conf).

    Per the official python-ovh documentation (PyPI page,
    verified 2026-12-11), the OVHcloud API wrappers look
    for a configuration file in the current directory,
    then at ~/.ovh.conf, then at /etc/ovh.conf, and each
    endpoint section of that INI file stores the
    application_key, the application_secret and the
    consumer_key (or OAuth2 client_id / client_secret)
    in plaintext; the docs warn the file contains
    confidential information and must be kept out of
    version control. No existing target reached the
    home-directory copy. The application secret has no
    documented fixed prefix, so it is caught by the new
    ovh_application_secret pattern anchored on the
    application_secret INI key. No local .ovh.conf
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".ovh.conf"
    if candidate.is_file():
        yield candidate


def iter_temporal_targets(home: Path):
    """Yield the Temporal CLI env file (temporal.yaml).

    Per the Temporal CLI env command reference (official
    Temporal documentation, verified 2026-12-11), named
    CLI environments are stored in
    $HOME/.config/temporalio/temporal.yaml, and
    `temporal env set --key api-key --value <key>` stores
    a Temporal Cloud API key there in plaintext YAML
    under the environment's api-key property (the client
    environment configuration reference lists api_key /
    TEMPORAL_API_KEY as the API-key setting). No existing
    target reached that file. Temporal API keys have no
    documented fixed prefix, so the key is caught by the
    new temporal_api_key pattern anchored on the api-key
    property. No local temporal.yaml existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "temporalio" / "temporal.yaml"
    if candidate.is_file():
        yield candidate


def iter_pinecone_targets(home: Path):
    """Yield the Pinecone CLI secrets file (secrets.yaml).

    Per the Pinecone CLI authentication documentation
    (official Pinecone docs, verified 2026-12-11), auth
    data is stored under ~/.config/pinecone/ and
    secrets.yaml holds the OAuth token, service account
    credentials, API keys and managed keys (mode 0600).
    No existing target reached that file, even though the
    pinecone_api_key pattern already names the pcsk_ key
    format stored there. No local secrets.yaml existed on
    kohaku-01, so the fixture layout is
    documentation-based (contents per the docs; the exact
    YAML schema is not published).
    """
    candidate = home / ".config" / "pinecone" / "secrets.yaml"
    if candidate.is_file():
        yield candidate


def iter_ibmcloud_targets(home: Path):
    """Yield the IBM Cloud CLI core config file (config.json).

    Per the IBM Cloud CLI SDK core_config package
    (github.com/IBM-Cloud/ibm-cloud-cli-sdk, verified
    2026-12-11), `ibmcloud login` caches the IAM access
    token and the longer-lived IAM refresh token in the
    CLI's core config file ~/.bluemix/config.json (the
    BXConfigData fields IAMToken / IAMRefreshToken), in
    plaintext JSON. No existing target reached that file.
    The IAM access token is a JWT, so it is caught by the
    existing jwt pattern. No local .bluemix directory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".bluemix" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_b2_targets(home: Path):
    """Yield the Backblaze B2 CLI account-info file.

    Per the B2 Command Line Tool documentation (PyPI b2
    page and Backblaze CLI docs, verified 2026-12-11),
    `b2 account authorize` caches the account auth token
    and the application key in a local SQLite database
    file, by default ~/.b2_account_info (overridable via
    the B2_ACCOUNT_INFO environment variable; the XDG
    variant lives at $XDG_CONFIG_HOME/b2/account_info).
    No existing target reached either file. The stored
    application key is caught by the b2_application_key
    pattern anchored on the applicationKey field name.
    No local .b2_account_info existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".b2_account_info",
        home / ".config" / "b2" / "account_info",
    ):
        if candidate.is_file():
            yield candidate


def iter_transifex_targets(home: Path):
    """Yield the Transifex CLI root config file (~/.transifexrc).

    Per the Transifex CLI documentation
    (developers.transifex.com/docs/cli, verified 2026-12-11),
    the `tx` client stores its credentials in ~/.transifexrc:
    for token auth the file holds `token = <API token>`, and
    in the legacy username/password form the same token is
    stored as the `password` value for username `api`, both
    in plaintext. No existing target reached this file. The
    stored token is caught by the existing generic_assignment
    pattern on the token / password assignments. No local
    .transifexrc existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".transifexrc"
    if candidate.is_file():
        yield candidate


def iter_ivy_credentials_targets(home: Path):
    """Yield the Ivy credentials properties file (~/.ivy2/.credentials).

    Per the sbt Reference Manual's Publishing page
    (scala-sbt.org/1.x/docs/Publishing.html, verified
    2026-12-14), repository credentials are loaded from a
    properties file at Path.userHome / ".ivy2" /
    ".credentials", holding the realm, host, user and
    password keys in plaintext; the manual's
    Proxy-Repositories page likewise names
    $HOME/.ivy2/.credentials as the default
    SBT_CREDENTIALS / sbt.boot.credentials file. This is
    a different file from the sbt target's
    ~/.sbt/.credentials, and no existing target reached
    ~/.ivy2. A pre-implementation probe confirmed the
    existing generic_assignment pattern fires on the
    `password=<redacted> entry, so no dedicated pattern is
    needed. Credentials expressed inline in an
    ivysettings.xml <credentials> element and custom
    credentials file locations are out of scope. No
    local .ivy2 directory existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".ivy2" / ".credentials"
    if candidate.is_file():
        yield candidate


def iter_sbt_targets(home: Path):
    """Yield the sbt credentials file (~/.sbt/.credentials).

    Per the sbt Reference Manual's Publishing page
    (scala-sbt.org/1.x/docs/Publishing.html, verified
    2026-12-11), repository credentials are loaded from a
    properties file, conventionally
    Path.userHome / ".sbt" / ".credentials", holding the
    realm, host, user and password keys in plaintext. No
    existing target reached this file. The stored password
    is caught by the existing generic_assignment pattern on
    the `password=` assignment. No local .sbt directory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".sbt" / ".credentials"
    if candidate.is_file():
        yield candidate


def iter_cloudfoundry_targets(home: Path):
    """Yield the Cloud Foundry cf CLI config file (~/.cf/config.json).

    Per the cf CLI's configv3 documentation
    (code.cloudfoundry.org/cli util/configv3, verified
    2026-12-11), the CLI reads its config from
    $HOME/.cf/config.json by default, and the Tanzu cf CLI
    getting-started guide states that after login the CLI
    saves a config.json containing the access token. The
    file holds the JWT AccessToken and the opaque
    RefreshToken in plaintext JSON. No existing target
    reached this file. The refresh token is caught by the
    dedicated cloudfoundry_refresh_token pattern and the
    access token by the existing jwt pattern. No local
    .cf directory existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".cf" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_pachyderm_targets(home: Path):
    """Yield the Pachyderm pachctl config files.

    Per the Pachyderm configuration specification and the
    pachctl config package (pkg.go.dev
    github.com/pachyderm/pachyderm config, verified
    2026-12-11), pachctl stores its config at
    ~/.pachyderm/config.json (the v1 layout used the
    extensionless ~/.pachyderm/config), in JSON format,
    and each context's session_token field holds the
    secret session token in plaintext. No existing target
    reached these files. The token is caught by the
    dedicated pachyderm_session_token pattern. No local
    .pachyderm directory existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for name in ("config.json", "config"):
        candidate = home / ".pachyderm" / name
        if candidate.is_file():
            yield candidate


def iter_newrelic_targets(home: Path):
    """Yield the New Relic CLI profile config file.

    Per New Relic's official CLI documentation (verified
    2026-12-11), `newrelic profiles add --apiKey ...` stores
    named profiles in the CLI config file at
    ~/.newrelic/newrelic-cli.json, and each profile's
    "apiKey" field holds the user API key in plaintext JSON.
    No existing target reached this file. The key is caught
    by the existing new_relic_user_api_key pattern (the
    "NRAK-" prefixed form). No local .newrelic directory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".newrelic" / "newrelic-cli.json"
    if candidate.is_file():
        yield candidate


def iter_gitlab_runner_targets(home: Path):
    """Yield the GitLab Runner config file (~/.gitlab-runner/config.toml).

    Per GitLab Runner's official advanced-configuration
    documentation (verified 2026-12-11), when the runner is
    run as a regular (non-root) user its config file is
    ~/.gitlab-runner/config.toml, and registration writes
    each runner's authentication token into that file in
    plaintext under the [[runners]] `token` key. Runner
    authentication tokens are recognisable by their "glrt-"
    prefix. No existing target reached this file. The token
    is caught by the existing gitlab_runner_token pattern.
    No local .gitlab-runner directory existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    candidate = home / ".gitlab-runner" / "config.toml"
    if candidate.is_file():
        yield candidate


def iter_slack_cli_targets(home: Path):
    """Yield the Slack CLI credentials file (~/.slack/credentials.json).

    Per Slack's official CLI documentation (Authorizing the
    Slack CLI, verified 2026-12-11), `slack auth login` saves
    the authorization data to ~/.slack/credentials.json, and
    that file holds the workspace access token in plaintext
    JSON. The CLI's rotating authorization uses Slack
    configuration tokens, so the stored token is caught by
    the existing slack_configuration_access_token pattern
    (the "xoxe.xoxp-" form). No existing target reached
    this file. No local .slack directory existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".slack" / "credentials.json"
    if candidate.is_file():
        yield candidate


def iter_ldcli_targets(home: Path):
    """Yield the LaunchDarkly CLI config file (ldcli/config.yml).

    Per the LaunchDarkly CLI documentation (the ldcli
    package documentation, verified 2026-12-11), saving a
    setting with `ldcli config --set access-token ...`
    creates a configuration file at
    $XDG_CONFIG_HOME/ldcli/config.yml (default
    ~/.config/ldcli/config.yml on Linux/macOS), and that
    file holds the account access token in plaintext YAML
    under the `access-token` key. The token is caught by
    the existing launchdarkly_access_token pattern (the
    "sdk-" prefixed form). No existing target reached
    this file. No local ldcli config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "ldcli" / "config.yml",
        home / "Library" / "Application Support" / "ldcli" / "config.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_xata_targets(home: Path):
    """Yield the Xata CLI credentials file (~/.config/xata/credentials).

    Per Xata CLI guides (verified 2026-12-11), after
    `xata auth login` the CLI stores the user's API key
    in the global credentials file at
    ~/.config/xata/credentials in plaintext. The key is
    caught by the existing xata_api_key pattern (the
    "xau_" prefixed form). No existing target reached
    this file. No local Xata credentials file existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "xata" / "credentials",
    ):
        if candidate.is_file():
            yield candidate


def iter_hubspot_targets(home: Path):
    """Yield the HubSpot CLI global config files.

    Per HubSpot's official personal-access-key docs
    (developers.hubspot.com, verified 2026-12-11), after
    `hs account auth` the personal access key is added
    to the global config file at ~/.hscli/config.yml for
    future use, in plaintext under the personalAccessKey
    key of each account entry. The previous global
    location, ~/.hubspot/config.yaml, is yielded too.
    No existing target reached these files. The key is
    caught by the dedicated hubspot_personal_access_key
    pattern. No local HubSpot config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".hscli" / "config.yml",
        home / ".hubspot" / "config.yaml",
    ):
        if candidate.is_file():
            yield candidate


def iter_cassandra_targets(home: Path):
    """Yield the Cassandra cqlsh config file (~/.cassandra/cqlshrc).

    Per the DataStax cqlshrc documentation (verified
    2026-12-11), cqlsh reads its INI-format config from
    $HOME/.cassandra/cqlshrc, and the [authentication]
    section holds the username and password in plaintext
    (the docs state the contents are stored in plaintext,
    including passwords, and advise chmod 440 on the
    file). No existing target reached this file. The
    stored password is caught by the existing
    generic_assignment pattern on the `password =`
    assignment. No local .cassandra directory existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".cassandra" / "cqlshrc"
    if candidate.is_file():
        yield candidate


def iter_clickhouse_targets(home: Path):
    """Yield the ClickHouse client config files.

    Per the official ClickHouse client documentation
    (clickhouse.com/docs, verified 2026-12-11),
    clickhouse-client reads its configuration from the first
    existing file among ~/.config/clickhouse/config.xml
    ($XDG_CONFIG_HOME/clickhouse) and the legacy
    ~/.clickhouse-client/config.xml, and the documented
    example stores the login password in plaintext as a
    <password> element. No existing target reached either
    file. The stored password is caught by the dedicated
    clickhouse_password pattern anchored on that element.
    No local ClickHouse client config existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".clickhouse-client" / "config.xml",
        home / ".config" / "clickhouse" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_sops_targets(home: Path):
    """Yield the SOPS age key files.

    Per the SOPS age documentation (getsops/sops, verified
    2026-12-11), sops looks for age identities in the file at
    $XDG_CONFIG_HOME/sops/age/keys.txt (default
    ~/.config/sops/age/keys.txt on Linux, and
    ~/Library/Application Support/sops/age/keys.txt on macOS
    when XDG_CONFIG_HOME is unset). That file, produced by
    age-keygen, stores each private key in plaintext as an
    AGE-SECRET-KEY-1... line. No existing target reached
    either file. The stored key is caught by the existing
    age_secret_key pattern. No local SOPS age key file
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "sops" / "age" / "keys.txt",
        home / "Library" / "Application Support" / "sops" / "age" / "keys.txt",
    ):
        if candidate.is_file():
            yield candidate


def iter_wgetrc_targets(home: Path):
    """Yield the GNU Wget startup file (~/.wgetrc).

    Per the GNU Wget manual's Startup File chapter
    (verified 2026-12-11), Wget reads the user's startup
    file at $HOME/.wgetrc (or the file named by the WGETRC
    environment variable) on every run, and its commands
    include http_passwd / passwd / proxy_passwd, which hold
    HTTP, FTP and proxy passwords in plaintext; the manual
    itself advises storing passwords in .wgetrc or .netrc
    and protecting those files with chmod. No existing
    target reached the loose home-root .wgetrc file. The
    stored password is caught by the existing
    generic_assignment pattern on the password assignment.
    No local .wgetrc existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".wgetrc"
    if candidate.is_file():
        yield candidate


def iter_authinfo_targets(home: Path):
    """Yield the plaintext authinfo file, if present."""
    candidate = home / ".authinfo"
    if candidate.is_file():
        yield candidate


def iter_fetchmail_targets(home: Path):
    """Yield the fetchmail per-user configuration file.

    Per the fetchmail documentation (Red Hat Deployment
    Guide, verified 2026-12-11), fetchmail is configured
    for each user through ~/.fetchmailrc in the user's
    home directory, and its user options hold the user
    name and password needed to authenticate against the
    mail server, in cleartext (omitting the password makes
    fetchmail prompt at startup instead). No existing
    target reached that file. The stored password is
    caught by the new fetchmail_password pattern anchored
    on the password/pass keyword. No local fetchmail
    config existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".fetchmailrc"
    if candidate.is_file():
        yield candidate


def iter_pip_targets(home: Path):
    """Yield the current and legacy per-user pip configuration files."""
    for candidate in (home / ".config" / "pip" / "pip.conf", home / ".pip" / "pip.conf"):
        if candidate.is_file():
            yield candidate


def iter_uv_targets(home: Path):
    """Yield the uv credentials store file.

    Per uv's HTTP credentials documentation
    (docs.astral.sh/uv/concepts/authentication/http/,
    verified 2026-12-14), credentials written by
    `uv auth login` are stored in a plaintext file in
    uv's state directory, e.g.
    ~/.local/share/uv/credentials/credentials.toml on
    Unix (the credentials directory defaults to
    $XDG_DATA_HOME/uv/credentials or
    $HOME/.local/share/uv/credentials and can be
    overridden with UV_CREDENTIALS_DIR). The file holds
    per-service username / password (and bearer token)
    entries in plaintext. No existing target reached
    ~/.local/share/uv. A pre-implementation probe
    confirmed the existing generic_assignment pattern
    fires on the `password = "..."` and `token = "..."`
    entries, so no dedicated pattern is needed. The
    preview native (OS keyring) backend and
    UV_CREDENTIALS_DIR overrides are out of scope. No
    local credentials directory existed on kohaku-01
    (~/.local/share/uv holds only tools/), so the
    fixture layout is documentation-based.
    """
    candidate = home / ".local" / "share" / "uv" / "credentials" / "credentials.toml"
    if candidate.is_file():
        yield candidate


def iter_dart_pub_targets(home: Path):
    """Yield the Dart pub credential store files.

    Per pub's cache-layout documentation
    (dart.googlesource.com/pub.git doc/cache_layout.md,
    verified 2026-12-14), since Dart 2.15 pub stores its
    credentials in a platform-specific config dir, not in
    the pub cache: ~/.config/dart on Linux (the
    $XDG_CONFIG_HOME/dart form when XDG_CONFIG_HOME is
    set), ~/Library/Application Support/dart on macOS
    and %APPDATA%/dart on Windows. Two plaintext JSON
    files live there: pub-credentials.json, the OAuth2
    credentials for pub.dev publishing (accessToken /
    refreshToken / tokenEndpoint / scopes / expiration),
    and pub-tokens.json, the secret tokens `dart pub
    token add` stores per third-party hosted repository.
    No existing target reached the dart config dir. A
    pre-implementation probe confirmed the existing
    generic_assignment pattern fires on the accessToken
    and refreshToken entries of pub-credentials.json and
    on the token entries of pub-tokens.json, so no
    dedicated pattern is needed. The pre-2.15 legacy
    credentials.json inside the pub cache and
    XDG_CONFIG_HOME overrides beyond the default
    ~/.config form are out of scope. No local dart
    config directory existed on kohaku-01 (no
    ~/.config/dart), so the fixture layout is
    documentation-based.
    """
    for base in (home / ".config" / "dart",
                 home / "Library" / "Application Support" / "dart",
                 home / "AppData" / "Roaming" / "dart"):
        for name in ("pub-credentials.json", "pub-tokens.json"):
            candidate = base / name
            if candidate.is_file():
                yield candidate


def iter_mailrc_targets(home: Path):
    """Yield the per-user mailrc configuration file."""
    candidate = home / ".mailrc"
    if candidate.is_file():
        yield candidate


def iter_clash_targets(home: Path):
    """Yield the per-user Clash configuration file."""
    candidate = home / ".config" / "clash" / "config.yaml"
    if candidate.is_file():
        yield candidate


def iter_kodi_targets(home: Path):
    """Yield the per-user Kodi network source passwords file."""
    candidate = home / ".kodi" / "userdata" / "passwords.xml"
    if candidate.is_file():
        yield candidate


def iter_conda_targets(home: Path):
    """Yield the per-user conda configuration file."""
    candidate = home / ".condarc"
    if candidate.is_file():
        yield candidate


def iter_nix_targets(home: Path):
    """Yield the per-user Nix configuration file."""
    candidate = home / ".config" / "nix" / "nix.conf"
    if candidate.is_file():
        yield candidate


def iter_cdsapi_targets(home: Path):
    """Yield the per-user Copernicus CDS API configuration file.

    Per the CDS API setup documentation (Copernicus
    Atmosphere / Climate Data Store "How to use the CDS
    API" pages and the cdsapi package readme, verified
    2026-12-12), the cdsapi client reads its credentials
    from ~/.cdsapirc, whose `key:` line holds the personal
    access token (legacy form `<UID>:<API key>`) in
    cleartext. No existing target reached this file. The
    stored key is caught by the cdsapi_key pattern
    anchored on the `key:` line and guarded to this exact
    path. No local .cdsapirc existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".cdsapirc"
    if candidate.is_file():
        yield candidate


def iter_ecmwfapi_targets(home: Path):
    """Yield the per-user ECMWF Web API configuration file.

    Per the ECMWF Web API documentation (ECMWF Confluence
    "Install ECMWF API Key" pages and the ecmwf-api-client
    package readme, verified 2026-12-12), the ECMWF Web API
    client reads its credentials from ~/.ecmwfapirc, a JSON
    object whose "key" field holds the API access key in
    cleartext. No existing target reached this file. The
    stored key is caught by the ecmwfapi_key pattern
    anchored on the JSON "key" line and guarded to this
    exact path. No local .ecmwfapirc existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    candidate = home / ".ecmwfapirc"
    if candidate.is_file():
        yield candidate


def iter_twurl_targets(home: Path):
    """Yield the per-user twurl configuration file.

    Per the twurl README (verified 2026-12-13), twurl
    stores the access token information from the first
    authorization in ~/.twurlrc, whose YAML profiles hold
    consumer_secret, token and secret values in cleartext
    for each authorized account. No existing target
    reached this file. The stored credentials are caught
    by the twurl_credential pattern anchored on those
    YAML lines and guarded to this exact path (the same
    lines are also caught by generic_assignment). No local
    .twurlrc existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".twurlrc"
    if candidate.is_file():
        yield candidate


def iter_cmus_targets(home: Path):
    """Yield the per-user cmus configuration files.

    Per the cmus(1) manual page (verified 2026-12-13),
    cmus reads $XDG_CONFIG_HOME/cmus/autosave (the file
    it automatically creates and overwrites on exit) and
    then $XDG_CONFIG_HOME/cmus/rc (the static per-user
    configuration file); both hold options as
    `set <option>=<value>` command lines, and the passwd
    option holds the password for TCP/IP remote control
    in cleartext. No existing target reached these
    files. The stored password is caught by the
    cmus_passwd pattern anchored on the `set passwd=`
    line and guarded to these two paths. No local cmus
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    config = home / ".config" / "cmus"
    for name in ("rc", "autosave"):
        candidate = config / name
        if candidate.is_file():
            yield candidate


def iter_ytdlp_targets(home: Path):
    """Yield the per-user yt-dlp configuration files.

    Per the yt-dlp README CONFIGURATION section
    (verified 2026-12-13), the per-user configuration
    files are $XDG_CONFIG_HOME/yt-dlp/config
    (recommended on Linux/macOS), $XDG_CONFIG_HOME/yt-dlp.conf,
    ~/yt-dlp.conf and ~/yt-dlp.conf.txt, and any
    command-line option may be placed in them, one
    option per line -- including the Authentication
    Options -p/--password, --video-password and
    --ap-password, whose values are passwords in
    cleartext. No existing target reached these files.
    The stored passwords are caught by the
    ytdlp_password pattern anchored on those option
    lines and guarded to these paths. No local yt-dlp
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "yt-dlp" / "config",
        home / ".config" / "yt-dlp.conf",
        home / "yt-dlp.conf",
        home / "yt-dlp.conf.txt",
    ):
        if candidate.is_file():
            yield candidate


def iter_mycli_targets(home: Path):
    """Yield the per-user mycli configuration files.

    Per the mycli documentation (mycli.net
    configuration / connection pages, verified
    2026-12-13), user settings live in ~/.myclirc
    (created on first launch; the XDG layout
    ~/.config/mycli/myclirc is also read), and
    server connections can be stored as DSN aliases
    in its [alias_dsn] section in the form
    mysql://user:password@host:port/db, holding the
    database password in cleartext. No existing
    target reached these files. The stored password
    is caught by the mycli_dsn_password pattern
    anchored on the DSN line and guarded to these
    paths. No local myclirc existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".myclirc",
        home / ".config" / "mycli" / "myclirc",
    ):
        if candidate.is_file():
            yield candidate


def iter_pgcli_targets(home: Path):
    """Yield the per-user pgcli configuration file.

    Per the pgcli configuration documentation
    (pgcli.com/config, verified 2026-12-13), user
    settings live in ~/.config/pgcli/config (created
    on first launch), and server connections can be
    stored as DSN aliases in its [alias_dsn] section
    in the form postgresql://user:password@host:port/db,
    holding the database password in cleartext. No
    existing target reached this file. The stored
    password is caught by the pgcli_dsn_password
    pattern anchored on the DSN line and guarded to
    this path. No local pgcli config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "pgcli" / "config"
    if candidate.is_file():
        yield candidate


def iter_harlequin_targets(home: Path):
    """Yield the per-user Harlequin configuration file.

    Per the Harlequin documentation (harlequin.sh,
    verified 2026-12-13), Harlequin searches the home
    directory for a file called .harlequin.toml, and
    its [profiles.*] sections can carry adapter options
    including a database password in cleartext. No
    existing target reached this file. The stored
    password is caught by the harlequin_password
    pattern anchored on the bare `password` assignment
    line and guarded to this path. No local Harlequin
    config existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".harlequin.toml"
    if candidate.is_file():
        yield candidate


def iter_sq_targets(home: Path):
    """Yield the per-user sq configuration file.

    Per the sq documentation (sq.io/docs/config,
    verified 2026-12-13), sq stores its main config in
    a sq.yml file in its config dir, which is
    ~/.config/sq on Linux, and per sq.io/docs/source a
    source's location can be a database connection
    string holding a password in cleartext in the URL
    userinfo. No existing target reached this file.
    The stored password is caught by the sq_dsn_password
    pattern anchored on the `location:` line and guarded
    to this path. No local sq config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "sq" / "sq.yml"
    if candidate.is_file():
        yield candidate


def iter_usql_targets(home: Path):
    """Yield the per-user usql configuration file.

    Per the usql documentation (github.com/xo/usql
    README, Configuration section, verified
    2026-12-13), usql reads a YAML config file at
    ~/.config/usql/config.yaml on Linux (when
    XDG_CONFIG_HOME is unset), and named connections
    under `connections:` can be DSN strings holding a
    password in cleartext in the URL userinfo. No
    existing target reached this file. The stored
    password is caught by the usql_dsn_password
    pattern anchored on the connection-entry line and
    guarded to this path. No local usql config existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "usql" / "config.yaml"
    if candidate.is_file():
        yield candidate


def iter_meli_targets(home: Path):
    """Yield the per-user meli configuration file.

    Per the meli documentation (meli.conf(5),
    verified 2026-12-13), meli reads a plain-text
    TOML config file at $XDG_CONFIG_HOME/meli/
    config.toml (~/.config/meli/config.toml when
    XDG_CONFIG_HOME is unset), and an account's
    `server_password` option can hold the mail
    server password in cleartext. No existing target
    reached this file. The stored password is caught
    by the meli_server_password pattern anchored on
    the option line and guarded to this path. No
    local meli config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".config" / "meli" / "config.toml"
    if candidate.is_file():
        yield candidate


def iter_senpai_targets(home: Path):
    """Yield the per-user senpai configuration file.

    Per the senpai documentation (senpai(1) and
    senpai(5), verified 2026-12-13), senpai reads
    an scfg config file at $XDG_CONFIG_HOME/senpai/
    senpai.scfg (~/.config/senpai/senpai.scfg when
    XDG_CONFIG_HOME is unset), and its `password`
    directive holds the SASL authentication
    password directly in plaintext (password-cmd is
    the documented alternative). No existing target
    reached this file. The stored password is
    caught by the senpai_password pattern anchored
    on the directive line and guarded to this
    path. No local senpai config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "senpai" / "senpai.scfg"
    if candidate.is_file():
        yield candidate


def iter_sylpheed_targets(home: Path):
    """Yield the per-user Sylpheed account configuration files.

    Per the Sylpheed FAQ (verified 2026-12-13),
    Sylpheed creates its configuration files under
    ~/.sylpheed-2.0/ and accountrc holds the
    settings for POP/IMAP/NNTP accounts; the
    legacy ~/.sylpheed/accountrc location is named
    by the sylpheed-claws(1) manual page. The
    password is stored in plaintext in the
    Sylpheed configuration file, under the
    accountrc key "password". No existing target
    reached either file. The stored password is
    caught by the sylpheed_password pattern
    anchored on the password assignment line and
    guarded to these two paths. No local Sylpheed
    config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".sylpheed-2.0" / "accountrc",
        home / ".sylpheed" / "accountrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_slrn_targets(home: Path):
    """Yield the per-user slrn configuration file.

    Per the slrn reference manual (verified
    2026-12-13), slrn's personal configuration
    file is ~/.slrnrc in the home directory, and
    its `nnrpaccess host username password`
    command holds the NNTP server password in
    cleartext (the manual warns the password is
    left written on disk unless it is set to an
    empty string so slrn prompts instead). No
    existing target reached this file. The stored
    password is caught by the slrn_password
    pattern anchored on the command line and
    guarded to this path. No local .slrnrc existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".slrnrc"
    if candidate.is_file():
        yield candidate


def iter_bip_targets(home: Path):
    """Yield the per-user bip IRC proxy configuration file.

    Per the bip.conf(5) man page (verified
    2026-12-13), bip's configuration file is
    ~/.bip/bip.conf (bipdir defaults to
    $HOME/.bip), and the connection
    sub-section's password option is the IRC
    server password sent upon connection,
    stored as a quoted string terminated with
    a semicolon (the sasl_password option
    holds the connection's SASL password in
    the same shape). No existing target
    reached this file. The stored password is
    caught by the bip_password pattern
    anchored on the quoted assignment shape
    and guarded to this path. No local
    .bip/bip.conf existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".bip" / "bip.conf"
    if candidate.is_file():
        yield candidate


def iter_pan_targets(home: Path):
    """Yield the per-user Pan news server file.

    Per the pan(1) man page (verified
    2026-12-13), Pan's user data directory
    PAN_HOME defaults to $HOME/.pan2, and Pan
    stores each news server in servers.xml in
    that directory, whose <password> element
    holds the server password in cleartext when
    the desktop keyring is not used (with
    keyring storage the element instead holds
    the placeholder HANDLED_BY_GNOME_KEYRING).
    No existing target reached this file. The
    stored password is caught by the
    pan_password pattern anchored on the
    <password> element and guarded to this
    path. No local .pan2/servers.xml existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".pan2" / "servers.xml"
    if candidate.is_file():
        yield candidate


def iter_tin_targets(home: Path):
    """Yield the per-user tin NNTP authentication file.

    Per the tin documentation (tin(1) / tin(5)
    and the tin AUTHINFO authentication note,
    verified 2026-12-13), tin reads ~/.newsauth
    in the home directory, whose lines have the
    shape `nntpserver password [user]`, so the
    NNTP server password is held in cleartext as
    the second field (tin warns when the file
    permissions are not 0600 but still uses it).
    No existing target reached this file. The
    stored password is caught by the tin_password
    pattern anchored on the line shape and
    guarded to this path. No local .newsauth
    existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".newsauth"
    if candidate.is_file():
        yield candidate


def iter_httpie_targets(home: Path):
    """Yield HTTPie session files under ~/.config/httpie/sessions."""
    sessions = home / ".config" / "httpie" / "sessions"
    for path in _iter_tree(sessions):
        if path.name == "session.json":
            yield path


def iter_xh_targets(home: Path):
    """Yield named xh session JSON files."""
    sessions = home / ".config" / "xh" / "sessions"
    for path in _iter_tree(sessions):
        if len(path.relative_to(sessions).parts) == 2 and path.suffix == ".json":
            yield path


def iter_cloudflared_targets(home: Path):
    """Yield top-level cloudflared tunnel credential JSON files."""
    for candidate in (home / ".cloudflared").glob("*.json"):
        if candidate.is_file():
            yield candidate


def iter_remmina_targets(home: Path):
    """Yield top-level Remmina connection files."""
    for candidate in sorted((home / ".local" / "share" / "remmina").glob("*.remmina")):
        if candidate.is_file():
            yield candidate


def iter_dbeaver_targets(home: Path):
    """Yield credential stores and data-source files in DBeaver workspaces.

    Per the DBeaver data-sources.json reference (verified 2026-12-14),
    each connection object in the sibling ``data-sources.json`` carries a
    ``save-password`` boolean: when true, the connection's credentials are
    stored in the workspace's encrypted credentials file. Both files live
    in ``workspace6/<project>/.dbeaver`` under the DBeaverData roots.
    """
    roots = [
        home / ".local" / "share" / "DBeaverData",
        home / "Library" / "DBeaverData",
        home / "AppData" / "Roaming" / "DBeaverData",
    ]
    if os.name == "nt" and home.resolve() == Path.home().resolve() and os.environ.get("APPDATA"):
        roots.append(Path(os.environ["APPDATA"]) / "DBeaverData")
    seen: set[Path] = set()
    for root in roots:
        project_dirs = sorted((root / "workspace6").glob("*/.dbeaver"))
        for project_dir in project_dirs:
            for name in ("credentials-config.json", "data-sources.json"):
                candidate = project_dir / name
                if candidate.is_file() and candidate not in seen:
                    seen.add(candidate)
                    yield candidate


def iter_sentinelhub_targets(home: Path):
    """Yield the per-user Sentinel Hub configuration file.

    Per the sentinelhub-py configuration documentation
    (verified 2026-12-12), the client reads its OAuth
    credentials from ~/.config/sentinelhub/config.toml,
    whose profile sections hold sh_client_secret in
    cleartext. No existing target reached this file. The
    stored secret is caught by the sentinelhub_client_secret
    pattern anchored on the sh_client_secret TOML line and
    guarded to this exact path. No local config.toml existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "sentinelhub" / "config.toml"
    if candidate.is_file():
        yield candidate


def iter_mpd_targets(home: Path):
    """Yield the per-user MPD configuration files.

    Per the mpd.conf(5) manual (verified 2026-12-13),
    MPD searches for its configuration first at
    $XDG_CONFIG_HOME/mpd/mpd.conf (usually
    ~/.config/mpd/mpd.conf), then at ~/.mpdconf, then
    at ~/.mpd/mpd.conf. The password parameter in
    those files holds an access password in cleartext
    in the form "password@permissions". No existing
    target reached these files. The stored password
    is caught by the mpd_password pattern anchored on
    the quoted password@permissions line and guarded
    to these exact paths. No local mpd.conf existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "mpd" / "mpd.conf",
        home / ".mpdconf",
        home / ".mpd" / "mpd.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_ncmpc_targets(home: Path):
    """Yield the per-user ncmpc configuration files.

    Per the ncmpc(1) manual page (verified 2026-12-13),
    ncmpc reads its user configuration file from
    $XDG_CONFIG_HOME/ncmpc/config (usually
    ~/.config/ncmpc/config; older versions used
    ~/.ncmpc/config), and the password option holds the
    password used to connect to MPD in cleartext in that
    file. No existing target reached either file. The
    stored password is caught by the ncmpc_password
    pattern anchored on the password assignment line and
    guarded to these two paths. No local ncmpc config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "ncmpc" / "config",
        home / ".ncmpc" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_ncmpcpp_targets(home: Path):
    """Yield the per-user ncmpcpp configuration files.

    Per the ncmpcpp(1) manual page (verified 2026-12-13),
    ncmpcpp reads its settings from
    $XDG_CONFIG_HOME/ncmpcpp/config and $HOME/.ncmpcpp/config,
    and the mpd_password option holds the password used to
    authenticate to MPD in cleartext in that file (values
    may be quoted or unquoted). No existing target reached
    either file. The stored password is caught by the
    ncmpcpp_mpd_password pattern anchored on the
    mpd_password assignment line and guarded to these two
    paths. No local ncmpcpp config existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "ncmpcpp" / "config",
        home / ".ncmpcpp" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_pianobar_targets(home: Path):
    """Yield the per-user pianobar configuration file.

    Per the pianobar(1) manual page (verified 2026-12-13),
    pianobar reads its per-user configuration from
    $XDG_CONFIG_HOME/pianobar/config (usually
    ~/.config/pianobar/config), and the password option
    holds the pandora.com password in plain text there
    (a password_command option can supply it from a
    command instead, in which case no password line is
    present). No existing target reached this file. The
    stored password is caught by the pianobar_password
    pattern anchored on the password assignment line and
    guarded to this path. No local pianobar config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "pianobar" / "config"
    if candidate.is_file():
        yield candidate


def iter_vdirsyncer_targets(home: Path):
    """Yield the per-user vdirsyncer configuration files.

    Per the vdirsyncer documentation (verified
    2026-12-13), the default configuration file is
    looked up at ~/.vdirsyncer/config and at
    $XDG_CONFIG_HOME/vdirsyncer/config (normally
    ~/.config/vdirsyncer/config), and storage sections
    for CalDAV/CardDAV servers carry the account
    password in plain text as password = "secret"
    (password.fetch exists precisely to avoid storing
    it in cleartext). No existing target reached either
    file. The stored password is caught by the
    vdirsyncer_password pattern anchored on the
    password assignment with a double-quoted value and
    guarded to these two paths. No local vdirsyncer
    config existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    for candidate in (
        home / ".config" / "vdirsyncer" / "config",
        home / ".vdirsyncer" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_curlrc_targets(home: Path):
    """Yield the curl default config files.

    Per the curl(1) man page (verified 2026-12-13),
    curl checks for a default config file at
    $CURL_HOME/.curlrc, then $XDG_CONFIG_HOME/curlrc,
    then $HOME/.curlrc, and each line of that file is
    a command-line option; the documented -u/--user
    option takes <user:password>, so a user or
    proxy-user line holds the password in plain text.
    No existing target reached either file. The stored
    password is caught by the curlrc_password pattern
    anchored on the user/proxy-user option and guarded
    to these paths. No local curlrc existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".curlrc",
        home / ".config" / "curlrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_taskwarrior_targets(home: Path):
    """Yield the per-user Taskwarrior configuration file.

    Per the taskrc(5) man page (verified 2026-12-13),
    Taskwarrior obtains its configuration from
    $HOME/.taskrc, and the taskd.credentials setting
    holds <organization>/<user>/<key> for the
    Taskserver, where the key segment is a private
    key (shown as a UUID in the task-sync(5)
    examples). No existing target reached that file.
    The stored key is caught by the
    taskd_credentials_key pattern anchored on the
    taskd.credentials assignment and guarded to this
    path. No local .taskrc existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".taskrc"
    if candidate.is_file():
        yield candidate


def iter_poezio_targets(home: Path):
    """Yield the per-user poezio configuration file.

    Per the poezio(1) man page (verified 2026-12-13),
    the default configuration file is
    ~/.config/poezio/poezio.cfg, and the shipped
    default_config.cfg carries the XMPP account
    password in plain text as a bare
    password = <value> line (leaving it empty means
    the password is asked at each startup, and
    eval_password exists as the alternative). No
    existing target reached that file. The stored
    password is caught by the poezio_password
    pattern anchored on the bare password assignment
    at line start and guarded to this path. No local
    poezio config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".config" / "poezio" / "poezio.cfg"
    if candidate.is_file():
        yield candidate


def iter_fdm_targets(home: Path):
    """Yield the per-user fdm configuration file.

    Per the fdm(1) manual page (verified 2026-12-13),
    the default configuration file is ~/.fdm.conf
    (/etc/fdm.conf is the system-wide fallback, outside
    the per-user home scan), and fdm.conf(5) defines
    POP3/IMAP accounts with a userpass element whose
    pass value is the mail account password in plain
    text (fdm falls back to ~/.netrc only when no pass
    is given, and the netrc target covers that file).
    No existing target reached this file. The stored
    password is caught by the fdm_password pattern
    anchored on the pass keyword with a double-quoted
    value and guarded to this path. No local fdm config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".fdm.conf"
    if candidate.is_file():
        yield candidate


def iter_sublime_music_targets(home: Path):
    """Yield the per-user Sublime Music configuration file.

    Per the sublime-music(1) manual page (verified
    2026-12-13), the configuration file defaults to
    ~/.config/sublime-music/config.json. The adapter
    ConfigurationStore source shows secrets are stored
    in that JSON as [storage_type, value] lists, and
    with the "plaintext" storage type (used when no
    system keyring is available) the value is the
    server password itself. No existing target reached
    this file. The stored password is caught by the
    sublime_music_plaintext_secret pattern anchored on
    the ["plaintext", "..."] list shape and guarded to
    this exact path. No local config.json existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "sublime-music" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_mopidy_targets(home: Path):
    """Yield the per-user Mopidy configuration file.

    Per the Mopidy configuration documentation and the
    Mopidy-Spotify extension documentation (verified
    2026-12-13), a user-level Mopidy install reads
    ~/.config/mopidy/mopidy.conf, whose extension
    sections (for example [spotify], [scrobbler] and
    [mpd]) hold account passwords in cleartext on
    `password` lines, alongside values such as the
    Spotify `client_secret`. No existing target reached
    this file. The stored password is caught by the
    mopidy_password pattern anchored on the bare
    `password` assignment line and guarded to this
    exact path. No local mopidy.conf existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "mopidy" / "mopidy.conf"
    if candidate.is_file():
        yield candidate


def iter_mongosh_targets(home: Path):
    """Yield the MongoDB Shell (mongosh) command history file.

    Per MongoDB's official mongosh documentation
    (verified 2026-12-13), the shell persists every
    command the user types to
    ~/.mongodb/mongosh/mongosh_repl_history on macOS
    and Linux. Commands are stored verbatim, so a
    connection made inside the shell with an embedded
    credential -- Mongo("mongodb://user:password@host")
    or connect("mongodb+srv://user:password@host") --
    leaves the password in plaintext in that file. No
    existing target reached it. The embedded password
    is caught by the existing database_connection_url
    pattern; a pre-implementation probe confirmed that
    pattern is the only one that fires on such a line.
    The per-session <LogID>_log files are left out of
    scope: mongosh redacts credentials in its logs, so
    only the history file is a documented plaintext
    leftover. No local mongosh history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".mongodb" / "mongosh" / "mongosh_repl_history"
    if candidate.is_file():
        yield candidate


def iter_dbshell_history_targets(home: Path):
    """Yield the legacy mongo shell command history file.

    Per MongoDB's mongo shell documentation (the
    mongo Shell Quick Reference in the MongoDB
    manual, verified 2026-12-15), command history
    for the legacy mongo shell is stored in the
    ~/.dbshell file. Commands are stored verbatim,
    so a connection made inside the shell with an
    embedded credential -- Mongo("mongodb://user:
    password@host") or connect("mongodb+srv://
    user:password@host") -- leaves the password in
    plaintext in that file. No existing target
    reached it (the mongosh target reads the
    distinct ~/.mongodb/mongosh/mongosh_repl_history
    file of the newer shell). The embedded password
    is caught by the existing
    database_connection_url pattern; a
    pre-implementation probe confirmed that pattern
    fires on both the Mongo() and connect() lines at
    this path (the db.auth("user", "password")
    argument form is not matched by any existing
    pattern and is out of scope). No local .dbshell
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".dbshell"
    if candidate.is_file():
        yield candidate


def iter_flink_sql_history_targets(home: Path):
    """Yield the Apache Flink SQL Client command history file.

    Per the Apache Flink SQL Client documentation
    (verified 2026-12-15), the SQL Client's
    -hist/--history option names the file the
    command history is saved into, and when it is
    not specified one is auto-generated under the
    user's home directory; the SQL Client source
    names that default file .flink-sql-history in
    the home directory. Statements are stored
    verbatim, so a CREATE TABLE statement typed in
    a session whose WITH clause carries a connector
    password -- 'password' = '...' in the jdbc
    connector properties -- leaves that password in
    plaintext in that file. No existing target
    reached it. The password property is caught by
    the existing generic_assignment pattern; a
    pre-implementation probe confirmed that pattern
    fires on such a CREATE TABLE line at this path
    (and that database_connection_url fires on a
    jdbc URL with embedded userinfo at this path).
    No local .flink-sql-history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".flink-sql-history"
    if candidate.is_file():
        yield candidate


def iter_impala_history_targets(home: Path):
    """Yield the Apache Impala shell command history file.

    Per the Apache Impala Shell Command Reference
    (impala.apache.org, verified 2026-12-15), the
    shell's history command maintains an enumerated
    cross-session command history, and that history
    is stored in the ~/.impalahistory file in the
    user's home directory. Statements are stored
    verbatim, so a CREATE EXTERNAL TABLE statement
    typed in a session whose JDBC TBLPROPERTIES
    carry a jdbc.password leaves that password in
    plaintext in that file. The existing impala-shell
    target reaches only the ~/.impalarc config file,
    not this history file. The jdbc.password property
    is caught by the existing generic_assignment
    pattern; a pre-implementation probe confirmed
    that pattern fires on such a CREATE EXTERNAL
    TABLE line at this path (and that
    database_connection_url fires on a jdbc URL with
    embedded userinfo at this path), while ordinary
    statements do not fire. No local .impalahistory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".impalahistory"
    if candidate.is_file():
        yield candidate


def iter_jboss_cli_history_targets(home: Path):
    """Yield the WildFly / JBoss CLI command history file.

    Per the WildFly documentation (Command Line
    Interface, docs.jboss.org / docs.wildfly.org,
    verified 2026-12-15), command (and operation
    request) history is enabled by default, is kept
    both in memory and in a file on disk so it is
    preserved between CLI sessions, and the history
    file is named .jboss-cli-history and is
    automatically created in the user's home
    directory. Commands are stored verbatim, so a
    high-level command such as data-source add with
    a --password argument, or an operation request
    carrying a password attribute, leaves that
    password in plaintext in that file. No existing
    target reached ~/.jboss-cli-history. The
    password is caught by the existing
    generic_assignment pattern; a pre-implementation
    probe confirmed that pattern fires on such
    data-source / operation lines at this path,
    while ordinary commands do not fire. No local
    .jboss-cli-history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".jboss-cli-history"
    if candidate.is_file():
        yield candidate


def iter_ksh_history_targets(home: Path):
    """Yield the KornShell (ksh) command history file.

    Per the Korn Shell documentation (the HISTFILE
    variable in the Korn Shell manual, and IBM's AIX
    Korn Shell command history documentation,
    verified 2026-12-15), ksh saves the commands
    entered at the terminal to a history file; the
    file named by HISTFILE is used when it is set,
    and when HISTFILE is not set (or not writable)
    the default is $HOME/.sh_history. Commands are
    stored as entered, so an assignment typed at the
    prompt such as DB_PASSWORD=..., or a command
    line carrying a password=... argument, leaves
    that password in plaintext in that file. No
    existing target reached ~/.sh_history. The
    password is caught by the existing
    generic_assignment pattern; a pre-implementation
    probe confirmed that pattern fires on such
    assignment / password lines at this path, while
    ordinary commands do not fire. No local
    .sh_history existed on kohaku-01, so the fixture
    layout is documentation-based (a custom HISTFILE
    location is out of scope, as with the other
    shell history targets).
    """
    candidate = home / ".sh_history"
    if candidate.is_file():
        yield candidate


def iter_cbq_history_targets(home: Path):
    """Yield the Couchbase cbq shell history file.

    Per the Couchbase cbq shell documentation
    (docs.couchbase.com, the cbq command-line shell
    for SQL++, verified 2026-12-15), the cbq shell
    stores the history for every session: all the
    commands executed in a session are stored in
    history, and by default history is stored in
    ~/.cbq_history (the name can be changed with
    the HISTFILE session parameter). Commands are
    stored as entered, so a CREATE USER ... WITH
    PASSWORD '...' statement typed in a session
    leaves that account password in plaintext in
    that file. No existing target reached
    ~/.cbq_history (the separate cbsh target covers
    the Couchbase Shell config under ~/.cbsh, a
    different tool). The password is caught by the
    existing fetchmail_password pattern; a
    pre-implementation probe confirmed that pattern
    fires on a CREATE USER ... WITH PASSWORD line
    at this path, while ordinary queries do not
    fire. No local .cbq_history existed on
    kohaku-01, so the fixture layout is
    documentation-based (a custom HISTFILE location
    is out of scope).
    """
    candidate = home / ".cbq_history"
    if candidate.is_file():
        yield candidate


def iter_rabbitmqadmin_targets(home: Path):
    """Yield the rabbitmqadmin configuration file.

    Per the RabbitMQ management CLI documentation
    (rabbitmq.com/docs/management-cli and the
    rabbitmqadmin v2 documentation, verified
    2026-12-15), rabbitmqadmin (the command-line
    client for the RabbitMQ HTTP API) reads node
    connection settings from a configuration file
    whose default path is $HOME/.rabbitmqadmin.conf
    (overridable with --config /
    RABBITMQADMIN_CONFIG_FILE_PATH). Each node
    section can carry a plaintext password: the
    original INI-style example in the rabbitmqadmin
    help text shows `password = guest` inside a
    [host_normal] section, and the v2 TOML format
    keeps the same per-node password field (its
    config_file show command masks passwords by
    default, i.e. they are stored in the file).
    No existing target reached
    ~/.rabbitmqadmin.conf. The password is caught
    by the existing generic_assignment pattern; a
    pre-implementation probe confirmed that pattern
    fires on the password line (both the bare INI
    form and the quoted TOML form) at this path,
    while the hostname / port / username / vhost
    lines do not fire. No local .rabbitmqadmin.conf
    existed on kohaku-01, so the fixture layout is
    documentation-based (a custom --config location
    is out of scope).
    """
    candidate = home / ".rabbitmqadmin.conf"
    if candidate.is_file():
        yield candidate


def iter_python_history_targets(home: Path):
    """Yield the Python interactive interpreter history file.

    Per the Python documentation for the site and
    readline modules (verified 2026-12-14), when
    Python is run in interactive mode the default
    readline configuration uses ~/.python_history
    as the history save file, and interactive lines
    are stored there verbatim. A connection string
    with an embedded password typed at the REPL --
    psycopg2.connect('postgres://user:password@host/db')
    -- or an API key assigned to a variable therefore
    leaves the credential in plaintext in that file.
    No existing target reached ~/.python_history. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default history path is
    scanned. No local .python_history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".python_history"
    if candidate.is_file():
        yield candidate


def iter_bpython_history_targets(home: Path):
    """Yield the bpython session history file.

    Per the bpython configuration documentation
    (the bpython-config(5) man page, verified
    2026-12-15), the hist_file option -- the file
    bpython saves its session history to -- defaults
    to ~/.pythonhist, and entered lines are stored
    there verbatim. A connection string with an
    embedded password typed at the bpython prompt --
    psycopg2.connect('postgres://user:password@host/db')
    -- or an API key assigned to a variable therefore
    leaves the credential in plaintext in that file.
    The existing python-history target reaches only
    ~/.python_history (with an underscore), so no
    existing target reached ~/.pythonhist. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines at
    that path (and that ordinary lines do not fire).
    Only the documented default history path is
    scanned (a custom hist_file override is out of
    scope). No local .pythonhist existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".pythonhist"
    if candidate.is_file():
        yield candidate


def iter_ptpython_history_targets(home: Path):
    """Yield the ptpython session history files.

    Per the ptpython source (prompt-toolkit/ptpython,
    src/ptpython/entry_points/run_ptpython.py,
    get_config_and_history_file, verified 2026-12-15),
    the history file defaults to a file named history
    inside the appdirs user data directory for ptpython
    (on Linux ~/.local/share/ptpython/history); when the
    legacy ~/.ptpython/history file exists it is used
    instead (and ptpython warns that it is deprecated).
    Entered lines are stored verbatim, so a connection
    string with an embedded password typed at the
    ptpython prompt --
    psycopg2.connect('postgres://user:password@host/db')
    -- or an API key assigned to a variable leaves the
    credential in plaintext in one of those files. No
    existing target reached either path. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines at
    those paths (and that ordinary lines do not fire).
    Only the documented default and legacy history
    paths are scanned (a --history-file override is out
    of scope). No local ptpython history existed on
    kohaku-01, so the fixture layout is source-based.
    """
    for candidate in (
        home / ".local" / "share" / "ptpython" / "history",
        home / ".ptpython" / "history",
    ):
        if candidate.is_file():
            yield candidate


def iter_node_history_targets(home: Path):
    """Yield the Node.js REPL history file.

    Per the Node.js REPL documentation (verified
    2026-12-14), by default the REPL persists
    history between sessions by saving inputs to a
    .node_repl_history file in the user's home
    directory (NODE_REPL_HISTORY can override the
    path and NODE_REPL_HISTORY="" disables it).
    Inputs are stored verbatim, so a connection
    string with an embedded password assigned at
    the REPL -- const url =
    'postgres://user:password@host/db' -- or an API
    key assigned to a variable leaves the credential
    in plaintext in that file. No existing target
    reached ~/.node_repl_history. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default history path is
    scanned.
    """
    candidate = home / ".node_repl_history"
    if candidate.is_file():
        yield candidate


def iter_bun_repl_history_targets(home: Path):
    """Yield the Bun REPL history file.

    Per the Bun REPL documentation (oven-sh/bun,
    docs/runtime/repl.mdx, verified 2026-12-15),
    the REPL automatically saves history to
    ~/.bun_repl_history (up to 1000 entries) and
    loads it at the start of each session, with
    entered lines stored verbatim. A connection
    string with an embedded password typed at the
    Bun prompt -- const conn = new
    URL('postgres://user:password@host/db') -- or
    an API key assigned to a variable therefore
    leaves the credential in plaintext in that
    file. The existing node-history target reaches
    only ~/.node_repl_history, so no existing
    target reached ~/.bun_repl_history. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at that path (and that ordinary lines do not
    fire). Only the documented default history
    path is scanned. No local .bun_repl_history
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".bun_repl_history"
    if candidate.is_file():
        yield candidate


def iter_deno_repl_history_targets(home: Path):
    """Yield the Deno REPL history files.

    Per the Deno documentation (docs.deno.com,
    runtime/reference/cli/repl and
    runtime/reference/env_variables, verified
    2026-12-15), the REPL stores its history by
    default in a file named deno_history.txt inside
    DENO_DIR; DENO_DIR defaults to ~/.cache/deno on
    Linux, ~/Library/Caches/deno on macOS and
    %LOCALAPPDATA%/deno on Windows, and the
    DENO_REPL_HISTORY variable can move the file
    (an override is out of scope). Entered lines
    are stored verbatim, so a connection string
    with an embedded password typed at the Deno
    prompt -- const conn = new
    URL('postgres://user:password@host/db') -- or
    an API key assigned to a variable leaves the
    credential in plaintext in that file. The
    existing deno_deploy_token pattern matches
    token values wherever they appear, but no
    existing target reached deno_history.txt at
    any of the three default locations. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at all three paths (and that ordinary lines do
    not fire). Only the documented default history
    paths are scanned. No local deno_history.txt
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".cache" / "deno" / "deno_history.txt",
        home / "Library" / "Caches" / "deno" / "deno_history.txt",
        home / "AppData" / "Local" / "deno" / "deno_history.txt",
    ):
        if candidate.is_file():
            yield candidate


def iter_irb_history_targets(home: Path):
    """Yield the Ruby IRB history file.

    Per the Ruby IRB documentation (verified
    2026-12-14), by default IRB stores up to 1000
    input commands in IRB.conf[:HISTORY_FILE],
    which defaults to ~/.irb_history. Inputs are
    stored verbatim, so a connection string with
    an embedded password assigned at IRB -- conn =
    'postgres://user:password@host/db' -- or an API
    key assigned to a constant leaves the credential
    in plaintext in that file. No existing target
    reached ~/.irb_history. A pre-implementation
    probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default history path is
    scanned.
    """
    candidate = home / ".irb_history"
    if candidate.is_file():
        yield candidate


def iter_julia_history_targets(home: Path):
    """Yield the Julia REPL history file.

    Per the Julia REPL documentation (verified
    2026-12-14), all executed commands in the Julia
    REPL are logged into ~/.julia/logs/repl_history.jl
    along with a timestamp and the current REPL mode
    (JULIA_HISTORY can override the location). Inputs
    are stored verbatim, so a connection string with
    an embedded password assigned at the REPL -- conn =
    "postgres://user:password@host/db" -- or an API
    key assigned to a variable leaves the credential
    in plaintext in that file. No existing target
    reached ~/.julia/logs/repl_history.jl. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default history path is
    scanned.
    """
    candidate = home / ".julia" / "logs" / "repl_history.jl"
    if candidate.is_file():
        yield candidate


def iter_r_history_targets(home: Path):
    """Yield the R interactive-session history file.

    Per the R documentation for loadhistory/savehistory
    (utils package, verified 2026-12-14), on Unix-alikes
    the readline history mechanism is controlled by
    R_HISTFILE, whose default value is ".Rhistory", and
    the history is loaded/saved at the beginning/end of
    a session when requested; commands are stored
    verbatim. When R is started from the home directory
    (the common case) that file is ~/.Rhistory. A
    connection string with an embedded password or an
    API key assignment typed at the R prompt therefore
    leaves the credential in plaintext there. No
    existing target reached ~/.Rhistory. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default filename at the home
    directory is scanned (R_HISTFILE overrides and
    per-working-directory .Rhistory files are out of
    scope).
    """
    candidate = home / ".Rhistory"
    if candidate.is_file():
        yield candidate


def iter_pry_history_targets(home: Path):
    """Yield the Pry (Ruby REPL) history file.

    Per the Pry project's customization wiki (verified
    2026-12-14), Pry.config.history_file defaults to
    ~/.pry_history, history saving defaults to on, and
    inputs are appended to that file as they are
    entered. A connection string with an embedded
    password or an API key assignment typed at the Pry
    prompt (Pry is the standard Rails console REPL)
    therefore leaves the credential in plaintext there.
    No existing target reached ~/.pry_history (the
    irb-history target reads ~/.irb_history only). A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default filename at the home
    directory is scanned (history_file overrides are
    out of scope).
    """
    candidate = home / ".pry_history"
    if candidate.is_file():
        yield candidate


def iter_yacas_history_targets(home: Path):
    """Yield the Yacas history file.

    Per the Yacas function reference (HistorySize,
    verified 2026-12-16), when exiting, yacas saves the
    command line history to ~/.yacas_history (by default
    only the last 50 lines). Input lines are saved as
    entered, so a connection string with an embedded
    password or an API key assignment typed at the Yacas
    prompt therefore leaves the credential in plaintext
    there. No existing target reached ~/.yacas_history.
    A pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn := "postgres://..."` line and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Yacas input
    does not fire. Only the documented default filename
    at the home directory is scanned.
    """
    candidate = home / ".yacas_history"
    if candidate.is_file():
        yield candidate


def iter_qalc_history_targets(home: Path):
    """Yield the Qalculate! qalc history files.

    Per the qalc source (Qalculate/libqalculate
    src/qalc.cc, load_preferences / save_history,
    verified 2026-12-16), the readline history is read
    from and written to qalc.history inside the local
    state directory: $XDG_STATE_HOME/qalculate, or
    ~/.local/state/qalculate when XDG_STATE_HOME is
    unset. If that file does not exist, a legacy file
    of the same name in the local data directory
    (~/.local/share/qalculate) is read instead and
    moved to the state directory. Input lines are
    saved as entered, so a connection string with an
    embedded password or an API key assignment typed
    at the qalc prompt therefore leaves the credential
    in plaintext there. No existing target reached
    either path. A pre-implementation probe confirmed
    the existing database_connection_url pattern fires
    on a `dsn = "postgres://..."` line and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary qalc input
    (arithmetic, unit conversion) does not fire. Only
    the two source-documented locations are scanned
    (Qalculate's QALCULATE_USER_DIR / XDG_STATE_HOME
    overrides are out of scope).
    """
    for candidate in (home / ".local" / "state" / "qalculate" / "qalc.history",
                      home / ".local" / "share" / "qalculate" / "qalc.history"):
        if candidate.is_file():
            yield candidate


def iter_csi_history_targets(home: Path):
    """Yield the CHICKEN Scheme csi history files.

    Per the CHICKEN manual (Using the interpreter) and
    the readline egg documentation (verified
    2026-12-16), csi does not save history natively,
    but with the readline / breadline eggs the session
    history is installed to a file in the home
    directory: the documented gnu-readline example
    uses ~/.csi.history (gnu-history-install-file-
    manager), and the breadline example and rlwrap
    csi use ~/.csi_history. Input lines are saved as
    entered, so a connection string with an embedded
    password or an API key assignment typed at the
    csi prompt therefore leaves the credential in
    plaintext there. No existing target reached
    either path. A pre-implementation probe confirmed
    the existing database_connection_url pattern fires
    on a `dsn = "postgres://..."` line and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Scheme
    input does not fire. Only the two documented
    home-directory locations are scanned (user-chosen
    custom history paths are out of scope).
    """
    for candidate in (home / ".csi.history",
                      home / ".csi_history"):
        if candidate.is_file():
            yield candidate


def iter_gosh_history_targets(home: Path):
    """Yield the Gauche Scheme gosh history file.

    Per the Gauche Users' Reference (Invoking Gosh and
    Interactive development, verified 2026-12-16),
    the gosh REPL saves its input history by default
    to ~/.gosh_history; the GAUCHE_HISTORY_FILE
    environment variable can override the location
    (custom locations are out of scope). Input lines
    are saved as entered, so a connection string with
    an embedded password or an API key assignment
    typed at the gosh prompt therefore leaves the
    credential in plaintext there. No existing target
    reached that path. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a `dsn = "postgres://..."` line
    and the generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Scheme
    input does not fire. Only the documented default
    home-directory location is scanned.
    """
    candidate = home / ".gosh_history"
    if candidate.is_file():
        yield candidate


def iter_hy_history_targets(home: Path):
    """Yield the Hy REPL history file.

    Per Hy's own documentation (docs/env_var.rst in
    hylang/hy, verified 2026-12-16), the HY_HISTORY
    environment variable is the path to which REPL
    input history will be saved, and it defaults to
    ~/.hy-history; hy/completer.py loads and saves
    that file through readline (custom HY_HISTORY
    locations are out of scope). Input lines are
    saved as entered, so a connection string with
    an embedded password or an API key assignment
    typed at the Hy prompt therefore leaves the
    credential in plaintext there. No existing
    target reached that path. A pre-implementation
    probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn = "postgres://..."` line and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Hy
    input does not fire. Only the documented
    default home-directory location is scanned.
    """
    candidate = home / ".hy-history"
    if candidate.is_file():
        yield candidate


def iter_macaulay2_history_targets(home: Path):
    """Yield the Macaulay2 history files.

    Per Macaulay2's own documentation (the
    "setting up Macaulay2" page and Core.m2 in
    Macaulay2/Macaulay2, verified 2026-12-16), the
    application directory is .Macaulay2 in the
    user's home directory on Unix-based systems
    and 'Library/Application Support/Macaulay2'
    on macOS, and a log of the user's inputs to
    the program is stored in that directory in
    the file history.m2 (Core.m2 sets up persistent
    history with readHistory/appendHistory on
    applicationDirectory() | "history.m2" whenever
    readline is enabled). Input lines are saved as
    entered, so a connection string with an
    embedded password or an API key assignment
    typed at the M2 prompt therefore leaves the
    credential in plaintext there. No existing
    target reached either path. A pre-implementation
    probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn = "postgres://..."` line and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary
    Macaulay2 input does not fire. Only the
    documented application-directory locations
    are scanned.
    """
    for candidate in (
        home / ".Macaulay2" / "history.m2",
        home / "Library" / "Application Support" / "Macaulay2" / "history.m2",
    ):
        if candidate.is_file():
            yield candidate


def iter_ksql_history_targets(home: Path):
    """Yield the ksqlDB CLI history file.

    Per the ksqlDB CLI source (confluentinc/ksql,
    ksqldb-cli/src/main/java/io/confluent/ksql/
    cli/console/Console.java, verified 2026-12-16
    via the GitHub API), the command history file
    path is the "history-file" system property,
    defaulting to the user's home directory plus
    "/.ksql-history", and the JLine-based console
    (JLineReader.java in the same package) saves
    every entered line to that file (its history
    options set HISTORY_IGNORE_SPACE to false, so
    even space-prefixed lines are kept). Input
    lines are saved as entered, so a connection
    URL with an embedded password or an API key
    assignment typed or pasted at the ksql prompt
    therefore leaves the credential in plaintext
    there. No existing target reached that path.
    A pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on a line carrying a
    `postgres://user:password@host/db` URL and
    the generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary ksql
    statements do not fire. Only the documented
    default location is scanned.
    """
    candidate = home / ".ksql-history"
    if candidate.is_file():
        yield candidate


def iter_pig_history_targets(home: Path):
    """Yield the Apache Pig Grunt shell history file.

    Per Apache Pig's own source (apache/pig,
    src/org/apache/pig/Main.java, verified
    2026-12-16), the interactive Grunt shell sets
    its JLine history file to the HISTORYFILE
    constant ".pig_history" under the user's home
    directory (System property user.home), and the
    ASF Jira issue PIG-5159 likewise refers to the
    pig history file as ~/.pig_history, read on
    startup and written as commands are entered.
    Pig Latin statements are saved as entered, so
    a connection string with an embedded password
    or an API key assignment typed at the grunt>
    prompt therefore leaves the credential in
    plaintext there. No existing target reached
    that path. A pre-implementation probe
    confirmed the existing
    database_connection_url pattern fires on a
    `dsn = "postgres://user:password@host/db"`
    line and the generic_assignment pattern fires
    on an `api_key = "..."` line, while ordinary
    Pig Latin statements do not fire. Only the
    documented default location is scanned.
    """
    candidate = home / ".pig_history"
    if candidate.is_file():
        yield candidate


def iter_singular_history_targets(home: Path):
    """Yield the Singular computer algebra system history file.

    Per the Singular manual (section 3.1.5,
    "Editing input", verified 2026-12-16), when
    Singular can load the GNU Readline library the
    input history is stored across sessions using
    the file given in the environment variable
    SINGULARHIST, and if SINGULARHIST is not set
    ".singularhistory" is used (the default file in
    the user's home directory). Input lines are
    saved as entered, so a connection string with
    an embedded password or an API key assignment
    typed at the Singular prompt therefore leaves
    the credential in plaintext there. No existing
    target reached that path. A pre-implementation
    probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn = "postgres://user:password@host/db"`
    line and the generic_assignment pattern fires
    on an `api_key = "..."` line, while ordinary
    Singular statements do not fire. Only the
    documented default location is scanned.
    """
    candidate = home / ".singularhistory"
    if candidate.is_file():
        yield candidate


def iter_numbat_history_targets(home: Path):
    """Yield the Numbat calculator REPL history files.

    Per Numbat's own source (sharkdp/numbat,
    numbat-cli/src/main.rs, get_history_path,
    verified 2026-12-16), unless the NUMBAT_HISTORY
    environment variable overrides it, the REPL
    history file is "history" inside a "numbat"
    folder under the platform data directory (the
    dirs crate's data_dir): ~/.local/share/numbat
    on Linux, ~/Library/Application Support/numbat
    on macOS and %APPDATA%\\numbat on Windows. The
    REPL loads that file on startup and appends
    every entered line to it, so a connection
    string with an embedded password or an API key
    assignment typed at the Numbat prompt therefore
    leaves the credential in plaintext there. No
    existing target reached those paths. A
    pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    `let dsn = "postgres://user:password@host/db"`
    line and the generic_assignment pattern fires
    on a `let api_key = "..."` line, while ordinary
    Numbat expressions do not fire. Only the
    source-documented default locations are
    scanned (a NUMBAT_HISTORY override is out of
    scope).
    """
    for candidate in (
        home / ".local" / "share" / "numbat" / "history",
        home / "Library" / "Application Support" / "numbat" / "history",
        home / "AppData" / "Roaming" / "numbat" / "history",
    ):
        if candidate.is_file():
            yield candidate


def iter_idris_history_targets(home: Path):
    """Yield the Idris (1.x) REPL history file.

    Per the Idris changelog (the idris package on
    Hackage, verified 2026-12-16), the REPL stores
    a command history in ~/.idris/repl/history.
    Input lines are saved as entered, so a
    connection string with an embedded password or
    an API key assignment typed at the Idris prompt
    therefore leaves the credential in plaintext
    there. No existing target reached that path
    (Idris 2's REPL has no persistent history of
    its own, per its FAQ; this target is the
    original Idris layout). A pre-implementation
    probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn = "postgres://user:password@host/db"`
    line and the generic_assignment pattern fires
    on an `api_key = "..."` line, while ordinary
    Idris input does not fire. Only the documented
    default location is scanned.
    """
    candidate = home / ".idris" / "repl" / "history"
    if candidate.is_file():
        yield candidate


def iter_gore_history_targets(home: Path):
    """Yield the gore (Go REPL) history files.

    Per gore's own source (gore.go, homeDir() and the
    history handling in run(), verified 2026-12-16
    via the motemen/gore repository), gore resolves
    its home directory as $GORE_HOME, else
    $XDG_DATA_HOME/gore, else ~/.gore, and reads and
    writes a readline history file named "history"
    directly inside it. With the usual defaults that
    is ~/.gore/history or ~/.local/share/gore/history.
    Input lines are saved as entered, so a connection
    string with an embedded password or an API key
    assignment typed at the gore prompt therefore
    leaves the credential in plaintext there. No
    existing target reached those paths. A
    pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    `dsn := "postgres://user:password@host/db"` line
    and the generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Go input
    does not fire. Only the documented default
    locations are scanned ($GORE_HOME overrides are
    out of scope).
    """
    for candidate in (
        home / ".gore" / "history",
        home / ".local" / "share" / "gore" / "history",
    ):
        if candidate.is_file():
            yield candidate


def iter_gambit_history_targets(home: Path):
    """Yield the Gambit Scheme (gsi) REPL history file.

    Per Gambit's own source (lib/_repl.scm, verified
    2026-12-16 via the gambit/gambit repository), the
    REPL resolves its history path as
    (in-homedir ".gambit_history"), i.e.
    ~/.gambit_history, and reads its saved input
    history from there. Input lines are saved as
    entered, so a connection string with an embedded
    password or an API key assignment typed at the
    gsi prompt therefore leaves the credential in
    plaintext there. No existing target reached
    ~/.gambit_history. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a connection-string line (both
    the `dsn = "..."` form and the Scheme
    `(define dsn "...")` form) and the
    generic_assignment pattern fires on an
    `api_key = "..."` line, while ordinary Scheme
    input does not fire. Only the documented default
    location is scanned.
    """
    candidate = home / ".gambit_history"
    if candidate.is_file():
        yield candidate


def iter_hilbish_history_targets(home: Path):
    """Yield the Hilbish shell history files.

    Per Hilbish's own source (main.go, verified
    2026-12-16 via the sammy-ette/Hilbish
    repository), the default history path is
    filepath.Join(userDataDir, "hilbish",
    ".hilbish-history"), where userDataDir is
    $XDG_DATA_HOME or ~/.local/share on
    Linux/macOS and os.UserConfigDir()
    (%AppData%, i.e. the Roaming folder) on
    Windows. Command lines are saved as entered,
    so an exported connection string with an
    embedded password or an API key assignment
    typed at the Hilbish prompt therefore leaves
    the credential in plaintext there. No existing
    target reached either location. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on an exported connection-string line
    and the generic_assignment pattern fires on
    an exported API key line, while ordinary
    shell commands do not fire. Only the
    documented default locations are scanned
    (a custom XDG_DATA_HOME is not resolved;
    the home-relative defaults are).
    """
    for candidate in (
        home / ".local" / "share" / "hilbish" / ".hilbish-history",
        home / "AppData" / "Roaming" / "hilbish" / ".hilbish-history",
    ):
        if candidate.is_file():
            yield candidate


def iter_osh_history_targets(home: Path):
    """Yield the OSH (Oils) shell history files.

    Per the Oils Getting Started documentation
    (release 0.18.0, verified 2026-12-16 via
    oilshell.org), the user creates
    ~/.local/share/oils "for osh_history", i.e.
    the shell stores its command history in
    ~/.local/share/oils/osh_history. Older
    documentation placed the file in the config
    directory: the 0.17.0 Getting Started says
    OSH will create osh_history in
    ~/.config/oils, and the 0.9.3 documentation
    says the same for ~/.config/oil, so all
    three documented locations are scanned.
    Command lines are saved as entered, so an
    exported connection string with an embedded
    password or an API key assignment typed at
    the OSH prompt therefore leaves the
    credential in plaintext there. No existing
    target reached any of these locations. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on an exported connection-string line
    and the generic_assignment pattern fires on
    an exported API key line, while ordinary
    shell commands do not fire. Only the
    documented default locations are scanned.
    """
    for candidate in (
        home / ".local" / "share" / "oils" / "osh_history",
        home / ".config" / "oils" / "osh_history",
        home / ".config" / "oil" / "osh_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_ion_history_targets(home: Path):
    """Yield the Ion shell history file.

    Per the Ion documentation (Command History,
    verified 2026-12-16 via doc.redox-os.org),
    Ion's history file is located by default in
    $HOME/.local/share/ion/history: at startup
    the history is read from the file given by
    HISTFILE (default
    $HOME/.local/share/ion/history), and when it
    exits the session's history is appended to
    that file. Command lines are saved as
    entered, so an exported connection string
    with an embedded password or an API key
    assignment typed at the Ion prompt therefore
    leaves the credential in plaintext there. No
    existing target reached that location. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on an exported connection-string line
    and the generic_assignment pattern fires on
    an exported API key line, while ordinary
    shell commands do not fire. Only the
    documented default location is scanned.
    """
    candidate = home / ".local" / "share" / "ion" / "history"
    if candidate.is_file():
        yield candidate


def iter_basex_history_targets(home: Path):
    """Yield the BaseX command history files.

    Per the BaseX Documentation (Configuration,
    verified 2026-12-16 via docs.basex.org),
    BaseX maintains configuration files in its
    home directory, and ".basexhistory contains
    the most recently entered commands"; the
    Debian basex(1) manpage likewise lists the
    history file as ~/.basexhistory, and the
    documentation's home-directory fallback is
    a "basex" subdirectory in the user home
    directory. Entered commands are saved as
    entered, so a connection string with an
    embedded password or an API key assignment
    typed at the BaseX console therefore leaves
    the credential in plaintext there. No
    existing target reached either location. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on a connection-string line and the
    generic_assignment pattern fires on an API
    key line, while ordinary XQuery and command
    lines do not fire. Only the documented
    locations are scanned.
    """
    for candidate in (home / ".basexhistory",
                      home / "basex" / ".basexhistory"):
        if candidate.is_file():
            yield candidate


def iter_rakudo_history_targets(home: Path):
    """Yield the Rakudo (Raku) REPL history files.

    Per the Raku Documentation (Environment variables
    used by the raku command line, verified
    2026-12-16 via docs.raku.org), RAKUDO_HIST
    specifies the location of the history file used
    by the line editor; the default is
    ~/.raku/rakudo-history, and before Rakudo
    release 2020.02 the default was
    ~/.perl6/rakudo-history (if the older default
    file exists and the newer one does not, it is
    automatically migrated). Lines entered at the
    REPL are saved as entered, so a connection
    string with an embedded password or an API key
    assignment typed at the Raku REPL therefore
    leaves the credential in plaintext there. No
    existing target reached either location. A
    pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary Raku lines do not fire.
    Only the documented default locations are
    scanned; a RAKUDO_HIST override is out of scope.
    """
    for candidate in (home / ".raku" / "rakudo-history",
                      home / ".perl6" / "rakudo-history"):
        if candidate.is_file():
            yield candidate


def iter_vcli_history_targets(home: Path):
    """Yield the vcli command history file.

    Per vcli's bundled vclirc (dbcli/vcli,
    verified 2026-12-16 via the GitHub API),
    the default history_file is
    ``~/.vcli-history``, and vcli's main.py
    hands that path to prompt_toolkit's
    FileHistory. vcli saves every query entered
    at its prompt to that file verbatim, so a
    query carrying a credential -- a connection
    string with an embedded password in a
    string literal, or an API key assignment
    pasted into a statement -- leaves the
    credential in plaintext there. No existing
    target reached that location. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on a connection-string line and the
    generic_assignment pattern fires on an API
    key line, while ordinary queries do not
    fire. Only the documented default location
    is scanned; a user-configured history_file
    override is out of scope.
    """
    candidate = home / ".vcli-history"
    if candidate.is_file():
        yield candidate


def iter_babashka_history_targets(home: Path):
    """Yield the Babashka REPL history file.

    Per the Babashka book (book.babashka.org,
    verified 2026-12-16), the REPL uses JLine for
    line editing and provides persistent history
    across sessions, saved to
    ``~/.bb_repl_history`` by default; the
    BABASHKA_REPL_HISTORY environment variable
    customizes the location. Babashka saves every
    line entered at its REPL to that file verbatim,
    so a line carrying a credential -- a connection
    string with an embedded password, or an API key
    assignment pasted into an expression -- leaves
    the credential in plaintext there. No existing
    target reached that location. A
    pre-implementation probe confirmed the
    existing database_connection_url pattern
    fires on a connection-string line and the
    generic_assignment pattern fires on an API
    key line, while ordinary Clojure expressions
    do not fire. Only the documented default
    location is scanned; a BABASHKA_REPL_HISTORY
    override is out of scope.
    """
    candidate = home / ".bb_repl_history"
    if candidate.is_file():
        yield candidate


def iter_lftp_history_targets(home: Path):
    """Yield the lftp readline history files.

    Per the lftp man page (lavv17/lftp doc/lftp.1,
    verified 2026-12-16), the setting
    ``cmd:save-rl-history`` makes lftp save its
    readline history on exit to
    ``~/.local/share/lftp/rl_history`` (legacy:
    ``~/.lftp/rl_history``). Entered commands are
    saved verbatim, so an ``open`` command carrying
    a password in the URL userinfo -- ``open
    ftp://user:password@host/path`` -- leaves the
    password in plaintext there. The existing lftp
    target reads the bookmarks files only, so no
    existing target reached either history file. A
    pre-implementation probe confirmed the existing
    lftp_password pattern fires on such an open line
    and the generic_assignment pattern fires on an
    API key line, while ordinary lftp commands do
    not fire. Only the documented default locations
    are scanned.
    """
    for candidate in (
        home / ".local" / "share" / "lftp" / "rl_history",
        home / ".lftp" / "rl_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_sqsh_history_targets(home: Path):
    """Yield the sqsh history file.

    Per the sqsh(1) man page (sqsh 2.5, verified
    2026-12-16), when the $histsave variable is
    True and sqsh runs interactively, its history
    buffer -- the batches entered at the prompt --
    is written to ``$HOME/.sqsh_history`` on exit
    and read back at the next interactive start.
    Batches are saved as entered, so a batch
    carrying a credential -- a connection string
    with an embedded password in a string literal,
    or an API key assignment pasted into a
    statement -- leaves the credential in
    plaintext there. The existing sybase-isql
    target covers the vendor isql client, not
    sqsh, and no existing target reached this
    file. A pre-implementation probe confirmed
    the existing database_connection_url pattern
    fires on a connection-string line and the
    generic_assignment pattern fires on an API
    key line, while ordinary SQL does not fire.
    Only the documented default location is
    scanned; a $history variable override is out
    of scope.
    """
    candidate = home / ".sqsh_history"
    if candidate.is_file():
        yield candidate


def iter_aws_shell_history_targets(home: Path):
    """Yield the aws-shell command history file.

    Per the aws-shell README (awslabs/aws-shell,
    verified 2026-12-16 via the GitHub API), "The
    aws-shell records the commands you run and
    writes them to ``~/.aws/shell/history``"; the
    source (awsshell/app.py) builds that path with
    ``FileHistory(build_config_file_path('history'))``
    and awsshell/utils.py resolves it to
    ``~/.aws/shell/history`` as a file. Commands are
    recorded as entered, so a command carrying a
    credential -- a ``--user-data`` value holding a
    connection string with an embedded password, or
    an API key assignment pasted into a command --
    leaves the credential in plaintext there. The
    existing aws target covers ~/.aws/credentials,
    config and the sso/cli caches, not the shell
    subtree, and no existing target reached this
    file. A pre-implementation probe confirmed the
    existing database_connection_url pattern fires
    on a connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary aws-shell commands do not
    fire. Only the documented default location is
    scanned.
    """
    candidate = home / ".aws" / "shell" / "history"
    if candidate.is_file():
        yield candidate


def iter_osquery_history_targets(home: Path):
    """Yield the osqueryi shell history file.

    Per osquery's source (osquery/osquery, verified
    2026-12-16 via the GitHub API), the interactive
    shell (osquery/devtools/shell.cpp) loads and saves
    its command history at
    ``osqueryHomeDirectory() / ".history"`` (linenoise
    HistoryLoad/HistorySave, max length 100), and
    osquery/filesystem/filesystem.cpp resolves
    osqueryHomeDirectory() to ``~/.osquery`` (falling
    back to a temporary directory only when the home
    directory is not writable; that fallback is out of
    scope). Queries are recorded as entered, so a query
    carrying a credential -- a connection string with
    an embedded password in a string literal, or an API
    key assignment pasted into a statement -- leaves
    the credential in plaintext there. No existing
    target reached this file (the tcsh target scans
    ~/.history in the home directory itself, not the
    .osquery subdirectory). A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary osqueryi queries do not fire.
    Only the documented default location is scanned.
    """
    candidate = home / ".osquery" / ".history"
    if candidate.is_file():
        yield candidate


def iter_bendsql_history_targets(home: Path):
    """Yield the bendsql command history file.

    Per bendsql's source (databendlabs/bendsql, verified
    2026-12-16 via the GitHub API), cli/src/session.rs
    ``get_history_path()`` builds the history path as
    ``{HOME}/.bendsql_history`` and the rustyline editor
    loads and saves it there, while cli/src/config.rs
    defaults ``save_history`` to true. Statements are
    recorded as entered, so a statement carrying a
    credential -- a connection string with an embedded
    password in a string literal, or an API key
    assignment pasted into a statement -- leaves the
    credential in plaintext there. No existing target
    reached this file. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary bendsql queries do not fire.
    Only the documented default location is scanned.
    """
    candidate = home / ".bendsql_history"
    if candidate.is_file():
        yield candidate


def iter_orientdb_history_targets(home: Path):
    """Yield the OrientDB console command history file.

    Per the OrientDB source (orientechnologies/orientdb,
    verified 2026-12-16 via GitHub code search),
    core/src/main/java/com/orientechnologies/common/
    console/TTYConsoleReader.java defines
    HISTORY_FILE_NAME as ".orientdb_history", so the
    OrientDB console saves entered commands to
    ``~/.orientdb_history``. Commands are recorded as
    entered, so a line carrying a credential -- a
    connection string with an embedded password in a
    string literal, or an API key assignment pasted
    into a command -- leaves the credential in
    plaintext there. No existing target reached this
    file. A pre-implementation probe confirmed the
    existing database_connection_url pattern fires on
    a connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary OrientDB commands do not
    fire. Only the documented default home location
    is scanned.
    """
    candidate = home / ".orientdb_history"
    if candidate.is_file():
        yield candidate


def iter_isql_history_targets(home: Path):
    """Yield the unixODBC isql command history file.

    Per the unixODBC source (lurcher/unixODBC, verified
    2026-12-16 via GitHub code search), exe/isql.c
    builds the readline history path as
    $HOME + "/.isql_history" and reads/writes history
    there, so the isql shell saves entered statements
    to ``~/.isql_history``. Statements are recorded as
    entered, so a line carrying a credential -- a
    connection string with an embedded password in a
    string literal, or an API key assignment pasted
    into a statement -- leaves the credential in
    plaintext there. No existing target reached this
    file (the sybase-isql target is a different tool).
    A pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    connection-string line and the generic_assignment
    pattern fires on an API key line, while ordinary
    SQL statements do not fire. Only the documented
    default home location is scanned.
    """
    candidate = home / ".isql_history"
    if candidate.is_file():
        yield candidate


def iter_taos_history_targets(home: Path):
    """Yield the TDengine taos shell command history file.

    Per TDengine's source (taosdata/TDengine, verified
    2026-12-16 via GitHub code search),
    tools/shell/inc/shellInt.h defines
    SHELL_HISTORY_FILE as ``.taos_history``, so the
    taos shell saves the entered statements to
    ``~/.taos_history`` in the user home (recent
    release notes also describe that file's
    permissions being tightened to 0600, and state
    that entered statements are written to it).
    Statements are recorded as entered, so a line
    carrying a credential -- a connection string with
    an embedded password in a string literal, or an
    API key assignment pasted into a statement --
    leaves the credential in plaintext there. No
    existing target reached this file. A
    pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    connection-string line and the generic_assignment
    pattern fires on an API key line, while ordinary
    TDengine statements do not fire. Only the
    documented default home location is scanned.
    """
    candidate = home / ".taos_history"
    if candidate.is_file():
        yield candidate


def iter_kuzu_history_targets(home: Path):
    """Yield the Kuzu shell command history file.

    Per Kuzu's source (kuzudb/kuzu, verified 2026-12-16
    via the GitHub API), tools/shell/shell_runner.cpp
    sets the history file name to ``history.txt`` and,
    when no ``history.txt`` exists in the current
    directory and no history path flag is given,
    resolves the history path to
    ``{HOME}/.kuzu/history.txt`` (creating the
    directory), where the linenoise-based shell loads
    and saves the entered commands. Commands are
    recorded as entered, so a statement carrying a
    credential -- a connection string with an embedded
    password in a string literal, or an API key
    assignment pasted into a statement -- leaves the
    credential in plaintext there. No existing target
    reached this file. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary Cypher statements do not
    fire. Only the documented default home location
    is scanned; a history.txt in the current working
    directory is a working file, not a home leftover.
    """
    candidate = home / ".kuzu" / "history.txt"
    if candidate.is_file():
        yield candidate


def iter_athenacli_history_targets(home: Path):
    """Yield the athenacli command history file.

    Per athenacli's bundled athenaclirc
    (dbcli/athenacli, verified 2026-12-16 via the
    GitHub API), the default history_file is
    ``~/.athenacli/history``. athenacli saves every
    query entered at its prompt to that file verbatim
    (prompt_toolkit FileHistory), so a query carrying
    a credential -- a connection string with an
    embedded password in a string literal, or an API
    key assignment pasted into a statement -- leaves
    the credential in plaintext there. No existing
    target reached that location. A
    pre-implementation probe confirmed the existing
    database_connection_url pattern fires on a
    connection-string line and the
    generic_assignment pattern fires on an API key
    line, while ordinary queries do not fire. Only
    the documented default location is scanned; a
    user-configured history_file override is out of
    scope.
    """
    candidate = home / ".athenacli" / "history"
    if candidate.is_file():
        yield candidate


def iter_litecli_history_targets(home: Path):
    """Yield the litecli command history files.

    Per litecli's bundled liteclirc and config.py
    (dbcli/litecli, verified 2026-12-16 via the
    GitHub API), ``history_file = default`` resolves
    to ``config_location() + "history"``:
    ~/.config/litecli/history on Unix (config_location
    honours $XDG_CONFIG_HOME, whose own default is
    ~/.config) and
    %USERPROFILE%\\AppData\\Local\\dbcli\\litecli\\history
    on Windows. litecli saves every query entered at
    its prompt to that file verbatim (prompt_toolkit
    FileHistory), so a query carrying a credential --
    a connection string with an embedded password in
    a string literal, or an API key assignment pasted
    into a statement -- leaves the credential in
    plaintext there. No existing target reached
    either location. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on a connection-string line and
    the generic_assignment pattern fires on an API
    key line, while ordinary queries do not fire.
    Only the documented default locations are
    scanned; a user-configured history_file override
    is out of scope.
    """
    for candidate in (home / ".config" / "litecli" / "history",
                      home / "AppData" / "Local" / "dbcli" / "litecli" / "history"):
        if candidate.is_file():
            yield candidate


def iter_sqlite_history_targets(home: Path):
    """Yield the sqlite3 CLI history files.

    Per the sqlite3(1) man page's HISTORY FILE section
    (verified 2026-12-14), the sqlite3 shell may save
    SQL statements and meta-commands entered
    interactively to a history file: SQLITE_HISTORY if
    set, otherwise ${XDG_STATE_HOME}/sqlite_history,
    otherwise ~/.local/state/sqlite_history, with
    ~/.sqlite_history used as the fallback when the
    selected file does not exist. Opening a database
    through a URI at the prompt (for example .open
    with a connection URI carrying a password, or a
    file: URI with a password parameter) therefore
    leaves the credential in plaintext in one of those
    files. No existing target reached either location.
    A pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    The SQLITE_HISTORY override itself is out of
    scope; both documented default locations (the XDG
    state file and the home fallback) are scanned.
    """
    for candidate in (home / ".local" / "state" / "sqlite_history",
                      home / ".sqlite_history"):
        if candidate.is_file():
            yield candidate


def iter_fish_history_targets(home: Path):
    """Yield the fish shell command history file.

    Per the fish history(1) manual page's
    "Customizing the name of the history file"
    section (verified 2026-12-14), by default
    interactive commands are logged to
    $XDG_DATA_HOME/fish/fish_history, which is
    typically ~/.local/share/fish/fish_history,
    in plaintext, exactly as entered. A command
    that carries a credential -- setting an
    environment variable to a connection string
    with an embedded password, or to an API key --
    therefore leaves the credential in plaintext
    in that file. No existing target reached
    ~/.local/share/fish/fish_history. A
    pre-implementation probe confirmed the
    existing database_connection_url and
    openai_api_key patterns are the ones that fire
    on such lines. Only the documented default
    location is scanned; named history sessions
    (the fish_history variable) are out of scope.
    """
    candidate = home / ".local" / "share" / "fish" / "fish_history"
    if candidate.is_file():
        yield candidate


def iter_nushell_history_targets(home: Path):
    """Yield the Nushell command history files.

    Per Nushell's own source for the $nu constant
    (nu-protocol, verified 2026-12-14), $nu.history-path
    is the history file inside the Nushell config
    directory: history.txt when the history
    file_format is plaintext and history.sqlite3
    when it is sqlite, and the config directory is
    the platform config dir plus "nushell"
    (~/.config/nushell on Linux, ~/Library/
    Application Support/nushell on macOS).
    Interactive commands are recorded there exactly
    as entered, so a command that sets an
    environment variable to a connection string
    with an embedded password ($env.DATABASE_URL =
    "postgres://user:pass@host/db") or to an API
    key leaves the credential in plaintext in that
    file. No existing target reached either
    location. A pre-implementation probe confirmed
    the existing database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines. Only the documented default
    locations are scanned; a user-relocated
    history path is out of scope.
    """
    for base in (home / ".config" / "nushell",
                 home / "Library" / "Application Support" / "nushell"):
        for name in ("history.txt", "history.sqlite3"):
            candidate = base / name
            if candidate.is_file():
                yield candidate


def iter_elvish_history_targets(home: Path):
    """Yield the Elvish shell command history database files.

    Per the Elvish reference documentation for the
    elvish command (the "Database file" section,
    verified 2026-12-14), Elvish in interactive mode
    uses a database file to keep command and directory
    history: on UNIX (including macOS) it is
    $XDG_STATE_HOME/elvish/db.bolt, defaulting to
    ~/.local/state/elvish/db.bolt, and on Windows
    %LocalAppData%\\elvish\\db.bolt. Command entries
    are stored there as the exact text typed at the
    prompt, so a connection string with an embedded
    password passed to set-env, or an API key assigned
    to a variable, leaves the credential in that file.
    No existing target reached either location. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default locations are scanned;
    the legacy ~/.elvish/db file and a -db override
    are out of scope.
    """
    for candidate in (
            home / ".local" / "state" / "elvish" / "db.bolt",
            home / "AppData" / "Local" / "elvish" / "db.bolt"):
        if candidate.is_file():
            yield candidate


def iter_tcsh_history_targets(home: Path):
    """Yield the tcsh (C shell) command history file.

    Per the tcsh(1) manual page (the histfile and
    savehist shell variables, verified 2026-12-14),
    tcsh keeps its command history list in the file
    named by the histfile variable, which defaults to
    ~/.history when histfile is unset: a login shell
    loads that file at startup and, when savehist is
    set, saves the history list back to it before
    exiting. Commands are stored there as the text
    typed at the prompt, so a connection string with
    an embedded password passed to setenv, or an API
    key assigned with set, leaves the credential in
    that file. No existing target reached ~/.history.
    A pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default location is scanned;
    a histfile override is out of scope.
    """
    candidate = home / ".history"
    if candidate.is_file():
        yield candidate


def iter_bash_history_targets(home: Path):
    """Yield the Bash command history file.

    Per the GNU Bash Reference Manual (the Bash History
    Facilities section, verified 2026-12-14), Bash
    initializes the history list at startup by reading
    the file named by the HISTFILE variable, whose
    default is ~/.bash_history, and when a shell with
    history enabled exits it copies the last $HISTSIZE
    entries from the history list back to that file.
    Commands are stored there as the text typed at the
    prompt, so a connection string with an embedded
    password passed to export, or an API key assigned
    with export, leaves the credential in that file.
    No existing target reached ~/.bash_history. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default location is scanned;
    a HISTFILE override is out of scope.
    """
    candidate = home / ".bash_history"
    if candidate.is_file():
        yield candidate


def iter_zsh_history_targets(home: Path):
    """Yield the zsh command history file.

    Per the zsh documentation (the zshparam manual page's
    HISTFILE entry and the zshoptions EXTENDED_HISTORY
    entry, verified 2026-12-14), zsh saves the history
    to the file named by HISTFILE, which defaults to
    $ZDOTDIR/.zsh_history, and ZDOTDIR in turn defaults
    to $HOME, so the default location is ~/.zsh_history.
    Commands are stored there as the text typed at the
    prompt (with EXTENDED_HISTORY each line is prefixed
    with ': <begin>:<elapsed>;'), so a connection string
    with an embedded password passed to export, or an
    API key assigned with export, leaves the credential
    in that file. No existing target reached
    ~/.zsh_history. A pre-implementation probe confirmed
    the existing database_connection_url and
    generic_assignment patterns are the ones that fire
    on such lines, in both the plain and the
    EXTENDED_HISTORY formats. Only the documented
    default location is scanned; HISTFILE and ZDOTDIR
    overrides are out of scope.
    """
    candidate = home / ".zsh_history"
    if candidate.is_file():
        yield candidate


def iter_xonsh_history_targets(home: Path):
    """Yield the xonsh shell command history files.

    Per the xonsh documentation (the History tutorial
    and the xonsh.history.json / xonsh.history.sqlite
    API docs, verified 2026-12-14), xonsh keeps its
    command history under $XONSH_DATA_DIR, which
    defaults to the xonsh directory inside
    $XDG_DATA_HOME (typically ~/.local/share/xonsh):
    the JSON backend stores one file per session at
    history_json/xonsh-{sessionid}.json (older
    versions placed the xonsh-{sessionid}.json files
    directly in the data directory), and the SQLite
    backend stores a single xonsh-history.sqlite
    file there. Commands are stored as the exact
    text typed at the prompt, so a connection string
    with an embedded password, or an API key assigned
    to a variable, leaves the credential in those
    files. No existing target reached any of those
    locations. A pre-implementation probe confirmed
    the existing database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines. Only the documented default
    locations are scanned; a relocated XONSH_DATA_DIR
    or XONSH_HISTORY_FILE is out of scope.
    """
    data_dir = home / ".local" / "share" / "xonsh"
    candidate = data_dir / "xonsh-history.sqlite"
    if candidate.is_file():
        yield candidate
    for directory in (data_dir / "history_json", data_dir):
        if directory.is_dir():
            for candidate in sorted(directory.glob("xonsh-*.json")):
                if candidate.is_file():
                    yield candidate


def iter_powershell_history_targets(home: Path):
    """Yield the PowerShell PSReadLine command history files.

    Per Microsoft's PowerShell documentation (the
    "What's New in PowerShell Core 6.0" page and the
    PSReadLine documentation, verified 2026-12-14),
    PSReadLine saves the interactive command history
    to a per-host file named ConsoleHost_history.txt:
    on Linux and macOS under
    ~/.local/share/powershell/PSReadLine (the
    $XDG_DATA_HOME/powershell/PSReadLine directory),
    and on Windows under
    %APPDATA%\\Microsoft\\Windows\\PowerShell\\PSReadLine
    (Windows PowerShell 5.1) and
    %APPDATA%\\Microsoft\\PowerShell\\PSReadLine
    (PowerShell 7). Every command typed at the
    prompt is appended there in plaintext, so a
    connection string with an embedded password
    assigned to an environment variable, or an API
    key assigned to a variable, leaves the credential
    in that file. No existing target reached any of
    those locations. A pre-implementation probe
    confirmed the existing database_connection_url
    and generic_assignment patterns are the ones that
    fire on such lines. Only the documented default
    locations are scanned; a HistorySavePath moved
    with Set-PSReadLineOption and non-console hosts
    are out of scope.
    """
    for candidate in (
            home / ".local" / "share" / "powershell" / "PSReadLine"
            / "ConsoleHost_history.txt",
            home / "AppData" / "Roaming" / "Microsoft" / "Windows"
            / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt",
            home / "AppData" / "Roaming" / "Microsoft" / "PowerShell"
            / "PSReadLine" / "ConsoleHost_history.txt"):
        if candidate.is_file():
            yield candidate


def iter_ipython_history_targets(home: Path):
    """Yield the IPython command history database file.

    Per IPython's own HistoryAccessor source and
    documentation (verified 2026-12-14), the
    HistoryManager hist_file defaults to a file named
    history.sqlite inside the IPython profile
    directory, and the default profile directory is
    ~/.ipython/profile_default, so every input line
    executed in an IPython session is stored there
    (the source text is kept in the database, whose
    pages hold the strings in plaintext). A connection
    string with an embedded password typed at the
    IPython prompt -- psycopg2.connect(
    "postgres://user:pass@host/db") -- or an API key
    assigned to a variable therefore leaves the
    credential in that file. No existing target
    reached that location. A pre-implementation probe
    confirmed the existing database_connection_url
    and generic_assignment patterns are the ones that
    fire on such lines. Only the documented default
    profile location is scanned; custom profiles and
    a relocated hist_file are out of scope.
    """
    candidate = (home / ".ipython" / "profile_default"
                 / "history.sqlite")
    if candidate.is_file():
        yield candidate


def iter_gdb_history_targets(home: Path):
    """Yield the GDB command history file.

    Per the GDB User Manual's Command History
    section (verified 2026-12-14), GDB reads its
    command history from, and with `set history
    save on` writes it back to, the history file
    named by the GDBHISTFILE environment variable,
    whose default in current GDB is
    ~/.gdb_history; commands are kept there in
    plaintext, exactly as entered. GDB sessions
    routinely run its embedded Python interpreter
    and `set environment` / `source` lines, so a
    connection string with an embedded password
    or an API key assignment typed in a session
    therefore leaves the credential in plaintext
    in that file. No existing target reached
    ~/.gdb_history. A pre-implementation probe
    confirmed the existing
    database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines. Only the default filename
    at the home directory is scanned; the
    GDBHISTFILE override is out of scope.
    """
    candidate = home / ".gdb_history"
    if candidate.is_file():
        yield candidate


def iter_lldb_history_targets(home: Path):
    """Yield the LLDB command history file.

    Per the LLDB source (llvm/llvm-project,
    lldb/source/Host/common/Editline.cpp,
    GetHistoryFilePath, verified 2026-12-15 via
    gh), LLDB stores its command history in the
    user LLDB directory (~/.lldb) in a file named
    from the session prefix plus "-history" --
    lldb-history for the command-line LLDB -- and
    loads/saves it through the line editor, with
    entered lines stored verbatim. LLDB sessions
    routinely evaluate expressions in the target
    process, so a connection string with an
    embedded password or an API key assignment
    typed as an `expr` line in a session therefore
    leaves the credential in plaintext in that
    file. No existing target reached
    ~/.lldb/lldb-history (the existing gdb-history
    target reaches only ~/.gdb_history). A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at that path (and that ordinary lines do not
    fire). Only the default history path is
    scanned. No local lldb-history existed on
    kohaku-01, so the fixture layout is
    source-based.
    """
    candidate = home / ".lldb" / "lldb-history"
    if candidate.is_file():
        yield candidate


def iter_ammonite_history_targets(home: Path):
    """Yield the Ammonite REPL history file.

    Per the Ammonite source (com-lihaoyi/Ammonite,
    amm/runtime/src/main/scala/ammonite/runtime/
    Storage.scala, Storage.Folder, and
    amm/repl/src/main/scala/ammonite/main/
    Defaults.scala, verified 2026-12-15 via gh),
    the Ammonite home defaults to ~/.ammonite and
    the REPL's full history is persisted to the
    file named "history" directly under that home
    (historyFile = dir / "history"), written as a
    upickle JSON array of the lines entered in the
    REPL. Ammonite sessions routinely run database
    and HTTP client code, so a connection string
    with an embedded password or an API key
    assignment typed in a session therefore leaves
    the credential in plaintext in that file. No
    existing target reached ~/.ammonite/history.
    A pre-implementation probe confirmed the
    existing database_connection_url and
    generic_assignment patterns are the ones that
    fire on such entries at that path, including in
    the JSON-array form Ammonite actually writes
    (and that ordinary lines do not fire). Only
    the default history path is scanned. No local
    Ammonite history existed on kohaku-01, so the
    fixture layout is source-based.
    """
    candidate = home / ".ammonite" / "history"
    if candidate.is_file():
        yield candidate


def iter_psysh_history_targets(home: Path):
    """Yield the PsySH history files.

    Per the PsySH source (bobthecow/psysh,
    src/Configuration.php, getHistoryFile, and
    src/ConfigPaths.php, verified 2026-12-15 via
    gh), the history file defaults to the file
    named "psysh_history" (or "psysh_history.jsonl"
    when the interactive readline is used, with an
    existing "history" file in the same directory
    also honoured) in the shell's current config
    directory, which is ~/.config/psysh or ~/.psysh;
    older PsySH versions used ~/.psysh_history.
    Entered lines are stored verbatim, so a
    connection string with an embedded password or
    an API key assignment typed at the PsySH prompt
    therefore leaves the credential in plaintext in
    that file. No existing target reached any of
    these paths (the php-history target covers only
    ~/.php_history from `php -a`). A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such entries
    at that path (and that ordinary lines do not
    fire). Only the default history paths are
    scanned. No local PsySH history existed on
    kohaku-01, so the fixture layout is
    source-based.
    """
    for candidate in (
        home / ".config" / "psysh" / "psysh_history",
        home / ".config" / "psysh" / "psysh_history.jsonl",
        home / ".config" / "psysh" / "history",
        home / ".psysh" / "psysh_history",
        home / ".psysh" / "psysh_history.jsonl",
        home / ".psysh" / "history",
        home / ".psysh_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_atuin_history_targets(home: Path):
    """Yield the Atuin local history database.

    Per the Atuin documentation (docs.atuin.sh,
    Configuration, verified 2026-12-15), Atuin
    stores its data under ~/.local/share/atuin and
    the shell history database defaults to
    ~/.local/share/atuin/history.db (the db_path
    setting). Every command the shell reports is
    recorded there as a row of the local SQLite
    database with the command text stored as
    typed; the encryption Atuin applies covers
    the sync upload, not the local database, so a
    connection string with an embedded password or
    an API key assignment typed at the prompt
    leaves the credential in plaintext in that
    file. No existing target reached this path
    (the bash-history / zsh-history / fish-history
    targets cover only the shells' own flat
    history files, which Atuin keeps alongside
    rather than replacing). A pre-implementation
    probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such
    commands at that path, including inside a
    SQLite-shaped blob, and that ordinary commands
    do not fire. Only the default database path
    is scanned (db_path and the data directory
    are configurable). No local Atuin database
    existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".local" / "share" / "atuin" / "history.db"
    if candidate.is_file():
        yield candidate


def iter_mcfly_history_targets(home: Path):
    """Yield the McFly local history database files.

    Per the McFly README (github.com/cantino/mcfly,
    Database Location, verified 2026-12-15), McFly
    stores its SQLite database in the OS-standard
    location: on Linux $XDG_DATA_DIR/mcfly/history.db
    (default ~/.local/share/mcfly/history.db), and
    for legacy support the ~/.mcfly directory is
    used instead when it exists. Every command the
    shell executes is recorded there as a row of
    the SQLite database with the command text
    stored as typed, alongside the shell's own
    history file, so a connection string with an
    embedded password or an API key assignment
    typed at the prompt leaves the credential in
    plaintext in that file. No existing target
    reached this path (the bash-history /
    zsh-history / fish-history targets cover only
    the shells' own flat history files, and the
    atuin-history target covers Atuin's separate
    database). A pre-implementation probe
    confirmed the existing database_connection_url
    and generic_assignment patterns are the ones
    that fire on such commands at these paths,
    including inside a SQLite-shaped blob, and
    that ordinary commands do not fire. Only the
    documented default and legacy paths are
    scanned (the data directory is configurable).
    No local McFly database existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".local" / "share" / "mcfly" / "history.db",
        home / ".mcfly" / "history.db",
    ):
        if candidate.is_file():
            yield candidate


def iter_swipl_history_targets(home: Path):
    """Yield the SWI-Prolog per-directory history files.

    Per SWI-Prolog's own library(prolog_history)
    source (verified 2026-12-15), SWI-Prolog keeps
    a persistent commandline history per working
    directory: the history is stored in the
    directory ``dir-history`` below the
    user_app_config directory, and for each
    directory there is a file whose name is the
    base32 encoding of the directory path, holding
    the queries as typed. The Reference Manual
    gives the user_app_config directory on Linux
    as ~/.config/swi-prolog (example:
    /home/jan/.config/swi-prolog), so the history
    files live at ~/.config/swi-prolog/dir-history/.
    A query that carries a credential -- a
    connection string with an embedded password,
    or an API key assignment pasted into a query --
    therefore leaves the credential in plaintext
    in that file. No existing target reached this
    directory. A pre-implementation probe confirmed
    the existing database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines at these paths, and that
    ordinary queries do not fire. Only the
    documented default directory is scanned (an
    XDG_CONFIG_HOME override moves it). No local
    SWI-Prolog history existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    hist_dir = home / ".config" / "swi-prolog" / "dir-history"
    if hist_dir.is_dir():
        for candidate in sorted(hist_dir.iterdir()):
            if candidate.is_file():
                yield candidate


def iter_erlang_history_targets(home: Path):
    """Yield the Erlang shell history log files.

    Per the Erlang/OTP kernel application
    documentation (verified 2026-12-16), when the
    kernel parameter shell_history is enabled, the
    Erlang shell logs its history to disk between
    usages of erl, and shell_history_path defaults
    to the user's cache directory as returned by
    filename:basedir(user_cache, "erlang-history"):
    ~/.cache/erlang-history on Linux,
    ~/Library/Caches/erlang-history on macOS and
    %LOCALAPPDATA%/erlang-history on Windows. The
    directory holds rotating log files named
    erlang-shell-log.<n> (plus small .idx/.siz
    index files) with the entered lines stored as
    typed, so a line carrying a credential -- a
    connection string with an embedded password, or
    an API key assignment pasted at the prompt (the
    same history also backs the Elixir IEx shell,
    which runs on the same shell) -- leaves the
    credential in plaintext in those files. No
    existing target reached these directories. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines
    at these paths, and that ordinary shell lines
    do not fire. Only the documented default
    directories are scanned (a shell_history_path
    override moves them, and the logging itself is
    opt-in). No local Erlang history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for hist_dir in (
        home / ".cache" / "erlang-history",
        home / "Library" / "Caches" / "erlang-history",
        home / "AppData" / "Local" / "erlang-history",
    ):
        if hist_dir.is_dir():
            for candidate in sorted(hist_dir.iterdir()):
                if candidate.is_file():
                    yield candidate


def iter_racket_history_targets(home: Path):
    """Yield the Racket preferences files holding the
    Readline history.

    Per the Racket Readline documentation (verified
    2026-12-16), the Readline history is stored across
    invocations in Racket's preferences file, assuming
    Racket exits normally. Per the find-system-path
    documentation, that file is named racket-prefs.rktd
    on Unix and Windows and org.racket-lang.prefs.rktd
    on Mac OS, and it lives in the preferences
    directory: the racket subdirectory of
    $XDG_CONFIG_HOME (default ~/.config/racket) on
    Unix -- with ~/.racket used instead when the
    .config/racket directory does not exist but a
    ~/.racket directory does -- Library/Preferences
    in the home directory on Mac OS, and the Racket
    folder inside the user's application-data folder
    (%APPDATA%) on Windows. The file holds a
    symbol-keyed association list of preference
    values, with the entered REPL lines stored as
    plain strings, so a line carrying a credential --
    a connection string with an embedded password, or
    an API key assignment pasted at the prompt --
    leaves the credential in plaintext in that file.
    No existing target reached these files. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines at
    these paths, and that ordinary REPL lines do not
    fire. Only the documented default locations are
    scanned (a PLTCONFIGDIR / XDG_CONFIG_HOME override
    moves the Unix one). No local Racket preferences
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "racket" / "racket-prefs.rktd",
        home / ".racket" / "racket-prefs.rktd",
        home / "Library" / "Preferences" / "org.racket-lang.prefs.rktd",
        home / "AppData" / "Roaming" / "Racket" / "racket-prefs.rktd",
    ):
        if candidate.is_file():
            yield candidate


def iter_chez_history_targets(home: Path):
    """Yield the Chez Scheme expression-editor history file.

    Per the Chez Scheme User's Guide and the scheme(1)
    manual page (verified 2026-12-16), the expression
    editor maintains a history of expressions typed
    during and across sessions, and the history is
    saved across sessions by default in the file
    $HOME/.chezscheme_history. The location can be
    changed with the CHEZSCHEME_HISTORY environment
    variable or the --eehistory command-line option.
    Expressions are stored exactly as entered, so an
    expression carrying a credential -- a connection
    string with an embedded password, or a shell
    command string carrying an API key assignment --
    leaves the credential in plaintext in that file.
    No existing target reached ~/.chezscheme_history.
    A pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines at
    this path, and that ordinary expressions do not
    fire. Only the documented default history path is
    scanned (a CHEZSCHEME_HISTORY / --eehistory
    override is out of scope). No local
    .chezscheme_history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".chezscheme_history"
    if candidate.is_file():
        yield candidate


def iter_octave_history_targets(home: Path):
    """Yield the GNU Octave command history file.

    Per the Octave quick reference card
    (verified 2026-12-14), the history command
    writes the session history to ~/.octave_hist
    when no file argument is given (history -w),
    and Octave loads that file at startup, so
    commands typed at the Octave prompt are kept
    there in plaintext, exactly as entered. A
    command that carries a credential -- a
    connection string with an embedded password,
    or an API key assigned to a variable --
    therefore leaves the credential in plaintext
    in that file. No existing target reached
    ~/.octave_hist. A pre-implementation probe
    confirmed the existing
    database_connection_url and
    generic_assignment patterns are the ones that
    fire on such lines. Only the documented
    default filename at the home directory is
    scanned.
    """
    candidate = home / ".octave_hist"
    if candidate.is_file():
        yield candidate


def iter_ghci_history_targets(home: Path):
    """Yield the GHCi (Haskell) history files.

    Per the GHC User's Guide's GHCi chapter
    (verified 2026-12-14), by default GHCi keeps
    its global command history in
    ~/.ghc/ghci_history; newer GHC versions use
    $XDG_DATA_HOME/ghc/ghci_history instead (which
    defaults to ~/.local/share/ghc/ghci_history)
    when ~/.ghc does not exist. GHCi evaluates full
    Haskell expressions, so a connection string
    with an embedded password or an API key binding
    typed at the prompt leaves the credential in
    plaintext in one of those files. No existing
    target reached either location. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Both documented locations are scanned; the
    per-working-directory .ghci-history file used
    with -flocal-ghci-history is out of scope.
    """
    for candidate in (home / ".ghc" / "ghci_history",
                      home / ".local" / "share" / "ghc" / "ghci_history"):
        if candidate.is_file():
            yield candidate


def iter_groovysh_history_targets(home: Path):
    """Yield the Groovy shell (groovysh) history files.

    Per the Groovy language documentation's groovysh
    chapter (verified 2026-12-14), groovysh stores
    its edit-line history as state under ~/.groovy:
    $HOME/.groovy/groovysh.history in the classic
    shell, and $HOME/.groovy/groovysh_history in the
    current JLine3-based shell (shown there as the
    history-file linereader variable). groovysh
    evaluates full Groovy statements, so a connection
    string with an embedded password or an API key
    assignment typed at the prompt leaves the
    credential in plaintext in one of those files.
    No existing target reached either location. A
    pre-implementation probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Both documented filenames are scanned.
    """
    for candidate in (home / ".groovy" / "groovysh.history",
                      home / ".groovy" / "groovysh_history"):
        if candidate.is_file():
            yield candidate


def iter_php_history_targets(home: Path):
    """Yield the PHP interactive-shell history file.

    Per the PHP manual's interactive shell page (verified
    2026-12-14), the CLI SAPI provides an interactive
    shell via `php -a` when PHP is built with readline,
    and the shell stores the user's history, saved in
    the ~/.php_history file (as of PHP 8.4.0 the path
    can be changed with the PHP_HISTFILE environment
    variable); inputs are stored verbatim. A connection
    string with an embedded password or an API key
    assignment typed at the PHP prompt therefore leaves
    the credential in plaintext there. No existing
    target reached ~/.php_history. A pre-implementation
    probe confirmed the existing
    database_connection_url and generic_assignment
    patterns are the ones that fire on such lines.
    Only the documented default filename at the home
    directory is scanned (PHP_HISTFILE overrides are
    out of scope).
    """
    candidate = home / ".php_history"
    if candidate.is_file():
        yield candidate


def iter_psql_targets(home: Path):
    """Yield the psql command history file.

    Per PostgreSQL's official psql documentation
    (verified 2026-12-13), psql stores the history
    list in ~/.psql_history by default on Unix
    (HISTFILE / PSQL_HISTORY can override it, and
    %APPDATA%\\postgresql\\psql_history is the
    Windows default), and with the default
    HISTCONTROL=none every line read in interactive
    mode is saved. Lines are stored verbatim, so a
    reconnect typed inside the session with an
    embedded credential --
    \\connect postgresql://user:password@host/db --
    leaves the password in plaintext in that file.
    No existing target reached it. The embedded
    password is caught by the existing
    database_connection_url pattern; a
    pre-implementation probe confirmed that pattern
    is the only one that fires on such a line. Only
    the documented Unix default path is scanned.
    No local psql history existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".psql_history"
    if candidate.is_file():
        yield candidate


def iter_rediscli_targets(home: Path):
    """Yield the redis-cli command history file.

    Per the official Redis CLI documentation
    (verified 2026-12-13), the history of commands
    typed in interactive mode is preserved between
    restarts of the CLI in a file named
    .rediscli_history inside the user home
    directory (the REDISCLI_HISTFILE environment
    variable can use a different filename, and
    /dev/null disables it). Commands are stored
    verbatim, so an AUTH command typed in the
    session -- AUTH [username] password -- leaves
    the server password in plain text in that
    file. No existing target reached it. The
    password is caught by the dedicated
    rediscli_auth_password pattern, guarded to
    this path; a pre-implementation probe
    confirmed no existing pattern fires on such a
    line under this path. Only the documented
    default path is scanned. No local redis-cli
    history existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".rediscli_history"
    if candidate.is_file():
        yield candidate


def iter_iredis_history_targets(home: Path):
    """Yield the IRedis command history file.

    Per the IRedis default configuration file
    (iredis/data/iredisrc in the laixintao/iredis
    repository, verified 2026-12-15), the
    history_location setting defaults to
    ~/.iredis_history. The file saves the commands
    entered in the interactive client verbatim, so an
    AUTH command typed in a session -- AUTH
    [username] password, the Redis authentication
    shape -- leaves the server password in plaintext
    in that file. No existing target reached it (the
    redis-cli target reads ~/.rediscli_history only).
    The password is caught by the existing
    rediscli_auth_password pattern, whose scan_bytes
    path guard is extended to .iredis_history; a
    pre-implementation probe confirmed no pattern
    fires on such a line at that path before the
    change, and that the pattern fires on the same
    line under .rediscli_history. Only the documented
    default history path is scanned (a configured
    history_location override is out of scope). No
    local iredis history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".iredis_history"
    if candidate.is_file():
        yield candidate



def iter_valkey_history_targets(home: Path):
    """Yield the valkey-cli command history file.

    Per the official Valkey CLI documentation
    (valkey-doc topics/cli.md, verified 2026-12-15),
    the command execution history is preserved
    between restarts of the CLI in a file named
    .valkeycli_history inside the user home
    directory (the VALKEYCLI_HISTFILE environment
    variable, named in src/valkey-cli.c, can
    override it). Commands are stored verbatim, so
    an AUTH command typed in a session -- AUTH
    [username] password, the same authentication
    shape as Redis, from which Valkey was forked --
    leaves the server password in plaintext in that
    file. No existing target reached it (the
    redis-cli target reads ~/.rediscli_history
    only). The password is caught by the existing
    rediscli_auth_password pattern, whose
    scan_bytes path guard is extended to
    .valkeycli_history; a pre-implementation probe
    confirmed no pattern fires on such a line at
    that path before the change, and that the
    pattern fires on the same line under
    .rediscli_history. Only the documented default
    history path is scanned (a VALKEYCLI_HISTFILE
    override is out of scope). No local valkey-cli
    history existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".valkeycli_history"
    if candidate.is_file():
        yield candidate



def iter_henplus_history_targets(home: Path):
    """Yield the HenPlus command history file.

    Per the HenPlus source (neurolabs/henplus
    HenPlus.java, verified 2026-12-15), HISTORY_NAME
    is "history" and HENPLUSDIR is ".henplus", with
    the config directory defaulting to the user
    home, so the default history path is
    ~/.henplus/history; the HenPlus documentation
    says it stores the commandline history in that
    directory. Commands are stored verbatim, so a
    statement typed in a session such as ALTER LOGIN
    app WITH PASSWORD = '...' leaves the account
    password in plaintext in that file. No existing
    target reached it. The password is caught by the
    existing generic_assignment pattern; a
    pre-implementation probe confirmed that pattern
    fires on such a line at that path (and that
    ordinary statements do not fire). Only the
    documented default history path is scanned. No
    local HenPlus history existed on kohaku-01, so
    the fixture layout is source-based.
    """
    candidate = home / ".henplus" / "history"
    if candidate.is_file():
        yield candidate



def iter_sybase_isql_history_targets(home: Path):
    """Yield the Sybase isql command history log.

    Per the SAP/Sybase ASE isql documentation
    (Activating command history, infocenter.sybase.com,
    verified 2026-12-15), when command history
    persistence is enabled with --history p, isql
    retrieves and stores the command history log in a
    default file: on UNIX that is
    $HOME/.sybase/isql/isqlCmdHistory.log, and on
    Windows %APPDATA%\\Sybase\\isql\\isqlCmdHistory.log.
    Commands
    issued interactively are stored verbatim, so a
    statement typed in a session such as CREATE LOGIN
    app WITH PASSWORD = '...' leaves the login
    password in plaintext in that file. No existing
    target reached it. The password is caught by the
    existing generic_assignment pattern; a
    pre-implementation probe confirmed that pattern
    fires on such a line at that path (and that
    ordinary statements do not fire). Only the
    documented default history paths are scanned
    (the UNIX path, plus the Windows path added
    2026-12-16 on the same documentation).
    No local Sybase isql history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".sybase" / "isql" / "isqlCmdHistory.log",
        home / "AppData" / "Roaming" / "Sybase" / "isql" / "isqlCmdHistory.log",
    ):
        if candidate.is_file():
            yield candidate


def iter_tclsh_history_targets(home: Path):
    """Yield the tclsh (tclreadline) history file.

    Per the tclreadline man page (tclreadline(3tcl),
    Debian manpages, verified 2026-12-15), the
    .tclsh-history file in the HOME directory is the
    default history file: on startup commands are read
    from this file, and on exit the readline history is
    written to it. Lines entered interactively are
    stored verbatim, so a statement typed in a session
    such as set db-password "..." -- the shape of an
    ad-hoc credential kept in a Tcl variable while
    scripting against a database or API -- leaves that
    secret in plaintext in the history file. No existing
    target reached that path. The secret is caught by
    the existing fetchmail_password pattern; a
    pre-implementation probe confirmed that pattern
    fires on such a line at that path (and that ordinary
    statements do not fire). Only the documented default
    history path is scanned. No local tclsh history
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".tclsh-history"
    if candidate.is_file():
        yield candidate


def iter_xmaxima_history_targets(home: Path):
    """Yield the Xmaxima (Maxima GUI) history files.

    Per the Maxima manual's Runtime Environment chapter
    (maxima.sourceforge.io, verified 2026-12-15), the
    history of the last 200 commands entered in Xmaxima
    is saved in a file named xmaxima_history inside a
    maxima sub-directory of the user's local
    configuration directory (on Linux usually
    ~/.config, so ~/.config/maxima/xmaxima_history);
    when the local configuration directory is not
    found, the file is saved in the user's home
    directory under the name .xmaxima_history, which is
    also the location the maxima(1) man page documents
    ("~/.xmaxima_history -- Here Xmaxima stores the
    command history"). Commands are stored verbatim,
    so an assignment typed in a session such as
    password: "..."; -- the shape of an ad-hoc
    credential kept in a Maxima variable while working
    against a database or API -- leaves that secret in
    plaintext in the history file. No existing target
    reached either path. The secret is caught by the
    existing generic_assignment pattern; a
    pre-implementation probe confirmed that pattern
    fires on such a line at those paths (and that
    ordinary statements do not fire). Only the
    documented history paths are scanned. No local
    Xmaxima history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "maxima" / "xmaxima_history",
        home / ".xmaxima_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_gnuplot_history_targets(home: Path):
    """Yield the gnuplot session history files.

    Per the gnuplot documentation (the gnuplot manual's
    XDG / new-features notes and the 5.4.6 release notes
    on gnuplot.info, verified 2026-12-15), session
    command history is saved to
    $XDG_STATE_HOME/gnuplot_history -- XDG_STATE_HOME
    defaults to ~/.local/state, so
    ~/.local/state/gnuplot_history -- and if that file
    is not found, $HOME/.gnuplot_history is used, as in
    previous gnuplot versions. Commands are stored
    verbatim, so a string-variable assignment typed in
    a session such as
        password = "..."
    -- for example a credential kept in a gnuplot
    variable while plotting data pulled from a database
    or API -- leaves that secret in plaintext in the
    history file. No existing target reached either
    path. The secret is caught by the existing
    generic_assignment pattern; a pre-implementation
    probe confirmed that pattern fires on such a line
    at those paths (and that ordinary commands do not
    fire). Only the documented default history paths
    are scanned (a custom XDG_STATE_HOME override is
    out of scope). No local gnuplot history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".local" / "state" / "gnuplot_history",
        home / ".gnuplot_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_arangosh_history_targets(home: Path):
    """Yield the arangosh (ArangoDB Shell) history file.

    Per the official ArangoDB user-management
    documentation (docs.arango.ai, verified
    2026-12-15), creating or changing a user in
    arangosh is done with calls such as
    users.save('JohnSmith', 'mypassword') on the
    @arangodb/users module, and the documentation
    explicitly warns that running the command like
    this may store the password literally in
    ArangoShell's history (it suggests disabling
    the history with --console.history false to
    avoid that). The ArangoDB repository's
    client-tools Dockerfile (scripts/docker/deploy/
    deploy-ubuntu-client.dockerfile) notes that
    arangosh persists .arangosh.history in the home
    directory. No existing target reached
    ~/.arangosh.history. The password is caught by
    the dedicated arangosh_users_password pattern,
    guarded to this path; a pre-implementation
    probe confirmed no existing pattern fires on a
    users.save / users.update line at that path.
    Only the documented default history path is
    scanned. No local arangosh history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".arangosh.history"
    if candidate.is_file():
        yield candidate


def iter_code_server_targets(home: Path):
    """Yield the code-server configuration file.

    Per code-server's official FAQ (coder.com/docs/
    code-server, verified 2026-12-15), the first
    start writes a configuration file at
    ~/.config/code-server/config.yaml (following
    $XDG_CONFIG_HOME) holding bind-addr, auth,
    password and cert; the password line holds the
    login password in plaintext (a random password
    is generated for each new config.yaml), and the
    login it gates gives a full shell as the user.
    A hashed-password line (argon2) may replace it,
    but the plaintext form is the default. No
    existing target reached that file. The password
    is caught by the existing generic_assignment
    pattern; a pre-implementation probe confirmed
    that pattern fires exactly once on the password
    line at this path, does not fire on the
    hashed-password line, and does not fire on the
    bind-addr / auth / cert lines. Only the
    documented default path is scanned
    ($CODE_SERVER_CONFIG / --config overrides are
    out of scope). No local code-server config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "code-server" / "config.yaml"
    if candidate.is_file():
        yield candidate


def iter_bazaar_targets(home: Path):
    """Yield the Bazaar authentication file.

    Per the Bazaar documentation (verified
    2026-12-13), configuration files are located in
    $HOME/.bazaar and authentication.conf describes
    credential information for remote servers: each
    section describes one authentication definition
    and may define a password entry, stored in
    plaintext by default (password_encoding defaults
    to plaintext when absent). No existing target
    reached this file. The passwords are caught by
    the dedicated bazaar_password pattern, anchored
    on the documented assignment line shape and
    guarded to this path. No local authentication.conf
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".bazaar" / "authentication.conf"
    if candidate.is_file():
        yield candidate


def iter_cvs_targets(home: Path):
    """Yield the CVS password file.

    Per the CVS manual (Concurrent Versions System
    1.11.23, section 2.9.3, verified 2026-12-13),
    after a successful `cvs login` the pserver
    password is permanently recorded, by default in
    $HOME/.cvspass (CVS_PASSFILE can override the
    location; only the documented default path is
    scanned). The passwords are held in a trivial
    encoding of the cleartext that the manual itself
    says will not prevent even a naive attacker from
    gaining the password, so a leftover .cvspass is
    effectively a plaintext password store. No
    existing target reached this file. The scrambled
    values are caught by the dedicated cvs_password
    pattern, anchored on the documented line shape
    and guarded to this path. No local .cvspass
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".cvspass"
    if candidate.is_file():
        yield candidate


def iter_flexget_targets(home: Path):
    """Yield the FlexGet configuration files.

    Per the FlexGet documentation (flexget.com /
    PyPI project page, verified 2026-12-13),
    FlexGet reads a YAML configuration file named
    config.yml from ~/.flexget (the classic
    location) or ~/.config/flexget (the XDG
    location). Download and site plugins take
    their service credentials directly in that
    file -- for example the transmission plugin's
    username / password pair, the deluge /
    rtorrent / qbittorrent plugin passwords, and
    the web_server web_ui password -- so service
    passwords are stored in plain text there. No
    existing target reached either file. The
    password values are caught by the existing
    generic_assignment pattern; a
    pre-implementation probe confirmed that,
    after the path guards of the dedicated
    patterns are applied, generic_assignment is
    the only pattern that fires on such a line
    under either config.yml path. Only the two
    documented default paths are scanned. No
    local FlexGet config existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".flexget" / "config.yml",
        home / ".config" / "flexget" / "config.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_duckdb_targets(home: Path):
    """Yield the DuckDB CLI command history file.

    Per DuckDB's official CLI documentation
    (verified 2026-12-13), the CLI reads and writes
    several files in the user's home directory,
    including ~/.duckdb_history, which holds the
    command history. History lines are stored
    verbatim, so an ATTACH statement typed in the
    session with an embedded credential --
    ATTACH 'postgres://user:password@host/db' AS pg
    (TYPE postgres); -- leaves the password in
    plaintext in that file. No existing target
    reached it. The embedded password is caught by
    the existing database_connection_url pattern; a
    pre-implementation probe confirmed that pattern
    is the only one that fires on such lines (it
    fired on both the postgres and mysql ATTACH
    lines in the probe). No local .duckdb_history
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".duckdb_history"
    if candidate.is_file():
        yield candidate


def iter_mysql_history_targets(home: Path):
    """Yield the MySQL client command history file.

    Per MySQL's official mysql client logging
    documentation (verified 2026-12-13), on Unix the
    mysql client writes statements executed
    interactively to a history file named
    .mysql_history in the user's home directory by
    default (MYSQL_HISTFILE can override it), and the
    documentation warns that the file should be
    protected with a restrictive access mode because
    sensitive information might be written to it, such
    as the text of SQL statements that contain
    passwords. The canonical such statement is
    CREATE USER / ALTER USER ... IDENTIFIED BY
    'password', which leaves the account password in
    plaintext in that file. No existing target reached
    it, and a pre-implementation probe confirmed no
    existing pattern fires on IDENTIFIED BY lines, so
    the dedicated mysql_identified_by pattern (guarded
    to this path only) catches them. Only the
    documented default path is scanned. No local
    .mysql_history existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".mysql_history"
    if candidate.is_file():
        yield candidate


def iter_snowsql_targets(home: Path):
    """Yield the SnowSQL configuration file.

    Per Snowflake's official SnowSQL documentation
    (verified 2026-12-13), the SnowSQL configuration
    file is named config and lives by default in
    ~/.snowsql/ on Linux/macOS, and the password for
    a connection can be defined in that file using
    the `password` option in the [connections]
    section (or a named [connections.<name>]
    section). The password is stored in that file in
    plaintext. The existing snowflake target reads
    ~/.snowflake/connections.toml and
    ~/.snowflake/config.toml only, so no existing
    target reached ~/.snowsql/config. The plaintext
    password is caught by the dedicated
    snowsql_password pattern (guarded to this path
    only); a pre-implementation probe confirmed the
    existing generic_assignment pattern also fires
    on such lines. Only the documented
    default path is scanned. No local .snowsql
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".snowsql" / "config"
    if candidate.is_file():
        yield candidate


def iter_snowsql_history_targets(home: Path):
    """Yield the SnowSQL interactive history file.

    Per the SnowSQL documentation (verified
    2026-12-14), the interactive command line history
    file is named history and is located in
    ~/.snowsql/, and Snowflake's official CREATE USER
    documentation documents CREATE USER name
    PASSWORD = '<string>' with the password enclosed
    in single or double quotes (ALTER USER ... SET
    PASSWORD = '<string>' uses the same shape), so a
    user-management statement typed in an interactive
    SnowSQL session leaves the account password in
    plaintext in that history file. The existing
    snowsql target reads ~/.snowsql/config only, so
    no existing target reached ~/.snowsql/history.
    The plaintext password is caught by the dedicated
    snowsql_user_password pattern (guarded to this
    path only); a pre-implementation probe confirmed
    the existing generic_assignment pattern also
    fires on such lines. Only the documented default
    path is scanned. No local .snowsql existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".snowsql" / "history"
    if candidate.is_file():
        yield candidate


def iter_mariadb_history_targets(home: Path):
    """Yield the MariaDB client command history file.

    Per the MariaDB client manual (mariadb(1), verified
    2026-12-13), on Unix the mariadb client writes a
    record of executed statements to a history file
    named .mariadb_history in the user's home directory
    by default (MARIADB_HISTFILE can override it; for
    backwards compatibility .mysql_history is used only
    when .mariadb_history is missing), and the manual
    warns that the file should be protected with a
    restrictive access mode because sensitive
    information might be written to it, such as the text
    of SQL statements that contain passwords. The
    canonical such statement is CREATE USER / ALTER
    USER ... IDENTIFIED BY 'password', which leaves the
    account password in plaintext in that file. The
    existing mysql-history target reads ~/.mysql_history
    only, so no existing target reached
    ~/.mariadb_history, and a pre-implementation probe
    confirmed no pattern fires on IDENTIFIED BY lines at
    that path (the mysql_identified_by guard admitted
    .mysql_history only). This target reuses the
    dedicated mysql_identified_by pattern with its
    scan_bytes guard extended to .mariadb_history.
    Only the documented default path is scanned. No
    local .mariadb_history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".mariadb_history"
    if candidate.is_file():
        yield candidate


def iter_clickhouse_history_targets(home: Path):
    """Yield the ClickHouse client command history file.

    Per the official ClickHouse client documentation
    (verified 2026-12-13), clickhouse-client keeps a
    history of entered commands and writes it to
    ~/.clickhouse-client-history by default. The history
    is verbatim, so a statement typed in a session such
    as CREATE USER ... IDENTIFIED WITH sha256_password
    BY 'password' (or the short form IDENTIFIED BY
    'password', both documented in the ClickHouse
    CREATE USER syntax) leaves the account password in
    plaintext in that file; with sha256_password the
    typed value is the plaintext password itself, which
    the server hashes. The existing mysql-history and
    mariadb-history targets read ~/.mysql_history and
    ~/.mariadb_history only, so no existing target
    reached ~/.clickhouse-client-history, and a
    pre-implementation probe confirmed no pattern fires
    on IDENTIFIED BY lines at that path (the
    mysql_identified_by guard admitted .mysql_history
    and .mariadb_history only). This target reuses the
    dedicated mysql_identified_by pattern, whose regex
    already covers the IDENTIFIED [WITH <method>] BY
    shape, with its scan_bytes guard extended to
    .clickhouse-client-history. Only the documented
    default path is scanned. No local
    .clickhouse-client-history existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".clickhouse-client-history"
    if candidate.is_file():
        yield candidate


def iter_cqlsh_history_targets(home: Path):
    """Yield the Cassandra cqlsh command history file.

    Per the DataStax / Apache Cassandra cqlsh
    documentation (verified 2026-12-14), when a cqlsh
    session exits, the command history is appended to
    ~/.cassandra/cqlsh_history by default (the
    CQL_HISTORY environment variable can relocate it;
    only the documented default path is scanned), and
    the history is stored in plaintext exactly as
    entered, including arguments that might contain
    sensitive values. A statement typed in a session
    such as CREATE ROLE ... WITH PASSWORD = 'password'
    AND LOGIN = true (or the legacy CREATE USER ...
    WITH PASSWORD 'password' form, both in the Apache
    Cassandra CREATE ROLE documentation, verified
    2026-12-14) therefore leaves the account password
    in plaintext in that file. The existing cassandra
    target reads ~/.cassandra/cqlshrc only, so no
    existing target reached
    ~/.cassandra/cqlsh_history. The password is caught
    by the dedicated cqlsh_with_password pattern
    (guarded to this path only); a pre-implementation
    probe confirmed the existing generic_assignment
    pattern also fires on the WITH PASSWORD = form.
    No local .cassandra directory existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".cassandra" / "cqlsh_history"
    if candidate.is_file():
        yield candidate


def iter_cypher_shell_history_targets(home: Path):
    """Yield the Neo4j Cypher Shell statement history files.

    Per the Neo4j Operations Manual (verified 2026-12-14),
    cypher-shell saves its statement history by default to
    <user home>/.neo4j/.cypher_shell_history (the --history
    option / NEO4J_CYPHER_SHELL_HISTORY can change it);
    older versions used ~/.cypher_shell_history, so both
    locations are yielded. The Cypher Manual documents
    CREATE USER name SET PASSWORD 'password' and ALTER
    USER name SET PASSWORD 'password' with the password
    as a plaintext string literal, so a user-management
    statement typed in a session leaves the account
    password in plaintext in the history file. No
    existing target reached either path. The password is
    caught by the dedicated cypher_shell_set_password
    pattern (guarded to these paths only); a
    pre-implementation probe confirmed the same lines are
    also caught by fetchmail_password, so the mutation
    expectation is honestly recorded as two pairs. No
    local .neo4j directory or .cypher_shell_history file
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".neo4j" / ".cypher_shell_history",
        home / ".cypher_shell_history",
    ):
        if candidate.is_file():
            yield candidate


def iter_sqlline_history_targets(home: Path):
    """Yield the SQLLine command history file.

    Per the SQLLine manual (julianhyde.github.io/sqlline,
    verified 2026-12-14), the !connect command takes the
    JDBC URL, followed by the username and password
    (followed optionally by the driver class name), and
    the historyFile variable defaults to
    $HOME/.sqlline/history on UNIX, Linux and Mac OS. A
    connect typed in a session therefore leaves the
    account password in plaintext in that file. No
    existing target reached ~/.sqlline/history. The
    password is caught by the dedicated
    sqlline_connect_password pattern (guarded to this
    path only); a pre-implementation probe confirmed no
    existing pattern fires on such lines. No local
    .sqlline directory existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".sqlline" / "history"
    if candidate.is_file():
        yield candidate


def iter_beeline_history_targets(home: Path):
    """Yield the Apache Hive Beeline command history file.

    Per Apache Hive issue HIVE-13091 (verified
    2026-12-14), the Beeline client logs the username
    and password from a connect command into the
    Beeline history file, usually found at
    ~/.beeline/history. The Apache Hive HiveServer2
    Clients documentation (verified 2026-12-14) shows
    the canonical command shape: !connect
    jdbc:hive2://host:port/db username password (an
    optional driver class name may follow). A connect
    typed in a session therefore leaves the account
    password in plaintext in that file. No existing
    target reached ~/.beeline/history. The password
    is caught by the dedicated
    beeline_connect_password pattern (guarded to this
    path only); a pre-implementation probe confirmed
    no existing pattern fires on such lines. No local
    .beeline directory existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".beeline" / "history"
    if candidate.is_file():
        yield candidate


def iter_impala_targets(home: Path):
    """Yield the Apache Impala shell config file (~/.impalarc)."""
    candidate = home / ".impalarc"
    if candidate.is_file():
        yield candidate


def iter_vsql_history_targets(home: Path):
    """Yield the Vertica vsql command history files.

    Per the Vertica vsql Command Line Editing documentation
    (verified 2026-12-14), command history is automatically
    saved in ~/.vsql_history when vsql exits and is reloaded
    when vsql starts; older Vertica documentation names the
    history file ~/.vsql_hist, so both locations are yielded.
    The history saves executed lines, so a statement typed in
    a session such as CREATE USER name IDENTIFIED BY
    'password' (the shape documented in the Vertica CREATE
    USER reference, with the password as a plaintext string
    literal; ALTER USER uses the same IDENTIFIED BY shape)
    leaves the account password in plaintext in that file.
    The existing mysql-history / mariadb-history /
    clickhouse-history targets read their own history files
    only, so no existing target reached either vsql history
    path, and a pre-implementation probe confirmed no
    pattern fires on IDENTIFIED BY lines at those paths
    (the mysql_identified_by guard admitted the three
    earlier history paths only). This target reuses the
    dedicated mysql_identified_by pattern, whose regex
    already covers the IDENTIFIED BY '...' shape, with its
    scan_bytes guard extended to .vsql_history and
    .vsql_hist. Only the documented history paths are
    scanned. No local .vsql_history or .vsql_hist existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".vsql_history",
        home / ".vsql_hist",
    ):
        if candidate.is_file():
            yield candidate


def iter_cockroach_history_targets(home: Path):
    """Yield the CockroachDB SQL shell command history file.

    Per the CockroachDB source (pkg/cli/clisqlshell/sql.go,
    verified 2026-12-14 via gh code search), the SQL shell
    history file defaults to ~/.cockroachsql_history
    (cmdHistFile = envutil.EnvOrDefaultString(
    "COCKROACH_SQL_CLI_HISTORY", ".cockroachsql_history")),
    and the cockroach sql documentation says command
    history becomes active in interactive terminal
    sessions. The history saves executed lines, so a
    statement typed in a session such as CREATE USER name
    WITH PASSWORD 'password' (the shape documented in the
    CockroachDB CREATE USER reference, with the password
    as a plaintext string literal; ALTER USER uses the
    same WITH PASSWORD shape) leaves the account password
    in plaintext in that file. No existing target reached
    that path, and a pre-implementation probe confirmed
    the dedicated cqlsh_with_password pattern was guarded
    away from it (only the fetchmail_password pattern,
    whose password-keyword shape also matches the line,
    fired there). This target reuses the dedicated
    cqlsh_with_password pattern, whose regex already
    covers the WITH PASSWORD '...' shape, with its
    scan_bytes guard extended to .cockroachsql_history.
    Only the documented default history path is scanned.
    No local .cockroachsql_history existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    candidate = home / ".cockroachsql_history"
    if candidate.is_file():
        yield candidate



def iter_trino_history_targets(home: Path):
    """Yield the Trino CLI command history file.

    Per the Trino CLI documentation (trino.io/docs/
    current/client/cli.html, verified 2026-12-15), the
    --history-file option defaults to ~/.trino_history
    (the TRINO_HISTORY_FILE environment variable can
    change it), and the CLI keeps a history of previously
    used commands there. The history saves executed
    lines, so a statement typed in a session such as
    CREATE CATALOG name USING postgresql WITH
    ("connection-password" = 'password') -- the dynamic
    catalog creation shape whose connector properties
    carry the backing store's password as a plaintext
    string literal -- leaves that password in plaintext
    in that file. No existing target reached that path.
    A pre-implementation probe confirmed the existing
    generic_assignment pattern fires on such a line at
    that path (1 hit), so no dedicated pattern was
    added. Only the documented default history path is
    scanned. No local .trino_history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".trino_history"
    if candidate.is_file():
        yield candidate



def iter_presto_history_targets(home: Path):
    """Yield the Presto CLI command history file.

    Per the Presto release notes for release 0.208
    (prestodb.io/docs/current/release/release-0.208.html,
    verified 2026-12-15), the CLI keeps a history file
    whose location the PRESTO_HISTORY_FILE environment
    variable can override; the default location is
    ~/.presto_history in the user's home directory, and
    the CLI keeps a history of previously used commands
    there. The history saves executed lines, so a
    statement typed in a session such as CREATE CATALOG
    name USING postgresql WITH
    ("connection-password" = 'password') -- the dynamic
    catalog creation shape whose connector properties
    carry the backing store's password as a plaintext
    string literal -- leaves that password in plaintext
    in that file. No existing target reached that path
    (the separate trino-history target covers the Trino
    CLI's ~/.trino_history only). A pre-implementation
    probe confirmed the existing generic_assignment
    pattern fires on such a line at that path (1 hit),
    so no dedicated pattern was added. Only the
    documented default history path is scanned. No
    local .presto_history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".presto_history"
    if candidate.is_file():
        yield candidate



def iter_scala_history_targets(home: Path):
    """Yield the Scala REPL history files.

    Per the Scala 2 REPL source (FileBackedHistory,
    verified 2026-12-15), the REPL's persistent history
    file defaults to .scala_history in the user's home
    directory, and the Scala 3 (dotty) scala(1) man page
    lists ~/.dotty_history as the history of the lines
    entered in the REPL. The current scala/scala REPL
    frontend source (ShellConfig.scala, verified
    2026-12-16 via the GitHub API) sets its history file
    to $userHome/.scala_history_jline3, the JLine3-based
    REPL's history file, which no target reached. Both files save the lines typed
    at the prompt verbatim, so a definition typed in a
    session such as val dbPassword = "..." -- the shape
    of an ad-hoc database or API credential kept in a
    REPL variable while exploring -- leaves that secret
    in plaintext in the history file. No existing target
    reached either path. A pre-implementation probe
    confirmed the existing generic_assignment pattern
    fires on such a line at both paths (1 hit each), so
    no dedicated pattern was added. Only the documented
    default history paths are scanned. No local
    .scala_history or .dotty_history existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".scala_history",
        home / ".dotty_history",
        home / ".scala_history_jline3",
    ):
        if candidate.is_file():
            yield candidate



def iter_clj_history_targets(home: Path):
    """Yield the Clojure REPL (clj) history file.

    Per the official Clojure CLI reference (clojure.org,
    verified 2026-12-15), clj is the Clojure CLI wrapper
    that uses rlwrap for REPL line editing, and rlwrap
    stores the history of the wrapped command in
    ~/.<command>_history -- for clj that is
    ~/.clj_history in the user's home directory. The file
    saves the lines typed at the prompt verbatim, so a
    definition typed in a session such as
    (def db-password "...") -- the shape of an ad-hoc
    database or API credential kept in a REPL var while
    exploring -- leaves that secret in plaintext in the
    history file. No existing target reached that path. A
    pre-implementation probe confirmed the existing
    fetchmail_password pattern fires on such a line at
    that path (1 hit), so no dedicated pattern was added.
    Only the documented default history path is scanned.
    No local .clj_history existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".clj_history"
    if candidate.is_file():
        yield candidate



def iter_utop_history_targets(home: Path):
    """Yield the utop (OCaml toplevel) history files.

    Per the utop documentation (ocaml.org package docs for
    utop, verified 2026-12-15), utop is the improved
    OCaml toplevel whose UTop.history_file_name setting
    names the file its line history is loaded from and
    saved to. The documented locations are the legacy
    ~/.utop-history and, in current releases that follow
    the XDG base directory specification, the file
    utop-history under $XDG_STATE_HOME/utop (which
    defaults to ~/.local/state/utop/utop-history, per the
    ArchWiki XDG support table for ocaml-utop). Both
    files save the phrases typed at the prompt verbatim,
    so a binding typed in a session such as
    let db_password = "...";; -- the shape of an ad-hoc
    database or API credential kept in a toplevel binding
    while exploring -- leaves that secret in plaintext in
    the history file. No existing target reached either
    path. A pre-implementation probe confirmed the
    existing generic_assignment pattern fires on such a
    line at both paths (1 hit each), so no dedicated
    pattern was added. Only the documented default
    history paths are scanned (a user-overridden
    history_file_name is out of scope). No local utop
    history existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    for candidate in (
        home / ".utop-history",
        home / ".local" / "state" / "utop" / "utop-history",
    ):
        if candidate.is_file():
            yield candidate



def iter_guile_history_targets(home: Path):
    """Yield the Guile REPL history file.

    Per the Guile Reference Manual (gnu.org, Loading
    Readline Support, verified 2026-12-15), once the
    (ice-9 readline) module is activated, all lines
    entered interactively are stored in a history, and
    when the Guile session is quit the history is saved
    to the file .guile_history in the user's home
    directory (a different file can be chosen with the
    GUILE_HISTORY environment variable). The file saves
    the entered lines verbatim, so a definition typed in
    a session such as (define db-password "...") -- the
    shape of an ad-hoc database or API credential kept
    in a REPL binding while exploring -- leaves that
    secret in plaintext in the history file. No existing
    target reached that path. A pre-implementation probe
    confirmed the existing fetchmail_password pattern
    fires on such a line at that path (1 hit), so no
    dedicated pattern was added. Only the documented
    default history path is scanned (a GUILE_HISTORY
    override is out of scope). No local Guile history
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".guile_history"
    if candidate.is_file():
        yield candidate



def iter_mycli_history_targets(home: Path):
    """Yield the mycli command history file.

    Per the mycli configuration documentation
    (mycli.net/config, verified 2026-12-15), the
    sample configuration shows ``history_file =
    ~/.mycli-history`` as the interactive query
    history location (the MYCLI_HISTFILE environment
    variable names the same default in the source).
    The file saves the queries entered in the REPL
    verbatim, so a statement typed in a session such
    as CREATE USER fixture IDENTIFIED BY '...' -- the
    MySQL user-management shape, with the password as
    a plaintext string literal (ALTER USER uses the
    same IDENTIFIED BY shape) -- leaves that password
    in plaintext in the history file. The existing
    mycli target only reaches the configuration files
    ~/.myclirc and ~/.config/mycli/myclirc, not this
    history file. A pre-implementation probe confirmed
    no pattern fires on IDENTIFIED BY lines at that
    path (the mysql_identified_by guard admitted the
    earlier history paths only), so this target reuses
    the dedicated mysql_identified_by pattern, whose
    regex already covers the IDENTIFIED BY '...' shape,
    with its scan_bytes guard extended to
    .mycli-history. Only the documented default
    history path is scanned (a user-configured
    history_file override is out of scope). No local
    mycli history existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".mycli-history"
    if candidate.is_file():
        yield candidate


def iter_usql_history_targets(home: Path):
    """Yield the usql command history file.

    Per the usql env package documentation
    (pkg.go.dev/github.com/xo/usql/env, verified
    2026-12-15), HistoryFile returns the path to the
    history file and defaults to ~/.usql_history
    (overridden by the USQL_HISTORY environment
    variable). The file saves the commands entered in
    the interactive interpreter verbatim, so a connect
    command typed in a session such as
    ``\\c postgres://user:password@host/db`` -- the
    usql/psql-style meta command carrying the database
    password in the URL userinfo -- and an
    ALTER USER ... WITH PASSWORD '...' statement both
    leave that password in plaintext in the history
    file. The existing usql target only reaches the
    configuration file ~/.config/usql/config.yaml, not
    this history file. A pre-implementation probe
    confirmed the existing database_connection_url
    pattern fires on the connect line at that path and
    fetchmail_password fires on the ALTER USER line, so
    no dedicated pattern was added. Only the
    documented default history path is scanned (a
    USQL_HISTORY override is out of scope). No local
    usql history existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".usql_history"
    if candidate.is_file():
        yield candidate


def iter_pgcli_history_targets(home: Path):
    """Yield the pgcli command history file.

    Per the pgcli configuration documentation
    (pgcli.com/config, verified 2026-12-15), the
    history_file setting names where pgcli keeps its
    interactive query history, and its documented
    default location on Unix/Linux is
    ~/.config/pgcli/history (the sample config shows
    ``history_file = default`` resolving to that path).
    The file saves the queries entered in the REPL
    verbatim, so a statement typed in a session such as
    ALTER USER app WITH PASSWORD '...' -- the shape of
    an ad-hoc credential change typed at the prompt --
    leaves that password in plaintext in the history
    file. The existing pgcli target only reaches the
    config file at ~/.config/pgcli/config, not this
    history file in the same directory. A
    pre-implementation probe confirmed the existing
    fetchmail_password pattern fires on such a line at
    that path (1 hit), so no dedicated pattern was
    added. Only the documented default history path is
    scanned (a user-configured history_file override
    is out of scope). No local pgcli history existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "pgcli" / "history"
    if candidate.is_file():
        yield candidate



def iter_hive_history_targets(home: Path):
    """Yield the Apache Hive CLI command history file.

    Per the Apache Hive CLI documentation
    (LanguageManual Cli, verified 2026-12-15), the
    Hive CLI logs the commands entered in an
    interactive session (the most recent 100,000
    lines) to $HOME/.hivehistory. The file saves the
    commands verbatim, one per line, so a statement
    typed in a session such as
    set hive.jdbc.password=... -- the documented
    Hive JDBC storage-handler property for the
    password of a JDBC-backed external table -- or a
    CREATE EXTERNAL TABLE ... TBLPROPERTIES line
    carrying "hive.jdbc.password" = "..." leaves
    that password in plaintext in the history file.
    No existing target reached that file (the
    separate beeline-history target covers
    ~/.beeline/history only). A pre-implementation
    probe confirmed the existing generic_assignment
    pattern fires on such lines at that path (1 hit
    each), so no dedicated pattern was added. No
    local Hive CLI history existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".hivehistory"
    if candidate.is_file():
        yield candidate



def iter_iotdb_history_targets(home: Path):
    """Yield the Apache IoTDB CLI command history files.

    Per the Apache IoTDB CLI source
    (iotdb-client/cli JlineUtils.java, verified
    2026-12-15), unless CLI history is disabled the
    CLI saves its command history (JLine default
    history, up to 500 commands / 10 KB) to a file in
    the user's home directory named
    .iotdb_history-<host hash>-<port>-<username hash>,
    one file per server/user combination. The file
    saves the commands verbatim, so a statement typed
    in a session such as CREATE PIPE ... WITH SINK
    (..., 'password' = '...') -- the documented IoTDB
    Pipe sink password parameter -- leaves that
    password in plaintext in the history file. No
    existing target reached those files. A
    pre-implementation probe confirmed the existing
    generic_assignment pattern fires on such a line
    at that path (1 hit), so no dedicated pattern was
    added. No local IoTDB CLI history existed on
    kohaku-01, so the fixture layout is source-based.
    """
    for candidate in sorted(home.glob(".iotdb_history*")):
        if candidate.is_file():
            yield candidate



def iter_mclient_history_targets(home: Path):
    """Yield the MonetDB mclient command history files.

    Per the MonetDB mclient source
    (clients/mapiclient/ReadlineTools.c, verified
    2026-12-15), when history saving is enabled
    (mclient -H / --history) the client saves its
    command history to a file in the user's home
    directory named .mapiclient_history_<language>,
    e.g. .mapiclient_history_sql for the default SQL
    language. The file saves the statements verbatim,
    so a statement typed in a session such as
    CREATE USER ... WITH PASSWORD '...' -- the
    documented MonetDB user-creation syntax -- leaves
    that password in plaintext in the history file.
    No existing target reached those files. A
    pre-implementation probe confirmed the existing
    fetchmail_password pattern fires on such a line
    at that path (1 hit), so no dedicated pattern was
    added. No local mclient history existed on
    kohaku-01, so the fixture layout is source-based.
    """
    for candidate in sorted(home.glob(".mapiclient_history*")):
        if candidate.is_file():
            yield candidate



def iter_mssqlcli_history_targets(home: Path):
    """Yield the mssql-cli command history file.

    Per the mssql-cli source (dbcli/mssql-cli:
    mssqlcli/config.py and mssqlcli/mssql_cli.py,
    verified 2026-12-15), the history_file setting
    names where mssql-cli keeps its interactive query
    history, and the default ("default") resolves to
    config_location() + "history", where
    config_location() on Unix is ~/.config/mssqlcli/,
    so the default history path is
    ~/.config/mssqlcli/history. The file saves the
    queries entered in the REPL verbatim, so a T-SQL
    statement typed in a session such as
    ALTER LOGIN app WITH PASSWORD = '...' -- the
    documented shape of an ad-hoc login password
    change -- leaves that password in plaintext in
    the history file. No existing target reached
    that file (the mssqlclirc sample comment names
    a ~/.config/mssql-cli/ spelling, but the code
    path above is authoritative). A
    pre-implementation probe confirmed the existing
    generic_assignment pattern fires on such a line
    at that path (1 hit), so no dedicated pattern
    was added. Only the documented default history
    path is scanned (a user-configured history_file
    override is out of scope). No local mssql-cli
    history existed on kohaku-01, so the fixture
    layout is source-based.
    """
    candidate = home / ".config" / "mssqlcli" / "history"
    if candidate.is_file():
        yield candidate


def iter_mysqlsh_history_targets(home: Path):
    """Yield the MySQL Shell SQL-mode history files.

    Per the MySQL Shell release notes and configuration
    documentation (verified 2026-12-14), the user
    configuration path defaults to ~/.mysqlsh/ on Unix and
    holds the Shell history file; the history is split by
    language into history.sql / history.js / history.py
    (older descriptions name a single "history" file), and
    when history autosave is enabled the entered statements
    persist there across sessions. SQL-mode statements are
    saved to history.sql, so a statement typed in a session
    such as CREATE USER name IDENTIFIED BY 'password' (the
    shape documented in the MySQL CREATE USER reference,
    with the password as a plaintext string literal; ALTER
    USER uses the same IDENTIFIED BY shape) leaves the
    account password in plaintext in that file. The
    existing mysql-history target reads ~/.mysql_history
    only, so no existing target reached the MySQL Shell
    history paths, and a pre-implementation probe confirmed
    no pattern fires on IDENTIFIED BY lines at those paths
    (the mysql_identified_by guard admitted the earlier
    history paths only). This target reuses the dedicated
    mysql_identified_by pattern, whose regex already
    covers the IDENTIFIED BY '...' shape, with its
    scan_bytes guard extended to .mysqlsh/history.sql and
    .mysqlsh/history. Only the documented SQL history
    paths are scanned (history.js / history.py hold
    JavaScript / Python mode input, not SQL statements).
    No local .mysqlsh existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".mysqlsh" / "history.sql",
        home / ".mysqlsh" / "history",
    ):
        if candidate.is_file():
            yield candidate


def iter_influx_history_targets(home: Path):
    """Yield the InfluxDB 1.x CLI (influx) command history file.

    Per the InfluxDB 1 documentation for the influx
    CLI (verified 2026-12-14), influx stores the last
    1,000 commands in the user's home directory in
    .influx_history, and the InfluxDB authentication
    documentation documents CREATE USER name WITH
    PASSWORD 'password' (with ALL PRIVILEGES for
    admins; SET PASSWORD FOR name = 'password' is
    the password-change form), with the password as
    a single-quoted plaintext string, so a
    user-management statement typed in an interactive
    session leaves the account password in plaintext
    in that history file. The existing influxdb
    target reads ~/.influxdbv2/configs only, so no
    existing target reached ~/.influx_history. A
    pre-implementation probe confirmed the dedicated
    cqlsh_with_password pattern was guarded away
    from this path (only the fetchmail_password
    pattern, whose password-keyword shape also
    matches the line, fired there). This target
    reuses the dedicated cqlsh_with_password
    pattern, whose regex already covers the
    WITH PASSWORD '...' shape, with its scan_bytes
    guard extended to .influx_history. Only the
    documented default history path is scanned. No
    local .influx_history existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    candidate = home / ".influx_history"
    if candidate.is_file():
        yield candidate


def iter_spotifyd_targets(home: Path):
    """Yield the per-user spotifyd configuration file.

    Per the spotifyd README / configuration documentation
    (verified 2026-12-13), the spotifyd daemon searches
    for spotifyd.conf in the XDG config directories; the
    per-user file is ~/.config/spotifyd/spotifyd.conf,
    whose [global] section holds the Spotify account
    password in cleartext on the `password` line
    (use_keyring / password_cmd are documented
    alternatives that store nothing in the file). No
    existing target reached this file. The stored
    password is caught by the spotifyd_password pattern
    anchored on the bare `password` assignment line and
    guarded to this exact path. No local spotifyd.conf
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "spotifyd" / "spotifyd.conf"
    if candidate.is_file():
        yield candidate


def iter_mutt_targets(home: Path):
    """Yield the Mutt configuration files (muttrc).

    Per the Mutt documentation (manual configuration
    variables chapter and the ArchWiki Mutt page, verified
    2026-12-11), Mutt searches ~/.muttrc, ~/.mutt/muttrc
    and $XDG_CONFIG_HOME/mutt/muttrc (default
    ~/.config/mutt/muttrc) for its configuration, and the
    imap_pass / pop_pass / smtp_pass variables hold the
    account passwords in cleartext in that file (the
    manual warns the muttrc should only be used for this
    on a fairly secure machine; unset variables make Mutt
    prompt instead). No existing target reached any of
    these files. The stored passwords are caught by the
    new mutt_password pattern anchored on the
    imap/pop/smtp _pass variables. No local muttrc
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".muttrc",
        home / ".mutt" / "muttrc",
        home / ".config" / "mutt" / "muttrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_neomutt_targets(home: Path):
    """Yield NeoMutt configuration files containing account settings."""
    for candidate in (
        home / ".config" / "neomutt" / "neomuttrc",
        home / ".neomuttrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_offlineimap_targets(home: Path):
    """Yield the OfflineIMAP configuration file.

    Per the OfflineIMAP documentation and shipped example
    configuration (verified 2026-12-11), OfflineIMAP reads
    ~/.offlineimaprc by default, and the remotepass option
    in a [Repository ...] section holds the IMAP account
    password in cleartext in that file (remotepasseval and
    remotepassfile exist precisely so users can avoid
    storing it there). No existing target reached this
    file. The stored password is caught by the new
    offlineimap_password pattern anchored on the exact
    remotepass key. No local .offlineimaprc existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".offlineimaprc"
    if candidate.is_file():
        yield candidate


def iter_mbsync_targets(home: Path):
    """Yield the isync/mbsync configuration files.

    Per the isync mbsync(1) documentation and configuration
    examples (verified 2026-12-11), mbsync reads
    ~/.mbsyncrc by default (an XDG copy is also in use at
    ~/.config/isync/mbsyncrc), and the Pass option in an
    IMAPAccount / IMAPStore section holds the IMAP account
    password in cleartext in that file (PassCmd exists
    precisely so users can avoid storing it there). No
    existing target reached either file. The stored
    password is caught by the new mbsync_password pattern
    anchored on a line starting with the exact Pass option.
    No local .mbsyncrc existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".mbsyncrc",
        home / ".config" / "isync" / "mbsyncrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_msmtp_targets(home: Path):
    """Yield the msmtp user configuration files.

    Per the msmtp manual's Configuration files chapter
    (marlam.de, verified 2026-12-11), msmtp loads a user
    configuration file: ~/.msmtprc is tried first, followed
    by $XDG_CONFIG_HOME/msmtp/config (default
    ~/.config/msmtp/config). The `password` command in
    that file stores the SMTP authentication password in
    cleartext (the manual advises passwordeval or a key
    ring instead). No existing target reached either
    file. The stored password is caught by the new
    msmtp_password pattern anchored on the
    whitespace-separated `password` command line. No
    local msmtp config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".msmtprc",
        home / ".config" / "msmtp" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_mpop_targets(home: Path):
    """Yield the mpop user configuration files.

    Per the mpop manual's Configuration file chapter
    (marlam.de, verified 2026-12-11), the default
    configuration file is ~/.mpoprc or
    $XDG_CONFIG_HOME/mpop/config (default
    ~/.config/mpop/config), and the `password` command in
    that file stores the POP3 authentication password in
    cleartext (the manual advises passwordeval or a key
    ring instead). No existing target reached either
    file. The stored password is caught by the new
    mpop_password pattern anchored on the
    whitespace-separated `password` command line. No
    local mpop config existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".mpoprc",
        home / ".config" / "mpop" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_getmail_targets(home: Path):
    """Yield the getmail rc files.

    Per the getmail configuration documentation
    (getmail6.org, verified 2026-12-11), getmail keeps
    its configuration in a directory that follows the
    XDG basedir specification ($XDG_CONFIG_HOME/getmail/,
    default ~/.config/getmail/), with ~/.getmail/ also
    checked for backward compatibility, and the default
    rc file name is getmailrc. The [retriever] section's
    `password` parameter stores the mail account
    password in cleartext in that file (the documentation
    warns other users should not be able to read the
    directory). No existing target reached either file.
    The stored password is caught by generic_assignment
    on the `password = value` line. No local getmail
    config existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    for candidate in (
        home / ".getmail" / "getmailrc",
        home / ".config" / "getmail" / "getmailrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_pidgin_targets(home: Path):
    """Yield the Pidgin / libpurple accounts file.

    Per the Pidgin developers' PlainTextPasswords page
    (developer.pidgin.im, verified 2026-12-11), libpurple
    (and therefore Pidgin and Finch) stores account
    passwords unencrypted in the accounts.xml file when
    the user chooses to remember a password, relying on
    the file being readable only by its owner. The
    libpurple configuration directory is ~/.purple by
    default, so the file is ~/.purple/accounts.xml. No
    existing target reached that file. The stored
    password is the body of a <password> element and is
    caught by the pidgin_password pattern. No local
    Pidgin configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".purple" / "accounts.xml"
    if candidate.is_file():
        yield candidate


def iter_weechat_targets(home: Path):
    """Yield the WeeChat IRC configuration file.

    Per the WeeChat man page and user documentation
    (weechat.org, verified 2026-12-11), the IRC plugin
    configuration file is ~/.config/weechat/irc.conf
    (legacy location ~/.weechat/irc.conf). Server entries
    in that file hold the server password and the SASL
    password in plaintext as `<server>.password` and
    `<server>.sasl_password` values unless the user
    opts into secured data. No existing target reached
    that file. The stored passwords are caught by the
    weechat_password pattern. No local WeeChat
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "weechat" / "irc.conf",
        home / ".weechat" / "irc.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_irssi_targets(home: Path):
    """Yield the Irssi configuration file.

    Per the Irssi documentation and configuration
    examples (verified 2026-12-12), Irssi keeps its
    configuration in ~/.irssi/config, and each entry in
    the `servers` list holds the server password in
    plaintext as `password = "...";` (the same field is
    used for bouncer credentials). No existing target
    reached that file. The stored passwords are caught
    by the irssi_password pattern. No local Irssi
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".irssi" / "config"
    if candidate.is_file():
        yield candidate


def iter_hexchat_targets(home: Path):
    """Yield the HexChat network list file(s).

    Per the HexChat documentation (settings page and
    FAQ, verified 2026-12-12), HexChat keeps its
    configuration as plaintext files under
    ~/.config/hexchat, and the network list in
    servlist.conf stores each network's password in
    plaintext as a `P=` line (the shape written by
    servlist_save in src/common/servlist.c). The
    predecessor XChat used the same format at
    ~/.xchat2/servlist_.conf, which the HexChat FAQ's
    migration section documents, so that leftover is
    yielded too. No existing target reached either
    file. The stored passwords are caught by the
    hexchat_password pattern. No local HexChat
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "hexchat" / "servlist.conf",
        home / ".xchat2" / "servlist_.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_quassel_targets(home: Path):
    """Yield the Quassel IRC client configuration files.

    Per Quassel bug #1448 (verified 2026-12-12), the
    Quassel client stores its configuration in
    ~/.config/quassel-irc.org/quasselclient.conf, and
    bug #1505 (Debian #806500) shows the same file
    under the older ~/.config/quasselirc.org/ spelling.
    The [CoreAccounts] section holds each core account
    password in plain text as a numbered
    `N\\Password=...` line. No existing target reached
    either file. The stored passwords are caught by
    the quassel_password pattern. No local Quassel
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "quassel-irc.org" / "quasselclient.conf",
        home / ".config" / "quasselirc.org" / "quasselclient.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_ncftp_targets(home: Path):
    """Yield the NcFTP bookmarks files.

    Per the ncftp(1) man page (verified 2026-12-12),
    NcFTP stores bookmark data in $HOME/.ncftp/bookmarks,
    and with the `save-passwords` variable set to yes it
    saves passwords along with the bookmarks; the man
    page notes the passwords are not in clear text but
    are trivial to decode. NcFTP's bookmark.c writes
    each bookmark as one comma-separated line (bookmark
    name, host, user, password, account, directory,
    ...) with the password field base64-encoded via
    ToBase64. No existing target reached that file (the
    lftp target reads the lftp bookmarks files only).
    The stored passwords are caught by the
    ncftp_password pattern. No local NcFTP configuration
    existed on kohaku-01, so the fixture layout is
    documentation/source-based.
    """
    for candidate in (
        home / ".ncftp" / "bookmarks",
    ):
        if candidate.is_file():
            yield candidate


def iter_gftp_targets(home: Path):
    """Yield the gFTP bookmarks files.

    Per gFTP's own README (verified 2026-12-12), gFTP
    creates a ~/.gftp directory and stores bookmarks in
    ~/.gftp/bookmarks (newer builds may also use the
    XDG location ~/.config/gftp/bookmarks). The gFTP
    Users Guide shows bookmark passwords are written
    into that file as `password=` lines, in plain text
    unless the scrambled option is enabled, and gFTP's
    own source header notes the scrambling algorithm
    is not secure. No existing target reached that
    file (the ncftp / lftp targets read their own
    bookmark files only). The stored passwords are
    caught by the gftp_password pattern. No local gFTP
    configuration existed on kohaku-01, so the fixture
    layout is documentation/source-based.
    """
    for candidate in (
        home / ".gftp" / "bookmarks",
        home / ".config" / "gftp" / "bookmarks",
    ):
        if candidate.is_file():
            yield candidate


def iter_aria2_targets(home: Path):
    """Yield the aria2 configuration files.

    aria2 reads its configuration file from the legacy
    path ~/.aria2/aria2.conf when present, otherwise
    from $XDG_CONFIG_HOME/aria2/aria2.conf (usually
    ~/.config/aria2/aria2.conf), per the FILES section
    of the aria2 manual (aria2c(1), verified
    2026-12-12). The file is one NAME=VALUE option per
    line, and the manual warns that confidential
    information such as user/password might be included
    in it and recommends chmod 600: options such as
    rpc-secret (the JSON-RPC token) and
    http-proxy-passwd hold credentials in plain text.
    No existing target reached either file. The stored
    values are caught by the existing
    generic_assignment pattern on the secret / passwd
    assignments. No local aria2 configuration existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".aria2" / "aria2.conf",
        home / ".config" / "aria2" / "aria2.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_qbittorrent_targets(home: Path):
    """Yield the qBittorrent configuration file.

    qBittorrent keeps its settings in
    qBittorrent.conf, which on Linux lives in the
    per-user config folder ~/.config/qBittorrent
    (the Gentoo wiki, verified 2026-12-12, lists
    ~/.config/qBittorrent/qBittorrent.conf as the
    main configuration file for a user). Under
    [Preferences] the file holds the WebUI login
    password as a PBKDF2-HMAC-SHA512 hash on the
    `WebUI Password_PBKDF2=@ByteArray(...)` line
    (base64 salt and hash); a salted hash is an
    offline-crackable leftover credential. No
    existing target reached this file. The stored
    hash is caught by the
    qbittorrent_password_hash pattern. No local
    qBittorrent configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "qBittorrent" / "qBittorrent.conf",
        home / ".config" / "qbittorrent" / "qBittorrent.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_transmission_targets(home: Path):
    """Yield the Transmission configuration files.

    Transmission keeps its settings in
    settings.json, which for a per-user install
    lives in ~/.config/transmission (GTK / daemon)
    or ~/.config/transmission-daemon (the daemon
    config folder shown in guides verified
    2026-12-12, e.g. the service user's
    .config/transmission-daemon/settings.json).
    The file holds the RPC / web-interface login
    password on the `"rpc-password"` line: entered
    in plain text, then replaced by Transmission
    on restart with a salted hash in `{...}` form
    (Rocky Linux transmission-daemon docs,
    verified 2026-12-12). A salted hash is an
    offline-crackable leftover credential. No
    existing target reached these files. The stored
    value is caught by the
    transmission_rpc_password pattern. No local
    Transmission configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "transmission" / "settings.json",
        home / ".config" / "transmission-daemon" / "settings.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_jackett_targets(home: Path):
    """Yield the Jackett server configuration file.

    Jackett keeps its server settings in
    ServerConfig.json inside its per-user config
    folder, which on Linux is ~/.config/Jackett
    (verified 2026-12-12: multiple install guides
    read values back with
    `grep -i '"Port"' ~/.config/Jackett/ServerConfig.json`
    and state the API key is stored as `APIKey` in
    that same file; a lowercase ~/.config/jackett
    copy is also scanned). The file holds the
    instance API key in plain text; that key is
    what every Torznab consumer (Sonarr, Radarr
    and similar apps) sends with each request, so
    it grants full use of the Jackett instance and
    its configured indexers. No existing target
    reached this file. The stored key is caught by
    the existing generic_assignment pattern on the
    `APIKey` assignment. No local Jackett
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "Jackett" / "ServerConfig.json",
        home / ".config" / "jackett" / "ServerConfig.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_syncthing_targets(home: Path):
    """Yield the Syncthing configuration file.

    Syncthing keeps its configuration in
    config.xml. The syncthing-config man page
    (verified 2026-12-12) states the configuration
    directory defaults to $HOME/.config/syncthing
    on Unix-like systems, changed in version
    1.27.0 to $HOME/.local/state/syncthing, and
    that the <gui> element's <apikey> is "the API
    key that enables usage of the REST interface".
    The key is stored in plain text and grants
    full control of the instance through the REST
    API. No existing target reached these files
    (the sonarr target scans different config.xml
    paths and a capitalised <ApiKey> element).
    The stored key is caught by the
    syncthing_api_key pattern. No local Syncthing
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "syncthing" / "config.xml",
        home / ".config" / "Syncthing" / "config.xml",
        home / ".local" / "state" / "syncthing" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_bazarr_targets(home: Path):
    """Yield the Bazarr configuration file.

    Bazarr (a subtitle companion to Sonarr and
    Radarr) keeps its settings in config.yaml,
    which for a per-user install lives in
    ~/.config/Bazarr/config (verified 2026-12-12:
    QuickBox docs read the port and the API key
    back from ~/.config/Bazarr/config/config.yaml
    with `grep -m1 'apikey:'`). The file holds
    the instance API key on an `apikey:` line
    under the auth section in plain text; that
    key authenticates every call to the Bazarr
    API. No existing target reached this file.
    The stored key is caught by the
    bazarr_api_key pattern. No local Bazarr
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "Bazarr" / "config" / "config.yaml",
        home / ".config" / "bazarr" / "config" / "config.yaml",
    ):
        if candidate.is_file():
            yield candidate


def iter_tautulli_targets(home: Path):
    """Yield the Tautulli configuration file.

    Tautulli (a Plex monitoring app) keeps its
    settings in config.ini, which for a per-user
    install lives in ~/.config/Tautulli (guides
    verified 2026-12-12 read http_port back from
    ~/.config/Tautulli/config.ini and state the
    service data stays under ~/.config/Tautulli/).
    The file holds the instance API key on an
    `api_key = ...` line in plain text: Tautulli's
    own source generates it with generate_uuid()
    when empty and writes it to the config file,
    and the key authenticates every API call. No
    existing target reached this file. The stored
    key is caught by the tautulli_api_key pattern.
    No local Tautulli configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "Tautulli" / "config.ini",
        home / ".config" / "tautulli" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_readarr_targets(home: Path):
    '''Yield the Readarr configuration file.

    Readarr (a Servarr app, the ebook and
    audiobook counterpart of Sonarr; retired by
    the Servarr team, with existing installs
    still in the field) keeps its host settings
    in config.xml, which on Linux lives in the
    per-user appdata folder ~/.config/Readarr
    (verified 2026-12-12: QuickBox docs read the
    port back from ~/.config/Readarr/config.xml
    and place readarr.db in the same folder).
    The file holds the auto-generated API key in
    an <ApiKey> element in plain text; that key
    grants full admin access to the instance. No
    existing target reached this file (the
    sonarr/radarr/lidarr/prowlarr targets scan
    their own paths only). The stored key is
    caught by the readarr_api_key pattern. No
    local Readarr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Readarr" / "config.xml",
        home / ".config" / "readarr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_mylar3_targets(home: Path):
    '''Yield the Mylar3 configuration file.

    Mylar3 (an automated comic book downloader
    for NZB and torrent workflows) keeps its
    settings in config.ini, which on Linux lives
    in the per-user config folder
    ~/.config/Mylar3 (verified 2026-12-12:
    QuickBox docs state the API key is the
    `api_key` value in
    ~/.config/Mylar3/config.ini and list the
    same file as holding the Mylar3 settings and
    api_key). The file holds the instance API
    key in plain text on an `api_key =` line;
    that key authenticates to the Mylar3 HTTP
    API. No existing target reached this file
    (the tautulli target scans its own path
    only). The stored key is caught by the
    mylar3_api_key pattern. No local Mylar3
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    '''
    for candidate in (
        home / ".config" / "Mylar3" / "config.ini",
        home / ".config" / "mylar3" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_whisparr_targets(home: Path):
    '''Yield the Whisparr configuration file.

    Whisparr (a community *arr app for adult
    video libraries; v2 is Sonarr-based and
    v3/Eros is Radarr-based) keeps its host
    settings in config.xml, which on Linux lives
    in the per-user appdata folder
    ~/.config/Whisparr (verified 2026-12-12:
    the Pulsed Media wiki builds config.xml with
    an <ApiKey> element holding a 32-hex-char
    key, selfhost.directory's FAQ says to edit
    config.xml in the AppData directory, and the
    other *arr apps use ~/.config/<App> as their
    Linux appdata folder). The file holds the
    auto-generated API key in an <ApiKey>
    element in plain text; that key grants full
    admin access to the instance. No existing
    target reached this file (the
    sonarr/radarr/lidarr/prowlarr/readarr
    targets scan their own paths only). The
    stored key is caught by the
    whisparr_api_key pattern. No local Whisparr
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    '''
    for candidate in (
        home / ".config" / "Whisparr" / "config.xml",
        home / ".config" / "whisparr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_couchpotato_targets(home: Path):
    '''Yield the CouchPotato settings file.

    CouchPotato (an automatic movie downloader)
    keeps its settings in settings.conf, whose
    default per-user data directory is
    ~/.couchpotato (verified 2026-12-12: a
    FreeNAS init script greps `api_key` out of
    the [core] section of settings.conf and
    calls the API as /api/<key>/..., and
    install guides state settings are saved in
    /home/<user>/.couchpotato; per-user
    ~/.config copies are also scanned as
    fallback candidates). The file holds the
    instance API key in plain text on an
    `api_key =` line; that key authenticates
    every call to the CouchPotato API. No
    existing target reached this file. The
    stored key is caught by the
    couchpotato_api_key pattern. No local
    CouchPotato configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".couchpotato" / "settings.conf",
        home / ".config" / "couchpotato" / "settings.conf",
        home / ".config" / "CouchPotato" / "settings.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_listenarr_targets(home: Path):
    '''Yield Listenarr configuration files.

    Listenarr (an audiobook and ebook manager
    in the *arr style) keeps all of its data
    under ~/.config/Listenarr, and its
    configuration in config/config.json inside
    that tree. QuickBox's Listenarr
    documentation (verified 2026-12-12) states
    that config.json holds the port, URL path,
    bind address, API key and authentication
    setting, and reads the API key back with
    `jq -r .ApiKey
    /home/username/.config/Listenarr/config/config.json`.
    The key is generated on first start and
    stored in plain text as the top-level
    ApiKey value. No existing target reached
    this file. It is caught by the dedicated
    listenarr_api_key pattern. No local
    Listenarr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Listenarr" / "config" / "config.json",
        home / ".config" / "listenarr" / "config" / "config.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_jellyseerr_targets(home: Path):
    '''Yield Jellyseerr (Seerr) configuration files.

    Jellyseerr (unified into Seerr, a media
    request manager for Jellyfin, Emby and
    Plex) keeps its primary application
    settings in settings.json inside its
    config directory. Sources verified
    2026-12-12: the Seerr Helm chart states
    Seerr generates its API key and keeps it
    in settings.json, and app profiles state
    settings.json holds the media-server and
    *arr connections including API keys, so
    the file contains credentials. QuickBox
    installs Jellyseerr per user with a
    config/ directory holding settings.json.
    The per-user XDG-style copies under
    ~/.config are scanned here. No existing
    target reached this file. It is caught
    by the dedicated jellyseerr_api_key
    pattern. No local Jellyseerr
    configuration existed on kohaku-01, so
    the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Jellyseerr" / "settings.json",
        home / ".config" / "jellyseerr" / "settings.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_obsstudio_targets(home: Path):
    """Yield per-profile OBS Studio service settings on Linux and macOS."""
    for base in (home / ".config", home / "Library" / "Application Support"):
        profiles = base / "obs-studio" / "basic" / "profiles"
        for candidate in sorted(profiles.glob("*/service.json")):
            if candidate.is_file():
                yield candidate


def iter_gallerydl_targets(home: Path):
    '''Yield gallery-dl configuration files.

    gallery-dl (a command-line program to
    download image galleries) reads per-user
    configuration from JSON files. Sources
    verified 2026-12-12: the gallery-dl.conf
    man page lists the search locations
    $HOME/.config/gallery-dl/config.json and
    $HOME/.gallery-dl.conf, and its example
    configuration stores an extractor
    username/password pair in plaintext,
    plus Flickr OAuth access-token and
    access-token-secret values. No existing
    target reached these files. The stored
    password is caught by the dedicated
    gallerydl_password pattern. No local
    gallery-dl configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "gallery-dl" / "config.json",
        home / ".gallery-dl.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_newsboat_targets(home: Path):
    '''Yield Newsboat configuration files.

    Newsboat (a text-terminal RSS/Atom feed
    reader) reads its configuration from a
    config file stored next to the urls file.
    Sources verified 2026-12-12: the
    newsboat(1) man page states the urls file
    is ~/.newsboat/urls (the XDG copy under
    ~/.config/newsboat is also supported) and
    documents freshrss-password and
    feedhq-password as plaintext password
    options for the external feed APIs, with
    passwordeval / passwordfile as the more
    secure alternatives. No existing target
    reached these files. The stored password
    is caught by the dedicated
    newsboat_password pattern. No local
    Newsboat configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".newsboat" / "config",
        home / ".config" / "newsboat" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_overseerr_targets(home: Path):
    '''Yield Overseerr configuration files.

    Overseerr (a media request manager for
    Plex, unified into Seerr) keeps its
    primary application settings in
    settings.json inside its config
    directory. Sources verified 2026-12-12:
    a mediaserver setup guide reads the
    API key from
    config/overseerr/settings.json ->
    main.apiKey; the Overseerr API
    documentation states sign-in is
    possible with the generated API key
    via the X-Api-Key header and client
    docs warn the key gives full control
    of the instance; Overseerr config
    guides state settings.json in the
    config folder is the application
    configuration file and that the
    config folder holds the integration
    API keys. QuickBox installs Overseerr
    per user (per-user systemd service).
    The per-user XDG-style copies under
    ~/.config are scanned here. No
    existing target reached this file
    (the jellyseerr target scans the
    Jellyseerr / Seerr folders only). It
    is caught by the dedicated
    overseerr_api_key pattern. No local
    Overseerr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Overseerr" / "settings.json",
        home / ".config" / "overseerr" / "settings.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_kavita_targets(home: Path):
    '''Yield Kavita configuration files.

    Kavita (a reading server for manga,
    comics, books and magazines) keeps its
    server settings in appsettings.json
    inside a config/ directory. Sources
    verified 2026-12-12: Kavita's
    configuration documentation states
    server settings are persisted in
    config/appsettings.json and the
    TokenKey property in that file is the
    JWT signing key, auto-generated on
    first boot and not exposed in the
    settings UI for security reasons;
    QuickBox installs Kavita per user with
    its data under ~/.config/Kavita (the
    reinstall note states ~/.config/Kavita
    holds the Kavita database) and a
    seedbox guide likewise places Kavita's
    database and settings in
    ~/.config/kavita. The per-user copies
    under ~/.config are scanned here,
    including the appsettings.json directly
    in the data directory in case the
    config folder is the data directory
    itself. No existing target reached
    these files. The key is caught by the
    dedicated kavita_token_key pattern. No
    local Kavita configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Kavita" / "config" / "appsettings.json",
        home / ".config" / "kavita" / "config" / "appsettings.json",
        home / ".config" / "Kavita" / "appsettings.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_akamai_targets(home: Path):
    '''Yield the Akamai EdgeGrid credentials file.

    Akamai CLI tools read plaintext client_secret,
    access_token and client_token values from the
    INI-style ~/.edgerc file. Only that per-user
    file is scanned, and its values are caught by
    the dedicated akamai_edgerc_secret pattern.
    '''
    candidate = home / ".edgerc"
    if candidate.is_file():
        yield candidate


def iter_toot_targets(home: Path):
    """Yield toot's per-user configuration file, if present."""
    candidate = home / ".config" / "toot" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_legendary_targets(home: Path):
    """Yield Legendary's per-user session file, if present."""
    candidate = home / ".config" / "legendary" / "user.json"
    if candidate.is_file():
        yield candidate


def iter_bitcoin_targets(home: Path):
    """Yield the Bitcoin Core configuration file."""
    candidate = home / ".bitcoin" / "bitcoin.conf"
    if candidate.is_file():
        yield candidate


def iter_borgmatic_targets(home: Path):
    """Yield the current and legacy per-user borgmatic configuration files."""
    for candidate in (
        home / ".config" / "borgmatic" / "config.yaml",
        home / ".config" / "borgmatic.d" / "config.yaml",
    ):
        if candidate.is_file():
            yield candidate


def iter_signal_targets(home: Path):
    '''Yield Signal Desktop configuration files.

    Signal Desktop stores its per-user
    configuration in config.json under
    ~/.config/Signal on Linux and
    ~/Library/Application Support/Signal on
    macOS. Its JSON `key` field contains the
    SQLCipher key for the local message
    database in plaintext hexadecimal. The
    value is detected by the dedicated
    signal_db_key pattern.
    '''
    for candidate in (
        home / ".config" / "Signal" / "config.json",
        home / "Library" / "Application Support" / "Signal" / "config.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_himalaya_targets(home: Path):
    '''Yield the Himalaya mail CLI configuration file.

    Himalaya keeps its per-user configuration
    in ~/.config/himalaya/config.toml. Account
    authentication can store a raw plaintext
    password in a `passwd.raw` value; command
    references in `passwd.cmd` are not secrets.
    '''
    candidate = home / ".config" / "himalaya" / "config.toml"
    if candidate.is_file():
        yield candidate


def iter_aerc_targets(home: Path):
    '''Yield the aerc accounts configuration file.'''
    candidate = home / ".config" / "aerc" / "accounts.conf"
    if candidate.is_file():
        yield candidate


def iter_komga_targets(home: Path):
    '''Yield Komga configuration files.

    Komga (a media server for comics, manga and
    ebooks) keeps its configuration in
    application.yml. Komga's own FAQ (verified
    2026-12-12) places its default per-user data
    in ~/.komga (the database is
    ~/.komga/database.sqlite), and QuickBox's
    Komga documentation (verified 2026-12-12)
    stores configuration and data under
    ~/.config/Komga, listing application.yml
    there. Komga's own social-login
    documentation instructs users to put their
    OAuth2 / OpenID Connect provider's Client
    Secret into that application.yml as the
    plain-text `client-secret:` value under
    spring.security.oauth2.client.registration
    (examples for Google, Facebook, GitHub and
    Keycloak, verified 2026-12-12). No existing
    target reached these files. The stored
    secret is caught by the existing
    generic_assignment pattern on the
    client-secret assignment. No local Komga
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    '''
    for candidate in (
        home / ".komga" / "application.yml",
        home / ".config" / "Komga" / "application.yml",
        home / ".config" / "komga" / "application.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_glances_targets(home: Path):
    '''Yield the Glances configuration file.

    Glances reads exactly one configuration file,
    glances.conf, and the per-user copy is the
    first existing file of $XDG_CONFIG_HOME/glances/
    glances.conf (~/.config/glances/glances.conf
    when XDG_CONFIG_HOME is not set), per the
    Glances configuration documentation (verified
    2026-12-12). The file is ini syntax, and while
    the [outputs] server password is stored as a
    PBKDF2 hash, other credentials in the same file
    are plain text: the export sections hold the
    target service password (the documentation's
    own [influxdb] example sets password= in the
    clear), the [outputs] jwt_secret_key is a
    plain-text signing secret of at least 32
    characters, and ssl_keyfile_password is plain
    text. No existing target reached this file.
    The stored values are caught by the existing
    generic_assignment pattern on the password /
    secret assignments. No local Glances
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    '''
    for candidate in (
        home / ".config" / "glances" / "glances.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_notifiarr_targets(home: Path):
    '''Yield Notifiarr client configuration files.

    Notifiarr (the unified client for
    Notifiarr.com, connecting a media server
    stack to the Notifiarr web service) keeps
    its configuration in notifiarr.conf. For a
    per-user QuickBox install the file lives in
    ~/.config/Notifiarr/config/notifiarr.conf
    (verified 2026-12-12 in QuickBox's
    Notifiarr documentation), and the macOS
    app documented upstream creates
    ~/.notifiarr/notifiarr.conf on first run.
    The file holds the api_key copied from the
    user's notifiarr.com account in plain text;
    that key authorizes bi-directional
    communication between the client and the
    service. No existing target reached these
    files. The stored key is caught by the
    notifiarr_api_key pattern. No local
    Notifiarr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Notifiarr" / "config" / "notifiarr.conf",
        home / ".notifiarr" / "notifiarr.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_autobrr_targets(home: Path):
    '''Yield autobrr configuration files.

    autobrr (a torrent/Usenet download
    automation tool, the maintained successor
    to autodl-irssi) keeps its configuration
    in config.toml, which for a per-user
    install lives in ~/.config/autobrr
    (verified 2026-12-12: autobrr's official
    systemd unit runs it with
    --config=/home/%i/.config/autobrr/, its
    official configuration documentation
    shows custom definitions under
    ~/.config/autobrr, and QuickBox installs
    use ~/.config/Autobrr). On first run
    autobrr generates a random session secret
    and writes it into config.toml as the
    `sessionSecret` value in plain text; that
    secret encrypts session cookies, so anyone
    holding it can forge sessions. No existing
    target reached this file. The stored
    secret is caught by the
    autobrr_session_secret pattern. No local
    autobrr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "autobrr" / "config.toml",
        home / ".config" / "Autobrr" / "config.toml",
    ):
        if candidate.is_file():
            yield candidate


def iter_nzbhydra_targets(home: Path):
    '''Yield NZBHydra2 configuration files.

    NZBHydra2 (a meta search / indexer proxy
    for Newznab and Torznab indexers) keeps
    its main configuration in nzbhydra.yml,
    which for a per-user install lives in
    ~/.config/NZBHydra2 (verified 2026-12-12:
    QuickBox documentation lists nzbhydra.yml
    in ~/.config/NZBHydra2 as the main
    configuration file and states the instance
    API key is stored as `apiKey` in that
    file). The file holds the instance API key
    in plain text under the `main:` section;
    that key authenticates API calls to the
    instance. No existing target reached this
    file. The stored key is caught by the
    nzbhydra_api_key pattern. No local
    NZBHydra2 configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "NZBHydra2" / "nzbhydra.yml",
        home / ".config" / "nzbhydra2" / "nzbhydra.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_navidrome_targets(home: Path):
    '''Yield Navidrome configuration files.

    Navidrome loads its configuration from a
    navidrome.toml file (verified 2026-12-12:
    Navidrome's configuration documentation
    states it tries navidrome.toml in the
    current working directory and its examples
    assume the file was created in the user's
    home directory; the XDG-style location
    ~/.config/navidrome/navidrome.toml is
    also in common use). The file holds the
    Last.fm API secret in plain text as the
    `LastFM.Secret` option. No existing target
    reached this file. The stored secret is
    caught by the navidrome_lastfm_secret
    pattern. No local Navidrome configuration
    existed on kohaku-01, so the fixture
    layout is documentation-based.
    '''
    for candidate in (
        home / "navidrome.toml",
        home / ".config" / "navidrome" / "navidrome.toml",
    ):
        if candidate.is_file():
            yield candidate


def iter_plex_targets(home: Path):
    '''Yield the Plex Media Server preferences file.

    Plex Media Server keeps its server
    preferences in Preferences.xml, which on
    Linux lives in $PLEX_HOME/Library/
    Application Support/Plex Media Server/
    (verified 2026-12-12: Plex token
    documentation lists that path and the
    PlexOnlineToken value; for a per-user
    install $PLEX_HOME is under the user's
    home, and the macOS layout uses the same
    Library/Application Support path under
    the home). The file holds the account
    token in plain text as the
    PlexOnlineToken XML attribute; that token
    authenticates the server and API clients.
    No existing target reached this file.
    The stored token is caught by the
    plex_token pattern. No local Plex
    configuration existed on kohaku-01, so
    the fixture layout is documentation-based.
    '''
    for candidate in (
        home / "Library" / "Application Support" / "Plex Media Server" / "Preferences.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_medusa_targets(home: Path):
    '''Yield the Medusa configuration file.

    Medusa (a video file manager for TV shows,
    a SickBeard fork) keeps its settings in
    config.ini, which for a per-user install
    lives in ~/.config/Medusa (verified
    2026-12-12: QuickBox docs state Medusa
    stores its configuration in
    /home/username/.config/Medusa/config.ini
    and that the API key is the `api_key`
    value in that file, read back by their
    dashboard from the same file). The file
    holds the instance API key in plain text
    on an `api_key =` line; that key
    authenticates every call to the Medusa
    API. No existing target reached this
    file. The stored key is caught by the
    medusa_api_key pattern. No local Medusa
    configuration existed on kohaku-01, so
    the fixture layout is documentation-based.
    '''
    for candidate in (
        home / ".config" / "Medusa" / "config.ini",
        home / ".config" / "medusa" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_sickchill_targets(home: Path):
    '''Yield the SickChill configuration file.

    SickChill (an automatic video library
    manager for TV shows) keeps its settings in
    config.ini, which for a per-user install
    lives in ~/.config/SickChill (verified
    2026-12-12: QuickBox docs state SickChill
    stores its configuration in
    /home/username/.config/SickChill/config.ini
    and that the API key is the `api_key` value
    in that file; their nginx API route
    disables basic auth, so API access relies
    on the SickChill API key). The file holds
    the instance API key in plain text on an
    `api_key =` line; that key authenticates
    every call to the SickChill API. No
    existing target reached this file (the
    tautulli, mylar3, lazylibrarian and
    headphones targets scan their own paths
    only). The stored key is caught by the
    sickchill_api_key pattern. No local
    SickChill configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "SickChill" / "config.ini",
        home / ".config" / "sickchill" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_headphones_targets(home: Path):
    '''Yield the Headphones configuration file.

    Headphones (an automated music downloader for
    NZB and torrent sources) keeps its settings
    in config.ini, which on Linux lives in the
    per-user config folder ~/.config/Headphones
    (verified 2026-12-12: QuickBox docs state the
    service runs as the user with working
    directory /home/username/.config/Headphones
    and that the API key is the `api_key` value
    in config.ini in that folder, read back with
    grep -m1 '^api_key'). The file holds the
    instance API key in plain text on an
    `api_key =` line; that key authenticates
    every call to the Headphones API. No existing
    target reached this file (the tautulli,
    mylar3 and lazylibrarian targets scan their
    own paths only). The stored key is caught by
    the headphones_api_key pattern. No local
    Headphones configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Headphones" / "config.ini",
        home / ".config" / "headphones" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_lazylibrarian_targets(home: Path):
    '''Yield the LazyLibrarian configuration file.

    LazyLibrarian (a SickBeard, CouchPotato,
    Headphones-like application for ebooks,
    audiobooks and magazines) keeps its settings
    in config.ini, which on Linux lives in the
    per-user config folder
    ~/.config/LazyLibrarian (verified
    2026-12-12: QuickBox docs state
    "Configuration lives at
    /home/username/.config/LazyLibrarian/config.ini"
    and that the API key is the `api_key =` line
    in the same file). The file holds the
    instance API key in plain text on an
    `api_key =` line; that key authenticates
    every call to the LazyLibrarian API. No
    existing target reached this file (the
    tautulli and mylar3 targets scan their own
    paths only). The stored key is caught by the
    lazylibrarian_api_key pattern. No local
    LazyLibrarian configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "LazyLibrarian" / "config.ini",
        home / ".config" / "lazylibrarian" / "config.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_prowlarr_targets(home: Path):
    '''Yield the Prowlarr configuration file.

    Prowlarr (a Servarr app, the indexer manager
    for the *arr suite) keeps its host settings in
    config.xml, which on Linux lives in the
    per-user appdata folder ~/.config/Prowlarr
    (verified 2026-12-12: QuickBox docs read the
    branch and port back from
    ~/.config/Prowlarr/config.xml, and guides show
    grep ApiKey on the prowlarr config.xml as the
    way to read the key back). The file holds the
    auto-generated API key in an <ApiKey> element
    in plain text; that key grants full admin
    access to the instance. No existing target
    reached this file (the sonarr/radarr/lidarr
    targets scan their own paths only). The
    stored key is caught by the prowlarr_api_key
    pattern. No local Prowlarr configuration
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Prowlarr" / "config.xml",
        home / ".config" / "prowlarr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_lidarr_targets(home: Path):
    '''Yield the Lidarr configuration file.

    Lidarr (a Servarr app, the music counterpart
    of Sonarr) keeps its host settings in
    config.xml, which on Linux lives in the
    per-user appdata folder ~/.config/Lidarr
    (verified 2026-12-12: QuickBox docs locate
    the port in ~/.config/Lidarr/config.xml and
    its full backup holds the .config/Lidarr
    folder including config.xml). The file holds
    the auto-generated API key in an <ApiKey>
    element in plain text; that key grants full
    admin access to the instance. No existing
    target reached this file (the sonarr/radarr
    targets scan their own paths only). The
    stored key is caught by the lidarr_api_key
    pattern. No local Lidarr configuration existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    '''
    for candidate in (
        home / ".config" / "Lidarr" / "config.xml",
        home / ".config" / "lidarr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_radarr_targets(home: Path):
    """Yield the Radarr configuration file.

    Radarr (a Servarr app, the movie counterpart
    of Sonarr) keeps its host settings in
    config.xml, which on Linux lives in the
    per-user appdata folder ~/.config/Radarr
    (verified 2026-12-12: guides read the key back
    with `grep -i apikey ~/.config/Radarr/config.xml`).
    The file holds the auto-generated API key in
    an <ApiKey> element in plain text; that key
    grants full admin access to the instance. No
    existing target reached this file (the sonarr
    target scans the Sonarr paths only). The
    stored key is caught by the radarr_api_key
    pattern. No local Radarr configuration existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "Radarr" / "config.xml",
        home / ".config" / "radarr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_sonarr_targets(home: Path):
    """Yield the Sonarr configuration file.

    Sonarr (a Servarr app) keeps its host settings
    in config.xml, which on Linux lives in the
    per-user appdata folder ~/.config/Sonarr
    (verified 2026-12-12: guides read the key back
    with `grep -i apikey ~/.config/Sonarr/config.xml`).
    The file holds the auto-generated API key in
    an <ApiKey> element in plain text; that key
    grants full admin access to the instance. No
    existing target reached this file (the
    clickhouse target scans different config.xml
    paths and a different element). The stored key
    is caught by the sonarr_api_key pattern. No
    local Sonarr configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "Sonarr" / "config.xml",
        home / ".config" / "sonarr" / "config.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_nzbget_targets(home: Path):
    """Yield the NZBGet configuration file.

    NZBGet keeps all of its settings in one
    configuration file, which on POSIX is put at
    ~/.nzbget (NZBGet's sample configuration file,
    verified 2026-12-12, lists ~/.nzbget and
    /etc/nzbget.conf as the POSIX locations, and
    documents ServerN.Password as the news-server
    authentication password and ControlPassword as
    the password for the server / remote clients /
    web interface, all in plain text). The
    per-user copies ~/.nzbget, ~/nzbget.conf and
    ~/.config/nzbget/nzbget.conf are scanned. No
    existing target reached these files. The stored
    passwords are caught by the nzbget_password
    pattern. No local NZBGet configuration existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".nzbget",
        home / "nzbget.conf",
        home / ".config" / "nzbget" / "nzbget.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_sabnzbd_targets(home: Path):
    """Yield the SABnzbd configuration file.

    SABnzbd keeps all of its settings in sabnzbd.ini,
    which on Linux lives in ~/.sabnzbd (SABnzbd's
    official wiki, verified 2026-12-12, states the
    API key is stored in sabnzbd.ini under [misc] as
    `api_key =`, alongside the NZB key and the
    web-interface username/password, all in plain
    text; its HTTPS page places the admin folder at
    ~/.sabnzbd/admin/, inside the folder holding
    sabnzbd.ini). No existing target reached this
    file. The stored keys are caught by the
    sabnzbd_api_key pattern. No local SABnzbd
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".sabnzbd" / "sabnzbd.ini",
    ):
        if candidate.is_file():
            yield candidate


def iter_deluge_targets(home: Path):
    """Yield the Deluge daemon auth file.

    Deluge's daemon (deluged) authenticates clients
    against the `auth` file in its config folder,
    ~/.config/deluge/auth (Deluge's official
    UserGuide/Authentication page, verified
    2026-12-12, states each line of that file is a
    username:password:level tuple in plaintext, and
    that a 'localclient' entry always exists for the
    local UIs). No existing target reached this file.
    The stored passwords are caught by the
    deluge_password pattern. No local Deluge
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "deluge" / "auth",
    ):
        if candidate.is_file():
            yield candidate


def iter_davfs2_targets(home: Path):
    """Yield the davfs2 secrets file.

    davfs2 (mount.davfs) reads its secrets file from
    ~/.davfs2/secrets by default (the davfs2.conf(5)
    man page, verified 2026-12-12, states the file
    holds the credentials for servers and the proxy
    and must be mode 600; a custom path set via the
    `secrets` option is out of scope for a home
    scan). Each line carries a URL, a username and
    the server password in plain text, separated by
    whitespace only. No existing target reached this
    file. The stored passwords are caught by the
    davfs2_password pattern. No local davfs2
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".davfs2" / "secrets",
    ):
        if candidate.is_file():
            yield candidate


def iter_sitecopy_targets(home: Path):
    """Yield the sitecopy run control file.

    sitecopy reads its run control file (rcfile)
    from ~/.sitecopyrc by default (the sitecopy(1)
    man page, verified 2026-12-12, instructs
    creating it with mode 600 because it holds
    credentials; -r can point elsewhere, which is
    out of scope for a home scan). Each site
    definition in the rcfile carries an indented
    `password ...` line holding the FTP / SFTP /
    WebDAV password for that site in plain text.
    No existing target reached this file. The
    stored passwords are caught by the
    sitecopy_password pattern. No local sitecopy
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".sitecopyrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_znc_targets(home: Path):
    """Yield the ZNC IRC bouncer configuration file.

    ZNC reads its configuration from
    ~/.znc/configs/znc.conf (the path given in the
    FILES section of the znc(1) man page, verified
    2026-12-12). Each `<User>` block carries a
    `<Pass password>` block whose `Hash` line holds
    the salted SHA-256 hash (Method = sha256) of the
    password clients use to connect to the bouncer,
    together with its `Salt`. No existing target
    reached this file. The stored hashes are caught
    by the znc_password_hash pattern. No local ZNC
    configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".znc" / "configs" / "znc.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_psi_targets(home: Path):
    """Yield the Psi / Psi+ XMPP client accounts files.

    Psi stores each profile's accounts in an
    accounts.xml file under profiles/default/ inside
    its configuration directory: ~/.config/psi/ on
    current builds (legacy ~/.psi/), Psi+ uses
    ~/.config/psi+/, and some builds place profiles
    under ~/.local/share/psi/ (all verified
    2026-12-12). The `<password>` element of an account
    holds the password encoded by Psi's
    encodePassword(): each character XORed with a key
    character and printed as a 4-digit hexadecimal
    number, which is trivially reversible. No existing
    target reached any of these files (the pidgin
    target reads ~/.purple/accounts.xml only). The
    stored passwords are caught by the psi_password
    pattern. No local Psi configuration existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "psi" / "profiles" / "default" / "accounts.xml",
        home / ".config" / "psi+" / "profiles" / "default" / "accounts.xml",
        home / ".psi" / "profiles" / "default" / "accounts.xml",
        home / ".local" / "share" / "psi" / "profiles" / "default" / "accounts.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_profanity_targets(home: Path):
    """Yield the Profanity XMPP client accounts files.

    Per the profanity-account(1) man page (verified
    2026-12-12), a password set with `/account set
    <account> password <password>` is currently stored
    in plaintext. Profanity keeps its accounts as a
    GKeyFile-style INI file named `accounts` under its
    XDG data directory, ~/.local/share/profanity/
    accounts (the same data directory used for its
    logs and chat database per the 0.9.0 release
    notes). No existing target reached that file. The
    stored passwords are caught by the
    profanity_password pattern. No local Profanity
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".local" / "share" / "profanity" / "accounts",
    ):
        if candidate.is_file():
            yield candidate


def iter_mcabber_targets(home: Path):
    """Yield the mcabber configuration files.

    Per the mcabber(1) man page (verified 2026-12-12),
    mcabber reads its configuration from
    ~/.mcabber/mcabberrc by default, with
    ~/.config/mcabber/mcabberrc as an XDG alternate and
    ~/.mcabberrc as a fallback, and the sample mcabberrc
    stores the Jabber account password in plaintext as
    `set password = ...`. No existing target reached
    any of these files. The stored passwords are caught
    by the mcabber_password pattern. No local mcabber
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".mcabber" / "mcabberrc",
        home / ".config" / "mcabber" / "mcabberrc",
        home / ".mcabberrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_lftp_targets(home: Path):
    """Yield the lftp bookmarks files.

    Per the lftp man page (verified 2026-12-12), lftp
    stores its bookmarks in ~/.local/share/lftp/bookmarks
    (legacy: ~/.lftp/bookmarks), and with
    `set bmk:save-passwords yes` the password of a
    bookmarked URL is saved in plain text in that file
    as the userinfo segment of the bookmark URL
    (`<name> ftp://user:password@host/...`). No existing
    target reached either file. The stored passwords
    are caught by the lftp_password pattern. No local
    lftp configuration existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".local" / "share" / "lftp" / "bookmarks",
        home / ".lftp" / "bookmarks",
    ):
        if candidate.is_file():
            yield candidate


def iter_filezilla_targets(home: Path):
    """Yield the FileZilla site / recent-server files.

    Per the FileZilla documentation and the saved-site
    file format (verified 2026-12-12), FileZilla keeps
    its settings under ~/.config/filezilla on Linux
    and macOS (older versions used ~/.filezilla), and
    saved Site Manager entries live in sitemanager.xml
    while Quickconnect history lives in
    recentservers.xml. Each entry's password is the
    body of a `<Pass>` element, stored only
    base64-encoded by default (plaintext in older
    versions) unless the user enabled the optional
    master password. No existing target reached any of
    these files. The stored passwords are caught by
    the filezilla_password pattern. No local FileZilla
    configuration existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "filezilla" / "sitemanager.xml",
        home / ".config" / "filezilla" / "recentservers.xml",
        home / ".filezilla" / "sitemanager.xml",
        home / ".filezilla" / "recentservers.xml",
    ):
        if candidate.is_file():
            yield candidate


def iter_ngrok_targets(home: Path):
    """Yield the ngrok agent config files (ngrok.yml).

    Per ngrok's official agent configuration
    documentation (ngrok.com/docs/gateway/agent/config,
    verified 2026-12-10), the agent's default config
    file is ~/.config/ngrok/ngrok.yml on Linux (macOS:
    ~/Library/Application Support/ngrok/ngrok.yml), and
    `ngrok config add-authtoken` writes the account
    authtoken into that file in plaintext (the v3 layout
    nests it under `agent:`; v2 wrote it top-level).
    The deprecated v2 agent used ~/.ngrok2/ngrok.yml.
    The authtoken is caught by the existing
    ngrok_authtoken pattern. No existing target reached
    either file, so an authtoken left in the ngrok
    config was never scanned.
    """
    for candidate in (
        home / ".config" / "ngrok" / "ngrok.yml",
        home / "Library" / "Application Support" / "ngrok" / "ngrok.yml",
        home / ".ngrok2" / "ngrok.yml",
    ):
        if candidate.is_file():
            yield candidate


def iter_turso_targets(home: Path):
    """Yield the Turso CLI's settings file (settings.json).

    The Turso CLI persists the platform JWT from
    `turso auth login` in plaintext JSON in a
    settings.json file: ~/.config/turso/settings.json
    on Linux ($XDG_CONFIG_HOME when set) and
    ~/Library/Application Support/turso/settings.json
    on macOS (turso-cli README / internal settings,
    verified 2026-12-10; a GitHub security advisory
    GHSA-57f6-pvx8-hwj6 also confirms the file holds
    the platform JWT in plaintext alongside the
    organization and username fields). The token is a
    JWT, caught by the existing jwt pattern. No
    existing target reached either file, so a Turso
    platform token left in the CLI settings was never
    scanned. No local turso config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "turso" / "settings.json",
        home / "Library" / "Application Support" / "turso" / "settings.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_firebase_targets(home: Path):
    """Yield the Firebase CLI's configstore file (firebase-tools.json).

    The Firebase CLI (firebase-tools) stores its login
    session via the configstore package in
    ~/.config/configstore/firebase-tools.json (verified
    2026-12-10: Firebase CLI documentation and the
    firebase-talk thread confirm this file holds the
    session-related configuration). Its `user.tokens`
    record holds the Google OAuth access token (ya29.
    shape) and refresh token from `firebase login` in
    plaintext JSON. The access token is caught by the
    existing google_oauth_access_token pattern. No
    existing target reached this file, so a Firebase
    login session left in the configstore was never
    scanned. No local firebase-tools config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "configstore" / "firebase-tools.json"
    if candidate.is_file():
        yield candidate


def iter_databricks_targets(home: Path):
    """Yield the Databricks CLI config file (.databrickscfg).

    Per Databricks' official CLI authentication
    documentation (verified 2026-12-10), configuration
    profiles live in ~/.databrickscfg, and the legacy
    `databricks configure --token` flow stores the
    personal access token there in plaintext INI as
    `token = <personal-access-token>` under a profile
    (the current CLI also supports a plaintext
    auth_storage fallback for the same file). The token
    is caught by the existing databricks_token pattern
    (dapi shape). No existing target reached this file,
    so a Databricks PAT left in .databrickscfg was
    never scanned. No local .databrickscfg existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".databrickscfg"
    if candidate.is_file():
        yield candidate


def iter_influxdb_targets(home: Path):
    """Yield the InfluxDB CLI (influx) connection configs file.

    Per InfluxDB's official CLI documentation (influx
    config / influx config create, verified 2026-12-10),
    connection configurations are stored by default in
    ~/.influxdbv2/configs, and each profile holds its
    API token there in plaintext as `token = ...`
    (the CLI reads the token from the active profile;
    the username/password flow likewise stores its
    session cookie unencrypted in the same file). The
    token has no prefix of its own, so it is caught by
    the generic_assignment pattern on the `token =`
    line. No existing target reached this file, so an
    InfluxDB API token left in the CLI configs file was
    never scanned. No local .influxdbv2 existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".influxdbv2" / "configs"
    if candidate.is_file():
        yield candidate


def iter_snowflake_targets(home: Path):
    """Yield the Snowflake connection config files.

    Per Snowflake's official documentation for Snowflake
    CLI / the Python connector (verified 2026-12-10),
    named connections live in ~/.snowflake/connections.toml
    (and, for Snowflake CLI, in the [connections] section
    of ~/.snowflake/config.toml), and a connection may
    hold its account password there in plaintext as
    `password = ...` (Snowflake recommends environment
    variables instead, but the file form is documented
    and widely used). The password has no prefix of its
    own, so it is caught by the generic_assignment
    pattern on the `password =` line. No existing target
    reached either file, so a Snowflake password left in
    a connection config was never scanned. No local
    .snowflake existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    base = home / ".snowflake"
    for name in ("connections.toml", "config.toml"):
        candidate = base / name
        if candidate.is_file():
            yield candidate


def iter_rclone_targets(home: Path):
    """Yield the rclone config file.

    Per rclone's official documentation (verified
    2026-12-10), every remote is defined in the single
    config file ~/.config/rclone/rclone.conf (on macOS
    the same ~/.config/rclone path is used). The file
    holds each remote's credentials in plaintext form:
    OAuth remotes store their access / refresh token
    JSON inline as `token = {...}`, backends keep a
    `client_secret = ...`, and password options are
    only *obscured* (a reversible obfuscation with a
    key compiled into rclone, not encryption). No
    existing target reached this file, so rclone
    credentials left in a home directory were never
    scanned. The OAuth access token is caught by the
    google_oauth_access_token pattern and the
    client_secret line by generic_assignment. No local
    rclone config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".config" / "rclone" / "rclone.conf"
    if candidate.is_file():
        yield candidate


def iter_docker_targets(home: Path):
    """Yield the Docker client config file.

    Per Docker's official docker login documentation
    (verified 2026-12-10), when no credential store /
    helper is configured, `docker login` stores registry
    credentials in $HOME/.docker/config.json in the
    `auths` map as base64-encoded `user:password` --
    encoding, not encryption -- and Docker Desktop /
    registry identity tokens can also sit there as a
    plaintext `identitytoken`. No existing target reached
    this file, so registry credentials left in a home
    directory were never scanned. The auth value is
    caught by the docker_registry_auth pattern and an
    identitytoken value by generic_assignment. No local
    .docker config existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".docker" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_dockercfg_targets(home: Path):
    """Yield the legacy Docker client credential file ~/.dockercfg.

    Per the containers-auth.json(5) manual (verified
    2026-12-14), the credential search path used by
    Podman / Buildah / Skopeo ends with
    $HOME/.docker/config.json and then $HOME/.dockercfg,
    the legacy Docker client credential file. It holds
    the same JSON shape as the modern config: an `auths`
    map whose entries store registry credentials as a
    base64-encoded `user:password` string in the `auth`
    field -- encoding, not encryption. No existing
    target reached this file (the docker target covers
    only ~/.docker/config.json and the podman target
    only ~/.config/containers/auth.json), so a legacy
    dockercfg left in a home directory was never
    scanned. The auth value is caught by the existing
    docker_registry_auth pattern. No local .dockercfg
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".dockercfg"
    if candidate.is_file():
        yield candidate


def iter_bunfig_targets(home: Path):
    """Yield the global Bun configuration files (.bunfig.toml).

    Per Bun's bunfig.toml documentation (verified
    2026-12-15), a global bunfig can live at
    $HOME/.bunfig.toml or $XDG_CONFIG_HOME/.bunfig.toml
    (usually ~/.config/.bunfig.toml). Its [install]
    registry and [install.scopes] entries can hold a
    private-registry token or username/password in
    plaintext (the documentation shows the literal
    token / password forms alongside the $variable
    reference form). No existing target reached either
    global file (project-local bunfig.toml files are
    out of scope), so a token saved in a global bunfig
    was never scanned. The token and password values
    are caught by the existing generic_assignment
    pattern. No local .bunfig.toml existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".bunfig.toml",
        home / ".config" / ".bunfig.toml",
    ):
        if candidate.is_file():
            yield candidate



def iter_hasura_targets(home: Path):
    """Yield the Hasura CLI global configuration file.

    Per the Hasura CLI v2 source (pkg.go.dev,
    github.com/hasura/graphql-engine/cli/v2, verified
    2026-12-15), the CLI's global configuration lives
    in GlobalConfigDirName ".hasura" under the home
    directory, in GlobalConfigFileName "config.json"
    (~/.hasura/config.json). The GlobalConfig object
    stored there is what the cloud login flow writes,
    and it carries the Hasura Cloud access token in
    plaintext JSON (the access_token field). No
    existing target reached ~/.hasura (project-local
    config.yaml files are out of scope), so a cloud
    access token saved by the login flow was never
    scanned. The token value is caught by the existing
    generic_assignment pattern. No local .hasura
    directory existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    candidate = home / ".hasura" / "config.json"
    if candidate.is_file():
        yield candidate



def iter_okteto_targets(home: Path):
    """Yield the Okteto CLI context store file.

    Per Okteto's Setup documentation (okteto.com/docs,
    verified 2026-12-15), the Okteto CLI stores its
    contexts in the ~/.okteto/context folder, in a
    file named config.json (~/.okteto/context/config.json):
    the downloadable context file is moved there and
    replaces the stored contexts. A context is created
    with `okteto context use <url> --token <token>`,
    and the stored context carries that Personal Access
    Token in plaintext JSON (the token field). No
    existing target reached ~/.okteto, so a token saved
    in the context store was never scanned. The token
    value is caught by the existing generic_assignment
    pattern. No local .okteto directory existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".okteto" / "context" / "config.json"
    if candidate.is_file():
        yield candidate



def iter_cbsh_targets(home: Path):
    """Yield the Couchbase Shell (cbsh) config files.

    Per the Couchbase Shell README (github.com/
    couchbaselabs/couchbase-shell, verified 2026-12-15),
    cbsh reads its configuration from the dotfile
    ~/.cbsh/config: a TOML file (version = 1) whose
    [[cluster]] entries carry the cluster username and
    password in plaintext. Credentials can also be split
    into a dedicated credentials file in the same .cbsh
    directory (~/.cbsh/credentials), in the same TOML
    format. No existing target reached ~/.cbsh, so a
    password saved in either file was never scanned.
    The password value is caught by the existing
    generic_assignment pattern. No local .cbsh directory
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (home / ".cbsh" / "config",
                      home / ".cbsh" / "credentials"):
        if candidate.is_file():
            yield candidate


def iter_podman_targets(home: Path):
    """Yield the Podman / containers auth file under the home directory.

    Per the containers-auth.json(5) manual (verified
    2026-12-10), `podman login` (also buildah / skopeo)
    manages registry credentials in an auth.json file:
    the primary read/write file is the ephemeral
    ${XDG_RUNTIME_DIR}/containers/auth.json, but the
    persistent search path also includes
    ${XDG_CONFIG_HOME}/containers/auth.json (usually
    ~/.config/containers/auth.json), which survives
    reboots and is the default primary file on
    Windows/macOS. Each entry stores credentials as a
    base64-encoded `user:password` string in the
    `auth` field of the `auths` map -- encoding, not
    encryption. No existing target reached this file
    (the docker target covers only ~/.docker/config.json),
    so Podman registry credentials left in a home
    directory were never scanned. The auth value is
    caught by the existing docker_registry_auth pattern.
    No local containers auth file existed on kohaku-01,
    so the fixture layout is documentation-based.
    """
    candidate = home / ".config" / "containers" / "auth.json"
    if candidate.is_file():
        yield candidate


def iter_helm_targets(home: Path):
    """Yield the Helm registry config file under the home directory.

    Per Helm's official CLI documentation (verified
    2026-12-10), the --registry-config flag defaults to
    ~/.config/helm/registry/config.json, and
    `helm registry login` stores OCI registry
    credentials in that file in the same `auths` map
    format as the Docker client config: each entry
    holds a base64-encoded `user:password` string in
    the `auth` field -- encoding, not encryption
    (the Helm registry package names the credentials
    file basename registry/config.json under the Helm
    config directory). No existing target reached this
    file (the docker target covers only
    ~/.docker/config.json and the podman target only
    ~/.config/containers/auth.json), so Helm registry
    credentials left in a home directory were never
    scanned. The auth value is caught by the existing
    docker_registry_auth pattern. No local Helm config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "helm" / "registry" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_ansible_targets(home: Path):
    """Yield Ansible's Galaxy token file and user config.

    Per Ansible's configuration documentation
    (GALAXY_TOKEN_PATH, verified 2026-12-14), the Galaxy
    access token file defaults to ~/.ansible/galaxy_token
    and holds the bare token in plaintext, with no key
    name; it is caught by the dedicated
    ansible_galaxy_token pattern (path-guarded to that
    file). The user config ~/.ansible.cfg -- one of the
    config locations Ansible's own documentation lists --
    can instead carry the token as a `token = ...` line
    in its [galaxy] or [galaxy_server.*] section, caught
    by the existing generic_assignment pattern (a
    pre-implementation probe confirmed it fires there,
    and that no existing pattern fires on the bare
    galaxy_token file). No existing target reached
    either file. Only the documented default locations
    are scanned; a GALAXY_TOKEN_PATH or ANSIBLE_CONFIG
    override and project-local ansible.cfg files are
    out of scope. No local Ansible install existed on
    the measured machines, so the fixture layout is
    documentation-based.
    """
    token_file = home / ".ansible" / "galaxy_token"
    if token_file.is_file():
        yield token_file
    config_file = home / ".ansible.cfg"
    if config_file.is_file():
        yield config_file


def iter_argocd_targets(home: Path):
    """Yield the Argo CD CLI config files under the home directory.

    Per Argo CD's official CLI documentation (verified
    2026-12-10), the --config flag defaults to
    ~/.config/argocd/config, and `argocd login` writes
    the session JWT there in plaintext YAML as the
    `auth-token` field of the server / user entries
    (the legacy ~/.argocd/config location is used when
    that directory already exists). No existing target
    reached either file, so Argo CD session tokens left
    in a home directory were never scanned. The token
    is a JWT, caught by the existing jwt pattern (the
    auth-token line also matches generic_assignment).
    No local Argo CD config existed on kohaku-01, so
    the fixture layout is documentation-based.
    """
    for candidate in (
        home / ".config" / "argocd" / "config",
        home / ".argocd" / "config",
    ):
        if candidate.is_file():
            yield candidate


def iter_s3cmd_targets(home: Path):
    """Yield the s3cmd configuration file under the home directory.

    Per s3cmd's documentation and multiple S3 provider guides
    (verified 2026-12-10), `s3cmd --configure` saves its
    configuration to ~/.s3cfg by default, an INI file whose
    access_key and secret_key entries hold the S3 access key
    pair in plaintext. No existing target reached this file
    (the ~/.aws/credentials target covers only the AWS CLI's
    own store), so an s3cmd key pair left on disk was never
    scanned. The access key is caught by the existing
    aws_access_key_id pattern and the secret_key line by
    generic_assignment. No local s3cmd config existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".s3cfg"
    if candidate.is_file():
        yield candidate


def iter_minio_mc_targets(home: Path):
    """Yield the MinIO Client (mc) configuration file.

    Per MinIO Client documentation and multiple S3 provider
    guides (verified 2026-12-10), `mc alias set` saves its
    configuration to ~/.mc/config.json by default, a JSON file
    whose per-alias accessKey and secretKey entries hold the
    S3 access key pair in plaintext. No existing target reached
    this file (the ~/.aws/credentials target covers only the
    AWS CLI's own store and the s3cmd target only ~/.s3cfg),
    so an mc alias key pair left on disk was never scanned.
    The accessKey value is caught by the existing
    aws_access_key_id pattern. No local mc config existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".mc" / "config.json"
    if candidate.is_file():
        yield candidate


def iter_atlascli_targets(home: Path):
    """Yield the MongoDB Atlas CLI configuration file.

    Per MongoDB's official Atlas CLI documentation (verified
    2026-12-10), profiles are stored in a config.toml file
    saved under $XDG_CONFIG_HOME/atlascli, which defaults to
    ~/.config/atlascli/config.toml when XDG_CONFIG_HOME is
    unset, and a profile's public_api_key / private_api_key
    entries hold the Atlas API key pair (the MongoDB CLI
    documentation notes the configuration file stores API
    keys in plaintext). No existing target reached this
    file, so an Atlas API key pair left on disk was never
    scanned. The private_api_key line is caught by the
    existing generic_assignment pattern. No local Atlas CLI
    config existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".config" / "atlascli" / "config.toml"
    if candidate.is_file():
        yield candidate


def iter_mysql_targets(home: Path):
    """Yield the MySQL client option file ~/.my.cnf.

    Per MySQL's official documentation (verified 2026-12-10),
    MySQL client programs read user-specific options from
    ~/.my.cnf on Unix, and the password-security guidelines
    show the password stored in plaintext in the [client]
    section of that file (password = ...), protected only by
    the file's access mode. The encrypted .mylogin.cnf login
    path file is intentionally not a target. No existing
    target reached the loose home-root .my.cnf file, so a
    MySQL password left there was never scanned. The
    password line is caught by the existing
    generic_assignment pattern. No local .my.cnf existed on
    kohaku-01, so the fixture layout is documentation-based.
    """
    candidate = home / ".my.cnf"
    if candidate.is_file():
        yield candidate


def iter_prefect_targets(home: Path):
    """Yield the Prefect CLI profiles file under the home directory.

    Per Prefect's official settings documentation (verified
    2026-12-10), profiles are stored in a TOML file at
    ~/.prefect/profiles.toml by default (the PREFECT_HOME /
    profiles_path defaults), and a profile's PREFECT_API_KEY
    entry holds the Prefect Cloud API key in plaintext.
    No existing target reached this file (the prefect_api_key
    pattern only fired on keys pasted into agent transcripts),
    so a Prefect API key left in the CLI profiles file was
    never scanned. The key is caught by the existing
    prefect_api_key pattern (the PREFECT_API_KEY line also
    matches generic_assignment). No local Prefect config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".prefect" / "profiles.toml"
    if candidate.is_file():
        yield candidate


def iter_git_credentials_targets(home: Path):
    """Yield Git's plaintext credential-store files.

    Per Git's official git-credential-store documentation
    (verified 2026-12-10), the store helper saves passwords
    unencrypted on disk, protected only by filesystem
    permissions, in ~/.git-credentials and in
    $XDG_CONFIG_HOME/git/credentials (normally
    ~/.config/git/credentials). The file is stored in
    plaintext, one credential per line as a URL of the form
    https://user:password@example.com. No existing target
    reached either file, so Git passwords / access tokens
    left there were never scanned. The password segment is
    caught by the new git_credentials_password pattern. No
    local .git-credentials existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    for candidate in (
        home / ".git-credentials",
        home / ".config" / "git" / "credentials",
    ):
        if candidate.is_file():
            yield candidate


def iter_maven_targets(home: Path):
    """Yield Apache Maven's user settings file.

    Per Apache Maven's settings reference (verified
    2026-12-10), a user's settings live at
    ~/.m2/settings.xml, and its <servers> entries hold the
    username/password pair used to authenticate to a server;
    the reference states the password and passphrase elements
    must for now be set plain-text in settings.xml (the
    optional encrypted form is wrapped in braces and is
    excluded by the pattern). No existing target reached
    ~/.m2/settings.xml, so Maven server passwords left there
    were never scanned. The password element is caught by
    the new maven_settings_password pattern. No local .m2
    directory existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    candidate = home / ".m2" / "settings.xml"
    if candidate.is_file():
        yield candidate


def iter_gradle_targets(home: Path):
    """Yield Gradle's user-home properties file.

    Per Gradle's official directory / build-environment
    documentation (verified 2026-12-10), the Gradle User
    Home defaults to ~/.gradle and holds a global
    gradle.properties file with global configuration
    properties. Publishing and repository credentials are
    commonly kept in that user-home file as plain-text
    properties (e.g. a *Password property read by build
    scripts), precisely because it sits outside any
    project checkout. No existing target reached
    ~/.gradle/gradle.properties, so credentials left there
    were never scanned. Credential properties are caught
    by the existing generic_assignment pattern. No local gradle.properties existed on kohaku-01
    (the .gradle directory held only caches), so the
    fixture layout is documentation-based.
    """
    candidate = home / ".gradle" / "gradle.properties"
    if candidate.is_file():
        yield candidate


def iter_poetry_targets(home: Path):
    """Yield Poetry's credentials file (auth.toml).

    Per Poetry's official configuration and repositories
    documentation (verified 2026-12-10), Poetry's config
    directory on Unix follows the XDG spec and defaults to
    ~/.config/pypoetry. Repository credentials set with
    `poetry config http-basic.<name>` (and PyPI tokens set
    with `poetry config pypi-token.<name>`) are stored in
    the system keyring when one is available, but fall back
    to being written in plaintext into auth.toml in that
    config directory alongside the username -- and users
    can also disable the keyring, which forces the
    plaintext file. No existing target reached
    ~/.config/pypoetry/auth.toml, so credentials left
    there were never scanned. The password entries are
    caught by the existing generic_assignment pattern.
    No local auth.toml existed on kohaku-01, so the
    fixture layout is documentation-based.
    """
    candidate = home / ".config" / "pypoetry" / "auth.toml"
    if candidate.is_file():
        yield candidate


def iter_boto_targets(home: Path):
    """Yield the legacy Boto configuration file (~/.boto).

    Per Google Cloud's official boto configuration file
    documentation (verified 2026-12-10), the boto config
    file -- used by gsutil and by boto, the Amazon S3 SDK
    for Python -- lives by default in the user home
    directory at ~/.boto, and its [Credentials] section
    holds aws_access_key_id / aws_secret_access_key and
    gs_access_key_id / gs_secret_access_key pairs plus a
    gs_oauth2_refresh_token, all in plaintext. The AWS
    target reaches only ~/.aws, so a ~/.boto left behind
    by gsutil / boto-era tooling was never scanned. The
    secret access keys are caught by the existing
    generic_assignment pattern. No local .boto existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    candidate = home / ".boto"
    if candidate.is_file():
        yield candidate


def iter_mercurial_targets(home: Path):
    """Yield the per-user Mercurial configuration files.

    Per Mercurial's official hgrc(5) documentation
    (verified 2026-12-10), the per-user configuration
    files are ~/.hgrc on Unix and
    ${XDG_CONFIG_HOME:-$HOME/.config}/hg/hgrc, and the
    [auth] section stores HTTP authentication credentials
    as <name>.password entries in plaintext. No existing
    target reached either file, so a password left in a
    per-user hgrc was never scanned. The password entry
    is caught by the existing generic_assignment pattern
    on the `password` component. No local .hgrc existed
    on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".hgrc",
        home / ".config" / "hg" / "hgrc",
    ):
        if candidate.is_file():
            yield candidate


def iter_subversion_targets(home: Path):
    """Yield the Apache Subversion simple-auth cache files.

    Per the Subversion book's Client Credentials Caching
    section (verified 2026-12-10), the client caches
    authentication credentials on disk under
    ~/.subversion/auth/ on Unix-like systems and
    %APPDATA%/Subversion/auth/ on Windows. Basic-auth
    credentials cached by the simple provider live in
    files under the svn.simple subdirectory; when no OS
    keyring / encrypted store is used, each file holds the
    password in plaintext in Subversion's hash dump format
    (a "password" key line, a "V <len>" line, then the
    password). No existing target reached the
    ~/.subversion tree, so a cached Subversion password
    was never scanned. The password value line is caught
    by the new svn_simple_password pattern. No local
    ~/.subversion existed on kohaku-01, so the fixture
    layout is documentation-based.
    """
    for base in (
        home / ".subversion" / "auth" / "svn.simple",
        home / "AppData" / "Roaming" / "Subversion" / "auth" / "svn.simple",
    ):
        if base.is_dir():
            for candidate in sorted(base.iterdir()):
                if candidate.is_file():
                    yield candidate


def iter_pgservice_targets(home: Path):
    """Yield the PostgreSQL libpq connection service file.

    Per PostgreSQL's official libpq documentation
    (verified 2026-12-13), the per-user connection
    service file is ~/.pg_service.conf by default
    (PGSERVICEFILE overrides it; on Windows the same
    file is %APPDATA%\\postgresql\\.pg_service.conf).
    It holds named services as [section] blocks of
    keyword=value lines using libpq connection
    keywords, and `password` is one of those
    keywords, so a service section can store a
    connection password in plaintext in that file
    (the documentation recommends .pgpass instead,
    but the keyword is valid there). The existing
    pgpass target reads ~/.pgpass only, so no
    existing target reached ~/.pg_service.conf. The
    plaintext password is caught by the dedicated
    pgservice_password pattern (guarded to this path
    only); a pre-implementation probe confirmed the
    existing generic_assignment, gftp_password and
    profanity_password patterns also fire on such
    lines. Only the documented default paths are
    scanned. No local .pg_service.conf existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".pg_service.conf",
        home / "AppData" / "Roaming" / "postgresql" / ".pg_service.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_pgpass_targets(home: Path):
    """Yield the PostgreSQL libpq password file in the home directory.

    Per PostgreSQL's official libpq documentation (verified
    2026-12-10), the file .pgpass in a user's home directory
    holds connection passwords in plaintext, one per line, in
    the format hostname:port:database:username:password (on
    Windows the same file is %APPDATA%\\postgresql\\pgpass.conf).
    psql, pg_dump and every libpq-based client read it whenever
    a password is required. No existing target reached a loose
    home-root .pgpass file, so database passwords left there
    were never scanned. The password is the fifth colon field,
    caught by the new pgpass_password pattern. No local .pgpass
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".pgpass",
        home / "AppData" / "Roaming" / "postgresql" / "pgpass.conf",
    ):
        if candidate.is_file():
            yield candidate


def iter_pscale_targets(home: Path):
    """Yield the PlanetScale CLI (pscale) access-token file.

    Per the PlanetScale CLI's configuration internals
    (planetscale/cli internal/config, verified 2026-12-10
    via pkg.go.dev and the CLI documentation), `pscale
    auth login` stores the access token in the system
    keyring when one is available and falls back to a
    plain file at ~/.config/planetscale/access-token
    (mode 0600) holding the raw token string when no
    keyring backend is available. The token is caught by
    the existing planetscale_token pattern (pscale_tkn_ /
    pscale_oauth_ shapes). No existing target reached
    this file, so a PlanetScale access token left in the
    CLI fallback file was never scanned. No local pscale
    config existed on kohaku-01, so the fixture layout
    is documentation-based.
    """
    token_file = home / ".config" / "planetscale" / "access-token"
    if token_file.is_file():
        yield token_file


def iter_doppler_targets(home: Path):
    """Yield the Doppler CLI global config file (.doppler.yaml).

    Per Doppler's official troubleshooting documentation
    (docs.doppler.com, verified 2026-12-10), the CLI's
    global configuration lives at ~/.doppler/.doppler.yaml
    and the token for each scope sits in that file under
    `scoped:` (the docs instruct users to read the scope
    from that file and unset the token from it). When no
    OS keyring is available, `doppler login` and
    `doppler configure set token` store the CLI / service
    token in that file in plaintext as a fallback. Tokens
    are caught by the existing doppler_token pattern
    (dp.ct. / dp.st. shapes). No existing target reached
    this file, so a Doppler token left in the global CLI
    config was never scanned. No local Doppler config
    existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    config_file = home / ".doppler" / ".doppler.yaml"
    if config_file.is_file():
        yield config_file


def iter_composer_targets(home: Path):
    """Yield the Composer global auth files (auth.json).

    Composer's official authentication documentation
    (getcomposer.org/doc/articles/authentication-for-private-packages,
    verified 2026-12-10) states global credentials are
    stored in a global auth.json in the Composer home
    directory, holding github-oauth / gitlab-token /
    http-basic / bearer credentials in plaintext JSON.
    The Composer home is ~/.config/composer on Linux
    (XDG) with ~/.composer as the legacy location. The
    github-oauth value is a GitHub personal access token,
    caught by the existing github_token_classic pattern.
    No existing target reached either auth.json location
    as a Composer store, so a token saved by
    `composer config --global github-oauth...` was never
    scanned. No local Composer config existed on
    kohaku-01, so the fixture layout is
    documentation-based.
    """
    for candidate in (
        home / ".config" / "composer" / "auth.json",
        home / ".composer" / "auth.json",
    ):
        if candidate.is_file():
            yield candidate


def iter_glab_targets(home: Path):
    """Yield the GitLab CLI (glab) global config file.

    glab's global configuration file is
    ~/.config/glab-cli/config.yml (the glab README's
    Configuration section, gitlab.com/gitlab-org/cli,
    verified 2026-12-10; GLAB_CONFIG_DIR can override the
    directory). Per the glab auth login documentation,
    when no OS keyring is available, or with
    --insecure-storage, or in CI, glab stores the host
    credentials in that global configuration file as
    plaintext instead: under hosts.<hostname> the token
    sits as a plain `token:` value in YAML. The token has
    no prefix of its own in that position (a GitLab PAT
    shape is also caught separately), so it is caught by
    the generic_assignment pattern on the `token:` line.
    No existing target reached this file, so a plaintext
    glab token left there was never scanned. No local glab
    config existed on kohaku-01, so the fixture layout is
    documentation-based.
    """
    config_file = home / ".config" / "glab-cli" / "config.yml"
    if config_file.is_file():
        yield config_file


def iter_pulumi_targets(home: Path):
    """Yield Pulumi CLI's credentials file under ~/.pulumi.

    After `pulumi login`, the backend access token is recorded
    in ~/.pulumi/credentials.json (the accessTokens map and
    each account's accessToken field), per Pulumi's own State
    and Backends documentation (verified 2026-12-09). The
    pulumi_access_token pattern already exists, but no target
    reached the ~/.pulumi directory, so the file is yielded
    directly. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    cred_file = home / ".pulumi" / "credentials.json"
    if cred_file.is_file():
        yield cred_file


def iter_cloudmonkey_targets(home: Path):
    """Yield CloudMonkey's current and legacy plaintext configuration files."""
    for candidate in (home / ".cloudmonkey" / "config", home / ".cloudmonkey_config"):
        if candidate.is_file():
            yield candidate


def iter_doctl_targets(home: Path):
    """Yield doctl's config file under ~/.config/doctl.

    `doctl auth init` stores the DigitalOcean API access token
    in plaintext in the config file (the top-level
    `access-token` entry of config.yaml; default location
    ~/.config/doctl/config.yaml on Linux / XDG, per
    DigitalOcean's own doctl documentation, verified
    2026-12-09). The digitalocean_token (dop_v1_) pattern
    already exists, but no target reached the ~/.config/doctl
    directory, so the file is yielded directly. The CLI
    configuration file ~/.terraformrc is a second documented
    store: HashiCorp's CLI Configuration documentation
    (developer.hashicorp.com/terraform/cli/config/config-file,
    verified 2026-12-11) states Terraform expects API tokens
    in `credentials` blocks in CLI configuration files, with
    ~/.terraformrc the home-directory location on non-Windows
    systems, so that file is yielded as well. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    config_file = home / ".config" / "doctl" / "config.yaml"
    if config_file.is_file():
        yield config_file


def iter_terraform_targets(home: Path):
    """Yield Terraform CLI's credentials file under ~/.terraform.d.

    `terraform login` saves the HCP Terraform / Terraform
    Enterprise API token in plaintext in
    ~/.terraform.d/credentials.tfrc.json (a JSON object whose
    credentials.<hostname>.token entries hold the tokens);
    HashiCorp's own `terraform login` documentation states the
    token is saved in plain text in that file (verified
    2026-12-09). No existing target reaches the ~/.terraform.d
    directory, so the file is yielded directly. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    cred_file = home / ".terraform.d" / "credentials.tfrc.json"
    if cred_file.is_file():
        yield cred_file
    rc_file = home / ".terraformrc"
    if rc_file.is_file():
        yield rc_file


def iter_mlflow_targets(home: Path):
    """Yield MLflow's credentials file under ~/.mlflow.

    MLflow (the experiment-tracking platform) reads basic-auth
    credentials from ~/.mlflow/credentials, an INI file whose
    [mlflow] section holds mlflow_tracking_username /
    mlflow_tracking_password; MLflow's own basic-auth
    documentation states the password is stored unencrypted
    on disk (mlflow/mlflow mlflow/utils/credentials.py and
    docs basic-http-auth, verified 2026-12-09). No existing
    target reaches the ~/.mlflow directory, so the file is
    yielded directly. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    cred_file = home / ".mlflow" / "credentials"
    if cred_file.is_file():
        yield cred_file


def iter_comet_targets(home: Path):
    """Yield Comet ML's config file, which lives in the home root.

    Comet ML (the experiment-tracking SDK) keeps its API key in
    plaintext in ~/.comet.config: `comet login` prompts for the
    key and saves it under the [comet] section as api_key
    (Comet "Configure the Comet SDK" documentation, verified
    2026-12-09). No existing target reaches a loose home-root
    file outside its own prefix -- the same blind spot
    ~/clearml.conf and ~/.netrc had -- so the file is yielded
    directly. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    comet_file = home / ".comet.config"
    if comet_file.is_file():
        yield comet_file


def iter_clearml_targets(home: Path):
    """Yield ClearML's config file, which lives in the home root.

    ClearML (the experiment-tracking / MLOps SDK and agent) keeps
    its server credentials in plaintext in ~/clearml.conf (Linux /
    macOS; %USERPROFILE%\\clearml.conf on Windows): the HOCON
    `api.credentials` block holds `access_key` and `secret_key`
    (ClearML Configuration File reference, verified 2026-12-09).
    No existing target reaches a loose home-root file outside its
    own prefix -- the same blind spot ~/.netrc and ~/.modal.toml
    had -- so the file is yielded directly. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    clearml_file = home / "clearml.conf"
    if clearml_file.is_file():
        yield clearml_file


def iter_modal_targets(home: Path):
    """Yield Modal's credential file, which lives in the home root.

    The Modal CLI keeps no state directory for credentials: the
    workspace token ID and token secret sit in plaintext in
    ~/.modal.toml (measured on a real install, 2026-12-08: a
    [workspace] table with token_id / token_secret entries, file
    mode 0600). No existing target reaches a loose home-root file
    outside its own prefix -- the same blind spot ~/.claude.json
    and the ~/.aider* files had -- so the file is yielded directly,
    like the Aider target does for its home-root files.
    """
    modal_file = home / ".modal.toml"
    if modal_file.is_file():
        yield modal_file


def iter_opencommit_targets(home: Path):
    """Yield OpenCommit's config file, which lives in the home root.

    OpenCommit (oco) stores the provider API key in plaintext in
    ~/.opencommit, an INI-style suffix-less file written by
    `oco config set OCO_API_KEY=...` (the project's README states
    "Your API key is stored locally in the ~/.opencommit config
    file", verified 2026-12-08). No existing target reaches a loose
    home-root file outside its own prefix -- the same blind spot
    ~/.modal.toml had -- so the file is yielded directly, like the
    Modal target does for its home-root file. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    opencommit_file = home / ".opencommit"
    if opencommit_file.is_file():
        yield opencommit_file


def iter_aicommits_targets(home: Path):
    """Yield aicommits' config file, which lives in the home root.

    aicommits stores the provider API key in plaintext in
    ~/.aicommits, a suffix-less file in the home root written by
    `aicommits config set OPENAI_API_KEY=<key>` (its README,
    verified 2026-12-09, states the config commands create a
    `.aicommits` file in the home directory). No existing target
    reaches a loose home-root file outside its own prefix -- the
    same blind spot ~/.opencommit had -- so the file is yielded
    directly, like the OpenCommit target does for its home-root
    file. No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    aicommits_file = home / ".aicommits"
    if aicommits_file.is_file():
        yield aicommits_file


def iter_aishell_targets(home: Path):
    """Yield AI Shell's config file, which lives in the home root.

    AI Shell (Builder.io, @builder.io/ai-shell, the `ai` CLI)
    stores the OpenAI API key in plaintext in ~/.ai-shell, a
    suffix-less file in the home root written by
    `ai config set OPENAI_KEY=<key>` (its README / npm page,
    verified 2026-12-09, states this creates a `.ai-shell` file
    in the home directory). This is a different product from
    Shell-AI (ricklamers/shell-ai, the `shai` CLI, covered by the
    shell-ai target under ~/.config/shell-ai). No existing target
    reaches a loose home-root file outside its own prefix -- the
    same blind spot ~/.aicommits had -- so the file is yielded
    directly, like the aicommits target does. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    aishell_file = home / ".ai-shell"
    if aishell_file.is_file():
        yield aishell_file


def iter_yottacode_targets(yotta_dir: Path):
    """Yield files to scan under ~/.yottacode (YottaCode).

    YottaCode, a terminal coding agent, keeps most of its on-disk
    state under ~/.yottacode (its official Configuration
    documentation, yottacode.ai/docs/configuration, verified
    2026-12-09): auth/ holds the provider OAuth token stores plus
    per-account model caches (*-models.json), sessions/ holds the
    saved conversations and index.sqlite is the FTS5 index over
    them, memory/ holds the agent-managed user/project memories
    (subagent run transcripts nest under
    memory/projects/<slug>/subagents/), and the top level holds
    config.toml (the provider profiles and tunables; the
    documentation states its provider header values are stored in
    plaintext) and USER.md. Those are scanned. The checkpoints/
    snapshot store holds snapshots of project code, so it stays
    out of scope, like the other tools' checkpoint trees. No
    existing target reaches this folder. No local install existed
    on the measured machines, so the fixture layout is
    documentation-based.
    """
    if yotta_dir.is_dir():
        for path in sorted(yotta_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".sqlite3"}:
                yield path
    yield from _iter_tree(yotta_dir / "auth")
    yield from _iter_tree(yotta_dir / "sessions")
    yield from _iter_tree(yotta_dir / "memory")

def iter_iflow_targets(iflow_dir: Path):
    """Yield files to scan under ~/.iflow (iFlow CLI).

    iFlow CLI, a terminal coding agent, keeps its per-user state
    under ~/.iflow (its official CLI Configuration documentation,
    platform.iflow.cn, verified 2026-12-09): settings.json at the
    top level holds the apiKey credential in plaintext, projects/
    holds the per-project session transcripts
    (projects/<project>/session-<id>.jsonl), acp/sessions/ holds
    the ACP-mode conversations as one JSON file per session, and
    conversations/ holds saved conversations. Those are scanned,
    together with the other top-level text records. The snapshots/
    shadow-git store and the cache/ checkpoint snapshots hold
    project-code snapshots, so they stay out of scope, like the
    other tools' checkpoint trees. No existing target reaches
    this folder. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if iflow_dir.is_dir():
        for path in sorted(iflow_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".sqlite3"}:
                yield path
    yield from _iter_tree(iflow_dir / "projects")
    yield from _iter_tree(iflow_dir / "acp")
    yield from _iter_tree(iflow_dir / "conversations")


def iter_codebuddy_targets(codebuddy_dir: Path, home: Path):
    """Yield files to scan under ~/.codebuddy (CodeBuddy Code).

    CodeBuddy Code (Tencent's terminal coding agent, also shipped
    as WorkBuddy Code CLI) keeps its per-user state under
    ~/.codebuddy (CODEBUDDY_CONFIG_DIR overrides it), per its
    official .codebuddy Directory Structure documentation
    (workbuddy.ai/docs/cli/codebuddy-dir, verified 2026-12-09):
    settings.json / settings.local.json at the top level hold the
    user configuration including the env block applied to every
    session, mcp.json holds the global MCP server definitions
    (whose env blocks can carry plaintext secrets), and
    history.jsonl holds the conversation history. Session records
    live under projects/ (one JSONL per session, with sub-agent
    transcripts nested under each session) and sessions/, logs
    under logs/ and debug output under debug/. The main config
    file ~/.codebuddy.json in the home root (the user-scope MCP
    store) is yielded as well. The agents/ / rules/ / skills/
    definition trees and the file-history/ file snapshots stay
    out of scope, like the other tools' definition and snapshot
    trees. No existing target reaches this folder. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    main_config = home / ".codebuddy.json"
    if main_config.is_file():
        yield main_config
    if codebuddy_dir.is_dir():
        for path in sorted(codebuddy_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".sqlite3"}:
                yield path
    yield from _iter_tree(codebuddy_dir / "projects")
    yield from _iter_tree(codebuddy_dir / "sessions")
    yield from _iter_tree(codebuddy_dir / "logs")
    yield from _iter_tree(codebuddy_dir / "debug")


def iter_anixcode_targets(anixcode_dir: Path):
    """Yield files to scan under ~/.config/anixcode (anixcode).

    anixcode (PyPI package anixcode, a terminal AI coding agent)
    keeps its keys and settings outside the project folder, under
    ~/.config/anixcode on Linux (per its PyPI project description,
    verified 2026-12-09): settings.json holds the provider, model
    and permission settings, auth.json holds the API keys (readable
    only by the user), and sessions.db holds the session history.
    The user-defined command definitions under commands/ are
    prompt definitions, not session records, and stay out of
    scope, like the other tools' definition trees. No existing
    target reaches this folder. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    if anixcode_dir.is_dir():
        for path in sorted(anixcode_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".sqlite3"}:
                yield path


def iter_aicommit2_targets(home: Path):
    """Yield aicommit2's config files and log store.

    aicommit2 (tak-bro/aicommit2, the multi-provider successor of
    aicommits) stores provider API keys in plaintext in an INI
    config file: the XDG location ~/.config/aicommit2/config.ini
    on Linux, with the legacy suffix-less ~/.aicommit2 file in the
    home root kept for backward compatibility (its README /
    configuration documentation, verified 2026-12-09, shows
    `aicommit2 config set OPENAI.key=<key>` writing an [OPENAI]
    section with a `key` entry). Its log files live under
    ~/.aicommit2_log in the home root. No existing target reaches
    any of these -- the aicommits target covers the predecessor's
    ~/.aicommits file only -- so they are yielded directly. No
    local install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    legacy = home / ".aicommit2"
    if legacy.is_file():
        yield legacy
    xdg_config = home / ".config" / "aicommit2" / "config.ini"
    if xdg_config.is_file():
        yield xdg_config
    yield from _iter_tree(home / ".aicommit2_log")

def iter_howtfdoi_targets(home: Path):
    """Yield howtfdoi's config and query-history stores.

    howtfdoi (neckbeardprince/howtfdoi) is a terminal AI client
    whose first-run setup wizard saves the chosen provider and its
    API key in plaintext in the YAML config file
    ~/.config/howtfdoi/howtfdoi.yaml (its README / Go package
    documentation, verified 2026-12-09, shows anthropic_api_key /
    openai_api_key entries in that file and warns that it contains
    API keys), and whose query history is kept in XDG state
    storage under ~/.local/state/howtfdoi/. No existing target
    reaches either store, so the config folder's top-level text
    records and the whole state tree are yielded. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    config_dir = home / ".config" / "howtfdoi"
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".yaml", ".yml", ".toml", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(home / ".local" / "state" / "howtfdoi")


def iter_ccrouter_targets(home: Path):
    """Yield Claude Code Router's config and log stores.

    Claude Code Router (musistudio/claude-code-router) keeps its
    configuration in ~/.claude-code-router/config.json, whose
    Providers entries hold each provider's api_key in plaintext
    (and which can also carry a top-level APIKEY for the router
    itself), per its README (verified 2026-12-09). Its logs live
    in the same folder: ccr-*.log server logs under logs/ and the
    application log claude-code-router.log at the top level, and
    request logs can echo routed credentials. No existing target
    reaches this folder (the claude target covers ~/.claude
    only), so the top-level text records -- with the suffix-less
    .env named explicitly -- and the whole logs/ tree are
    yielded. No local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    router_dir = home / ".claude-code-router"
    if router_dir.is_dir():
        for path in sorted(router_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".json", ".jsonl", ".yaml", ".yml", ".toml", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(router_dir / "logs")



def iter_shellai_targets(home: Path):
    """Yield Shell-AI's config stores under ~/.config/shell-ai.

    Shell-AI (ricklamers/shell-ai, the `shai` CLI) can store its
    settings in a JSON configuration file at
    ~/.config/shell-ai/config.json, whose OPENAI_API_KEY /
    GROQ_API_KEY entries hold provider keys in plaintext (the
    project documentation even advises chmod 600 on the file), per
    the shell-ai README / PyPI page (verified 2026-12-09). The
    current Rust rewrite reads config.toml in the same folder,
    whose per-provider api_key entries are likewise plaintext, and
    still honours the legacy JSON file. No existing target reaches
    ~/.config/shell-ai, so the folder's top-level text records are
    yielded. No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    config_dir = home / ".config" / "shell-ai"
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".json", ".jsonl", ".toml", ".yaml", ".yml", ".txt", ".md", ".log"}:
                yield path

def iter_shellix_targets(shellix_dir: Path):
    """Yield Shellix's config file under ~/.config/shellix.

    Shellix (PyPI package shellix-ai, the `shellix` CLI) converts
    natural-language requests into shell commands using OpenRouter.
    Its PyPI project description (verified 2026-12-09) states the
    sole source of API key / model configuration is the per-user
    JSON file at $XDG_CONFIG_HOME/shellix/config.json, or
    ~/.config/shellix/config.json when XDG_CONFIG_HOME is unset,
    and that the key is stored in plaintext accessible to the
    user's Linux account. No existing target reaches this folder,
    so its top-level text records are yielded. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    if shellix_dir.is_dir():
        for path in sorted(shellix_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path


def iter_k8sgpt_targets(config_dir: Path):
    """Yield K8sGPT's config file under its per-user config folder.

    K8sGPT (k8sgpt-ai/k8sgpt) stores its configuration in
    k8sgpt.yaml inside the per-user config folder -- on Linux
    $XDG_CONFIG_HOME/k8sgpt (default ~/.config/k8sgpt), on macOS
    ~/Library/Application Support/k8sgpt, on Windows
    %LOCALAPPDATA%/k8sgpt. The project's own README states the
    data is stored in plain text, including the AI provider API
    keys (the providers' `password` entries), and its security
    self-assessment repeats that (verified 2026-12-09). On startup
    the legacy ~/.k8sgpt.yaml in the home root is migrated to the
    XDG location, so that legacy file is yielded as well when it
    still exists. No existing target reaches these folders, so
    the config folder's top-level text records are yielded. No
    local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path


def iter_cody_targets(global_storage_dir: Path):
    """Yield the editor global state database holding Cody's chats.

    Sourcegraph Cody (the ``sourcegraph.cody-ai`` VS Code
    extension) does not keep its chat history in files inside its
    own globalStorage folder -- that folder holds only a local
    search index. The extension registers its state through the
    editor's global state, so VS Code stores the full chat history
    of every account as one JSON value under the key
    ``cody-local-chatHistory-v2`` in the ``sourcegraph.cody-ai``
    row of ``User/globalStorage/state.vscdb`` (layout verified
    2026-12-09 against the public sourcegraph/cody-public-snapshot,
    VS Code extension 1.116.0). A secret pasted into a Cody chat
    therefore sits in that SQLite database (and its -wal sidecar),
    which no existing target reaches: the roo / clineext / kiloext
    targets scan only their own extension folders beside it. No
    local install existed on the measured machines, so the
    fixture layout is source-based.
    """
    if global_storage_dir.is_dir():
        for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
            path = global_storage_dir / name
            if path.is_file():
                yield path


def iter_void_targets(global_storage_dir: Path):
    """Yield the editor global state database holding Void's chats.

    Void (voideditor/void) is a VS Code fork whose built-in AI
    agent does not keep its chat threads in plain files. Its
    chatThreadService stores every thread as one JSON value under
    the key ``void.chatThreadStorageII`` through the workbench
    storage service at application scope (layout verified
    2026-12-09 against the public voideditor/void source:
    src/vs/workbench/contrib/void/browser/chatThreadService.ts and
    common/storageKeys.ts; product.json names the application
    "Void"). Application-scope storage in the VS Code platform
    persists in ``User/globalStorage/state.vscdb`` under the
    application's own user-data root, which no existing target
    reaches: the cody target checks only the Code / VSCodium /
    Code - Insiders roots beside it, and the extension targets
    scan their own folders. A secret pasted into a Void chat (or
    an API key typed into its settings pane, stored under
    ``void.settingsServiceStorageII`` in the same database)
    therefore sits in that SQLite database (and its -wal
    sidecar). No local install existed on the measured machines,
    so the fixture layout is source-based.
    """
    if global_storage_dir.is_dir():
        for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
            path = global_storage_dir / name
            if path.is_file():
                yield path


def iter_qoder_targets(qoder_dir: Path):
    """Yield files to scan under ~/.qoder (Qoder CLI).

    Qoder CLI (Alibaba's terminal coding agent) keeps its per-user
    state under ~/.qoder (QODER_CONFIG_DIR overrides it), per its
    official documentation (docs.qoder.com/cli/sessions and
    /cli/settings-reference, verified 2026-12-09): settings.json
    at the top level holds the user configuration including the
    mcpServers entries (whose env blocks can carry plaintext
    secrets), and every session is recorded under projects/ as
    projects/<project>/<session-id>.jsonl (the full conversation
    log) plus projects/<project>/<session-id>/state.json (the
    session state). The agents/ / commands/ definition trees and
    hooks stay out of scope, like the other tools' definition
    trees. No existing target reaches this folder. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if qoder_dir.is_dir():
        for path in sorted(qoder_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db", ".sqlite", ".sqlite3"}:
                yield path
    yield from _iter_tree(qoder_dir / "projects")


def iter_qoder_ide_targets(global_storage_dir: Path):
    """Yield the editor global state database holding Qoder IDE chats.

    The Qoder IDE (a VS Code fork from the same product family)
    does not use the CLI's JSONL transcripts. Its chats are
    ``aicoding-chat-<uuid>`` entries inside
    ``User/globalStorage/state.vscdb`` under the application's
    own ``Qoder`` user-data root, beside an
    ``aicoding.aicoding-agent`` directory in the same
    globalStorage folder (layout verified 2026-12-09 against the
    deja-vu project's Qoder session-history guide, which reads
    the CLI store and documents the IDE store it does not parse).
    A secret pasted into a Qoder IDE chat therefore sits in that
    SQLite database (and its -wal sidecar), which no existing
    target reaches: the cody / void targets check other editors'
    roots. No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    if global_storage_dir.is_dir():
        for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
            path = global_storage_dir / name
            if path.is_file():
                yield path

def iter_trae_targets(user_dir: Path):
    """Yield Trae's state databases and MCP config under its User folder.

    Trae (ByteDance's VS Code fork with a built-in AI agent) keeps
    its per-workspace chats in the icube store inside
    ``User/workspaceStorage/<workspace>/state.vscdb`` and its
    global agent / model state (custom agents under
    ``currentAgentData_*`` / ``localAgentData_*`` entries and the
    cached model list) in ``User/globalStorage/state.vscdb``,
    under the application's own ``Trae`` user-data root (layout
    verified 2026-12-09 against the ai-recap and
    claude-code-history-viewer storage maps, which list the Trae
    workspace database as tested, and the Sync Keymapping
    extension documentation, which reads Trae agents from the
    global database). The user MCP definitions live in
    ``User/mcp.json`` beside them, whose server ``env`` blocks can
    carry plaintext secrets. No existing target reaches this
    root: the cody / void / qoder targets check other editors'
    roots. A secret pasted into a Trae chat therefore sits in
    those SQLite databases (and their -wal sidecars). No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if user_dir.is_dir():
        mcp = user_dir / "mcp.json"
        if mcp.is_file():
            yield mcp
        for sub in ("globalStorage",):
            base = user_dir / sub
            if base.is_dir():
                for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
                    path = base / name
                    if path.is_file():
                        yield path
        ws_root = user_dir / "workspaceStorage"
        if ws_root.is_dir():
            for ws_dir in sorted(ws_root.iterdir()):
                if not ws_dir.is_dir():
                    continue
                for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
                    path = ws_dir / name
                    if path.is_file():
                        yield path


def iter_kiro_ide_targets(user_dir: Path):
    """Yield Kiro IDE's agent records under its User folder.

    Kiro IDE (AWS's agentic editor, a VS Code fork) is a different
    product from Kiro CLI: the CLI target scans ``~/.kiro``, but the
    IDE keeps its records under its own ``Kiro`` user-data root
    (``~/.config/Kiro`` on Linux, ``~/Library/Application
    Support/Kiro`` on macOS, ``%APPDATA%\\Kiro`` on Windows).
    Inside ``User/globalStorage/kiro.kiroagent/`` the agent writes
    its full execution records (suffix-less files holding the
    complete conversation, tool calls and model responses), the
    ``.chat`` session files and the ``workspace-sessions/`` JSON
    records with their ``sessions.json`` index, plus the
    ``dev_data/`` and ``index/`` SQLite stores. The global state
    database ``User/globalStorage/state.vscdb`` and the
    per-workspace ``User/workspaceStorage/<workspace>/state.vscdb``
    sit beside that tree. Layout verified 2026-12-09 against the
    AWS Builder Center session-recovery write-up, the kiro-history
    path table and the Kiro telemetry/storage write-ups, which all
    place the IDE agent store at ``kiro.kiroagent`` under the Kiro
    user-data root (the CLI store under ``~/.kiro`` is separate).
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if user_dir.is_dir():
        yield from _iter_tree(user_dir / "globalStorage" / "kiro.kiroagent")
        global_storage = user_dir / "globalStorage"
        if global_storage.is_dir():
            for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
                path = global_storage / name
                if path.is_file():
                    yield path
        ws_root = user_dir / "workspaceStorage"
        if ws_root.is_dir():
            for ws_dir in sorted(ws_root.iterdir()):
                if not ws_dir.is_dir():
                    continue
                for name in ("state.vscdb", "state.vscdb-wal", "state.vscdb-shm"):
                    path = ws_dir / name
                    if path.is_file():
                        yield path


def iter_plandex_targets(plandex_dir: Path):
    """Yield files to scan under ~/.plandex-home-v2 (Plandex CLI).

    The Plandex CLI (plandex-ai/plandex, a terminal coding agent)
    keeps all of its per-user state in one home folder,
    ~/.plandex-home-v2 (its own app/cli/fs/fs.go HomePlandexDir,
    verified 2026-12-09): auth.json, the sign-in token store
    (HomeAuthPath), and accounts.json at the top level; one
    <project-id> folder per project holding current-plans-v2.json
    and the per-plan settings-v2.json model settings; and, under
    <user-id>/<org-id>/, the creds.json model-credential store
    (app/cli/lib/model_credentials.go), which holds the user's
    provider API keys for custom models. The folder was outside
    every existing target. The cache/ tree is the tiktoken
    tokenizer cache (TIKTOKEN_CACHE_DIR is pointed at it), not a
    record, so it stays out of scope, as does the per-project
    .plandex-v2 tree, which lives in each project folder rather
    than the home tree. No local install existed on the measured
    machines, so the fixture layout is source-based.
    """
    if not plandex_dir.is_dir():
        return
    for path in sorted(plandex_dir.rglob("*")):
        if not path.is_file():
            continue
        if "cache" in path.relative_to(plandex_dir).parts:
            continue
        if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
            yield path


def iter_mentat_targets(mentat_dir: Path):
    """Yield files to scan under ~/.mentat (Mentat).

    Mentat (AbanteAI) keeps its per-user state in ~/.mentat, a
    directory none of the existing targets reach. Its setup docs
    (PyPI mentat / mentat-ai, verified 2026-12-08) direct users to
    place a .env file holding OPENAI_API_KEY=<key> in ~/.mentat/.env,
    and its user configuration lives in the same directory
    (config.yaml). Both are plaintext records, so the top-level text
    records are yielded, with the suffix-less .env named explicitly.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if mentat_dir.is_dir():
        for path in sorted(mentat_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".json", ".jsonl", ".yaml", ".yml", ".toml", ".txt", ".md", ".log"}:
                yield path


def iter_tgpt_targets(tgpt_dir: Path):
    """Yield files to scan under a tgpt configuration folder.

    tgpt (aandrew-me/tgpt), a cross-platform terminal AI client,
    keeps its configuration in ~/.config/tgpt on GNU/Linux and in
    ~/Library/Application Support/tgpt on macOS (its README /
    package documentation, verified 2026-12-09), directories none
    of the existing targets reach. The documented file there is
    proxy.txt, the proxy configuration, whose single URL can embed
    proxy credentials (http://user:pass@host form), and the other
    top-level text records in the same folder are yielded as well.
    Conversation logs are written only to a user-chosen --log path,
    so they stay out of scope. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    if tgpt_dir.is_dir():
        for path in sorted(tgpt_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".yaml", ".yml", ".toml", ".txt", ".md", ".log"}:
                yield path


def iter_hermes_targets(hermes_dir: Path):
    """Yield files to scan under ~/.hermes (Hermes Agent).

    Hermes Agent (Nous Research) keeps all of its per-user state in
    ~/.hermes, a directory none of the existing targets reach. Its
    configuration documentation (verified 2026-12-09) fixes the
    layout: the suffix-less .env at the top level holds the API keys
    and secrets in plaintext, auth.json holds the OAuth provider
    credentials, config.yaml is the primary settings file, and
    state.db (SQLite) stores sessions and messages. The gateway
    sessions under sessions/, the logs under logs/, the persistent
    memories under memories/, the scheduled jobs under cron/ and
    the MCP OAuth tokens under mcp-tokens/ are records in the same
    sense. The skills/ tree holds agent definitions, not records,
    so it stays out of scope. No local install existed on the
    measured machines, so the fixture layout is documentation-based.
    """
    if hermes_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(hermes_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or db_name.search(path.name) or path.suffix in {".json", ".jsonl", ".yaml", ".yml", ".toml", ".txt", ".md", ".log"}:
                yield path
        for sub in ("sessions", "logs", "memories", "cron", "mcp-tokens"):
            yield from _iter_tree(hermes_dir / sub)


def iter_huggingface_targets(home: Path):
    """Yield Hugging Face credential files under ~/.cache/huggingface.

    The Hugging Face hub library / CLI stores the active access token
    in plaintext in ~/.cache/huggingface/token (HF_HOME/token when
    HF_HOME is set), and named tokens in
    ~/.cache/huggingface/stored_tokens beside it. Both are loose
    credential files outside every agent target. The rest of
    ~/.cache/huggingface (model / dataset caches and xet/ transfer
    state) is bulk data, not records, so it stays out of scope.
    Layout follows the huggingface_hub token-storage documentation
    (verified 2026-12-08); no token file was present on the measured
    machines, so the fixture layout is documentation-based.
    """
    hf_dir = home / ".cache" / "huggingface"
    for name in ("token", "stored_tokens"):
        path = hf_dir / name
        if path.is_file():
            yield path


def iter_copilot_targets(copilot_dir: Path):
    """Yield files to scan under ~/.copilot (Muse CLI).

    Muse CLI keeps all of its per-user state in ~/.copilot
    (COPILOT_HOME overrides it), a directory none of the existing
    targets reach. Per the official Copilot CLI configuration
    directory reference (docs.github.com, verified 2026-12-08), the
    top level holds config.json (automatically managed application
    state, including authentication), settings.json, mcp-config.json
    (user MCP server definitions, whose env blocks can carry
    plaintext secrets) and session-store.db, the SQLite cross-session
    store. Session records live under session-state/ (one folder per
    session, holding an events.jsonl event log), process logs under
    logs/, and command history under command-history-state/. Layout
    follows that official reference; no local install existed on the
    measured machines, so the fixture layout is documentation-based.
    The agents/ and installed-plugins/ trees hold agent and plugin
    definitions (code, not session records), so they stay out of
    scope like Cursor's plugins/.
    """
    if copilot_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(copilot_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(copilot_dir / "session-state")
    yield from _iter_tree(copilot_dir / "logs")
    yield from _iter_tree(copilot_dir / "command-history-state")


def iter_kiro_targets(kiro_dir: Path):
    """Yield files to scan under ~/.kiro (Kiro CLI, formerly Amazon Q).

    Kiro CLI keeps its per-user state in ~/.kiro (KIRO_HOME relocates
    its parent), a directory none of the existing targets reach.
    Session records live under sessions/ (the CLI store sessions/cli/
    holds one .json + .jsonl + .history set per session, and the v3
    engine writes per-session directories under sessions/<workspace
    key>/), and global settings live under settings/ (including
    mcp.json, whose MCP server env blocks can carry plaintext
    secrets, and cli.json). Layout follows the Kiro documentation
    and session-storage references (verified 2026-12-08); no local
    install existed on the measured machines, so the fixture layout
    is documentation-based. The agents/, hooks/, powers/, steering/
    and skills/ trees hold definitions (code, not session records)
    and secrets/ holds encrypted credentials, so they stay out of
    scope.
    """
    yield from _iter_tree(kiro_dir / "sessions")
    yield from _iter_tree(kiro_dir / "settings")


def iter_windsurf_targets(codeium_dir: Path):
    """Yield files to scan under ~/.codeium/windsurf (Windsurf / Devin Desktop).

    Windsurf (now Devin Desktop) keeps its per-user Cascade state in
    ~/.codeium/windsurf, a directory none of the existing targets
    reach. Conversation history lives under cascade/ as protobuf
    (.pb) files, auto-generated memories and the global rules file
    live under memories/, and mcp_config.json at the top level holds
    MCP server definitions whose env blocks can carry plaintext
    secrets. Layout follows the Windsurf / Devin Desktop
    documentation and troubleshooting references (verified
    2026-12-08); no local install existed on the measured machines,
    so the fixture layout is documentation-based. The skills/,
    global_workflows/ and hooks definitions are code, not session
    records, so they stay out of scope.
    """
    yield from _iter_tree(codeium_dir / "cascade")
    yield from _iter_tree(codeium_dir / "memories")
    mcp = codeium_dir / "mcp_config.json"
    if mcp.is_file():
        yield mcp


def iter_goose_config_targets(config_dir: Path):
    """Yield Goose's config-side records under ~/.config/goose.

    Goose (the Block / Agentic AI Foundation agent) keeps its global
    config in ~/.config/goose/config.yaml -- provider and model
    settings plus extension (MCP server) definitions whose env blocks
    can carry plaintext secrets. Provider API keys themselves are
    normally held in the OS keyring, but when no keyring is available
    Goose falls back to plaintext file storage in
    ~/.config/goose/secrets.yaml, and the ChatGPT Codex provider keeps
    its OAuth tokens under ~/.config/goose/chatgpt_codex/. Layout
    follows the Goose documentation (verified 2026-12-08); no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".yaml", ".yml", ".json", ".txt", ".log"}:
                yield path
    yield from _iter_tree(config_dir / "chatgpt_codex")


def iter_goose_targets(data_dir: Path):
    """Yield Goose's data-side records under ~/.local/share/goose.

    Session records live under sessions/ (sessions.db, the SQLite
    store Goose has used since 1.10) and process / extension logs
    under logs/. The scheduled_recipes/ tree holds recipe
    definitions (prompts, not session records), so it stays out of
    scope.
    """
    yield from _iter_tree(data_dir / "sessions")
    yield from _iter_tree(data_dir / "logs")


def iter_amp_config_targets(config_dir: Path):
    """Yield Amp's config-side records under ~/.config/amp.

    Amp (the coding agent spun out of Sourcegraph) keeps its user
    settings in ~/.config/amp/settings.json (or settings.jsonc) --
    including the amp.mcpServers definitions, whose env blocks and
    remote-server headers can carry plaintext secrets. Layout follows
    the Amp documentation (verified 2026-12-08); no local install
    existed on the measured machines, so the fixture layout is
    documentation-based. The skills/ definition tree stays out of
    scope.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {".json", ".jsonc", ".txt", ".md", ".log"}:
                yield path


def iter_amp_targets(data_dir: Path):
    """Yield Amp's data-side records under ~/.local/share/amp.

    The saved sign-in sits in plaintext in
    ~/.local/share/amp/secrets.json (the file `amp login` writes),
    outside every existing target, and thread (session) records live
    under ~/.local/share/amp/threads/. Top-level databases and text
    records are yielded like the OpenCode data target does.
    """
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(data_dir / "threads")


def iter_crush_config_targets(config_dir: Path):
    """Yield Crush's config-side records under ~/.config/crush.

    Crush (Charm's terminal coding agent) keeps its global config in
    ~/.config/crush -- crushrc, a Bash file whose provider / env setup
    can carry plaintext API keys, and the deprecated crush.json, whose
    provider entries can also carry an api_key. Both names matter:
    crushrc has no suffix a suffix-based filter could match, so it is
    named explicitly. Layout follows the Crush documentation
    (verified 2026-12-08); no local install existed on the measured
    machines, so the fixture layout is documentation-based. The
    skills/ definition tree stays out of scope.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == "crushrc" or path.suffix in {".json", ".txt", ".md", ".log"}:
                yield path


def iter_crush_targets(data_dir: Path):
    """Yield Crush's data-side records under ~/.local/share/crush.

    Crush saves its sign-in tokens and other remembered state in
    plaintext JSON in ~/.local/share/crush/crush.json (the file
    `crush login` writes), outside every existing target. The data
    directory holds JSON state only, so top-level databases and text
    records are yielded like the Amp data target does. Per-project
    session databases live in each project's .crush/ directory, not
    in the home tree, so they stay out of scope here.
    """
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_llm_targets(llm_dir: Path):
    """Yield files to scan under ~/.config/io.datasette.llm (llm CLI).

    Simon Willison's llm CLI keeps all of its per-user state in one
    directory -- ~/.config/io.datasette.llm on Linux (the macOS
    equivalent under ~/Library/Application Support stays out of
    scope, like the other targets' platform variants) -- a directory
    none of the existing targets reach. Per the llm documentation
    (llm.datasette.io, verified 2026-12-08), keys.json holds the
    provider API keys saved by `llm keys set` in plaintext, logs.db
    is the SQLite log of prompts and responses (which can contain
    secrets pasted into a prompt), and the same directory also holds
    the embeddings database and template / extra-model config files.
    Layout follows that documentation; no local install existed on
    the measured machines, so the fixture layout is
    documentation-based.
    """
    if llm_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(llm_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path

def iter_cline_targets(cline_dir: Path):
    """Yield files to scan under ~/.cline (Cline CLI).

    Cline (the VS Code extension family and its standalone CLI) keeps
    its global state in ~/.cline -- the CLI reference names ~/.cline
    as the default configuration directory and ~/.cline/data as the
    default data directory (docs.cline.bot, verified 2026-12-08) --
    a directory none of the existing targets reach. Per that
    reference, data/settings/providers.json holds the provider API
    keys saved by `cline auth` in plaintext,
    data/settings/cline_mcp_settings.json holds the MCP server
    definitions (whose env blocks can carry plaintext secrets),
    data/sessions/ holds the session transcripts and checkpoints,
    and data/db/ holds the SQLite session store. The rules/,
    hooks/, skills/ and workflows/ definition trees and the
    worktrees/ scratch tree (agent working directories, i.e. code)
    stay out of scope. Layout follows the official Cline CLI
    reference; no local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    data_dir = cline_dir / "data"
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(data_dir / "settings")
    yield from _iter_tree(data_dir / "sessions")
    yield from _iter_tree(data_dir / "db")


def iter_factory_targets(factory_dir: Path):
    """Yield files to scan under ~/.factory (Factory Droid CLI).

    Factory's Droid CLI keeps its user state in ~/.factory -- a
    directory none of the existing targets reach. Per the Factory
    documentation (docs.factory.com, verified 2026-12-08),
    config.json holds the bring-your-own-key model configuration
    (plaintext provider API keys), settings.json /
    settings.local.json hold the CLI settings, and mcp.json holds
    the MCP server definitions (whose env blocks can carry
    plaintext secrets). Session records live under sessions/ as
    <uuid>.settings.json / <uuid>.jsonl pairs, and process logs
    under logs/. The droids/, commands/ and skills/ definition
    trees stay out of scope. Layout follows the Factory
    documentation; no local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    yield from _iter_tree(factory_dir / "sessions")
    yield from _iter_tree(factory_dir / "logs")
    if factory_dir.is_dir():
        for path in sorted(factory_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_aichat_targets(aichat_dir: Path):
    """Yield files to scan under ~/.config/aichat (aichat LLM CLI).

    aichat (sigoden/aichat) keeps its user state in the platform
    config directory -- ~/.config/aichat on Linux -- a directory
    none of the existing targets reach. Per the project's source
    and config example (github.com/sigoden/aichat, verified
    2026-12-08), config.yaml holds the client definitions whose
    api_key entries are plaintext, messages.md holds the saved
    message history (the `save` option), session records live
    under sessions/ as YAML files, and RAG definitions live under
    rags/. The roles/ definition tree and the agents/ tree (agent
    definitions, with their own nested stores) stay out of scope.
    Layout follows the aichat source; no local install existed on
    the measured machines, so the fixture layout is
    documentation-based.
    """
    yield from _iter_tree(aichat_dir / "sessions")
    yield from _iter_tree(aichat_dir / "rags")
    if aichat_dir.is_dir():
        for path in sorted(aichat_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".yaml", ".yml", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_vibe_targets(vibe_dir: Path):
    """Yield files to scan under ~/.vibe (Mistral Vibe CLI).

    Mistral Vibe (mistralai/mistral-vibe) keeps its user state in
    ~/.vibe (VIBE_HOME overrides it) -- a directory none of the
    existing targets reach. Per the project's source
    (vibe/core/paths/_vibe_home.py and
    docs/reference/configuration.md, verified 2026-12-08), the
    top level holds config.toml (the user config layer, whose
    provider entries can carry plaintext API keys), the .env file
    (a name with no suffix, named explicitly), the OIDC and MCP
    OAuth token stores (oidc_tokens.json /
    mcp_oauth_tokens.json), auth_mechanism.json, and vibehistory,
    the prompt history file (also suffix-less). Session logs live
    under logs/ (logs/session/ plus logs/vibe.log). The worktrees/,
    scratch/, plugin-data/ and plugin-staging/ trees hold project
    working copies and plugin state, not session records, and the
    skills/ / tools/ / plugins/ / agents/ definition trees stay
    out of scope.
    Layout follows the mistral-vibe source; no local install
    existed on the measured machines, so the fixture layout is
    source-based.
    """
    yield from _iter_tree(vibe_dir / "logs")
    if vibe_dir.is_dir():
        for path in sorted(vibe_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name in {".env", "vibehistory"} or path.suffix in {".toml", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_pi_targets(pi_agent_dir: Path):
    """Yield files to scan under ~/.pi/agent (Pi coding agent).

    Pi (the earendil-works/pi terminal coding agent, formerly
    @mariozechner/pi-coding-agent) keeps all of its per-user state
    in ~/.pi/agent (PI_CODING_AGENT_DIR overrides it) -- a
    directory none of the existing targets reach. Per the Pi
    documentation (pi.dev/docs and the project's docs, verified
    2026-12-08), the top level holds auth.json (the credential
    store written by /login: plaintext provider API keys and OAuth
    tokens, mode 0600), settings.json, models.json and
    models-store.json (custom provider entries can carry an
    apiKey), mcp.json (MCP server definitions, whose env blocks
    can hold plaintext secrets), trust.json and the pi-debug.log
    diagnostics log. Sessions auto-save as JSONL transcripts
    under sessions/ (one --<cwd>-- subdirectory per working
    directory). The extensions/ / skills/ / prompts/ / themes/ /
    packages/ / hooks/ / tools/ / commands/ definition trees and
    the bin/ tree (auto-downloaded fd / ripgrep binaries) stay
    out of scope.
    Layout follows the Pi documentation; no local install existed
    on the measured machines, so the fixture layout is
    documentation-based.
    """
    yield from _iter_tree(pi_agent_dir / "sessions")
    if pi_agent_dir.is_dir():
        for path in sorted(pi_agent_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path

def iter_kimi_targets(kimi_dir: Path):
    """Yield files to scan under ~/.kimi-code (Kimi Code CLI).

    Kimi Code (Moonshot AI's terminal coding agent) keeps all of
    its per-user state in ~/.kimi-code (KIMI_CODE_HOME overrides
    it) -- a directory none of the existing targets reach. Per the
    project's data-locations documentation (verified 2026-12-08),
    the top level holds config.toml (the user config, whose
    provider entries can carry plaintext API keys), tui.toml,
    mcp.json (MCP server declarations, whose env blocks can hold
    plaintext secrets) and session_index.jsonl. The credentials/
    tree holds the OAuth credential stores (provider credentials
    and credentials/mcp/), sessions/ holds one directory per
    session (state.json plus agents/*/wire.jsonl transcripts and
    per-session logs), logs/ holds the global diagnostic log, and
    user-history/ holds the per-workdir input histories. The
    database/ SQLite session index is a derived index of the
    session records, so it is scanned as well. The skills/ and
    plugins/ definition trees, the worktrees/ working copies, the
    bin/ managed binaries and the locks/ / updates/ runtime state
    stay out of scope.
    Layout follows the Kimi Code documentation; no local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    yield from _iter_tree(kimi_dir / "sessions")
    yield from _iter_tree(kimi_dir / "credentials")
    yield from _iter_tree(kimi_dir / "logs")
    yield from _iter_tree(kimi_dir / "user-history")
    yield from _iter_tree(kimi_dir / "database")
    if kimi_dir.is_dir():
        for path in sorted(kimi_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".toml", ".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_openhands_targets(openhands_dir: Path):
    """Yield files to scan under ~/.openhands (OpenHands CLI).

    OpenHands (the open-source coding agent, formerly OpenDevin)
    keeps its per-user state in ~/.openhands -- a directory none of
    the existing targets reach. Per the OpenHands CLI package
    documentation (PyPI openhands, verified 2026-12-08), the top
    level holds agent_settings.json (the persisted agent spec,
    whose LLM block can carry a plaintext API key), cli_config.json,
    mcp.json (MCP server definitions, whose env blocks can hold
    plaintext secrets) and the legacy settings.json, and the
    conversations/ tree holds the conversation history that
    --resume reads. Those records are scanned; no other top-level
    trees are documented as record stores, so they stay out of
    scope.
    Layout follows the OpenHands CLI documentation; no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    yield from _iter_tree(openhands_dir / "conversations")
    if openhands_dir.is_dir():
        for path in sorted(openhands_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_amazonq_targets(amazonq_dir: Path):
    """Yield files to scan under ~/.aws/amazonq (Amazon Q Developer CLI).

    The legacy Amazon Q Developer CLI (the predecessor of Kiro CLI)
    keeps its per-user state in ~/.aws/amazonq -- a directory none of
    the existing targets reach (the kiro target looks at ~/.kiro
    only). Its main store is db.sqlite, a SQLite database whose
    conversations table holds the chat history and whose auth_kv
    table holds OAuth tokens; settings.json and mcp.json (whose MCP
    server env blocks can carry plaintext secrets) sit at the top
    level, and releases 1.16.0-1.19.x also wrote a shell history to
    .cli_bash_history -- a file name with no suffix a suffix-based
    filter could match, so it is named explicitly. Layout follows the
    amazon-q-developer-cli persistence references (verified
    2026-12-08); no local install existed on the measured machines,
    so the fixture layout is documentation-based. The shadow/
    checkpoint repositories hold project code, and the agents/ and
    cli-agents/ trees hold definitions, so they stay out of scope.
    """
    for name in ("db.sqlite", "db.sqlite-wal", "db.sqlite-shm",
                 ".cli_bash_history"):
        path = amazonq_dir / name
        if path.is_file():
            yield path
    if amazonq_dir.is_dir():
        for path in sorted(amazonq_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_shellgpt_targets(shellgpt_dir: Path):
    """Yield files to scan under ~/.config/shell_gpt (Shell GPT).

    Shell GPT (the sgpt CLI) keeps its per-user state in
    ~/.config/shell_gpt -- a directory none of the existing targets
    reach. Its runtime configuration file .sgptrc stores the
    OPENAI_API_KEY in plaintext (the key is prompted for on first
    run and saved there), and the name carries no suffix a
    suffix-based filter could match, so it is named explicitly.
    The other top-level text records are scanned as well. The
    roles/ and functions/ trees hold user-defined prompt and
    function definitions, so they stay out of scope, and the chat
    cache defaults to /tmp/shell_gpt/chat_cache, outside the home
    tree, so it stays out of scope too. Layout follows the
    shell_gpt documentation (PyPI shell-gpt, verified 2026-12-08);
    no local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    sgptrc = shellgpt_dir / ".sgptrc"
    if sgptrc.is_file():
        yield sgptrc
    if shellgpt_dir.is_dir():
        for path in sorted(shellgpt_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_mods_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/mods (Mods config).

    Mods (the Charmbracelet terminal AI client) keeps its settings
    in ~/.config/mods/mods.yml -- a directory none of the existing
    targets reach. The apis entries in mods.yml can carry a
    plaintext api-key for each provider, beside the other top-level
    text records. Layout follows the mods source (config.go uses
    the XDG config path mods/mods.yml, verified 2026-12-08); no
    local install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".yml", ".yaml", ".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_mods_targets(cache_dir: Path):
    """Yield files to scan under ~/.cache/mods (Mods conversations).

    Mods saves every conversation under
    ~/.cache/mods/conversations/ -- per the mods architecture
    documentation the full message arrays are stored as JSON files
    there, beside the mods.db SQLite metadata store. Pasted secrets
    in a conversation therefore persist on disk there. The
    conversations/ tree is scanned recursively. Layout follows the
    mods documentation (verified 2026-12-08); no local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    yield from _iter_tree(cache_dir / "conversations")


def iter_fabric_targets(config_dir: Path):
    """Yield files to scan under ~/.config/fabric (Fabric).

    Fabric (danielmiessler/fabric, the open-source AI pattern
    framework) keeps its configuration in ~/.config/fabric -- a
    directory none of the existing targets reach. Per the Fabric
    configuration documentation (verified 2026-12-08), the .env
    file there stores provider API keys in plaintext (a file name
    with no suffix a suffix-based filter could match, so it is
    named explicitly), config.yaml holds persistent settings, and
    the saved conversation records live under contexts/ and
    sessions/. Pasted secrets in a saved session therefore persist
    there. The patterns/ and strategies/ definition trees stay out
    of scope. Layout follows the Fabric documentation; no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    yield from _iter_tree(config_dir / "contexts")
    yield from _iter_tree(config_dir / "sessions")
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".yaml", ".yml", ".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_gptme_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/gptme (gptme config).

    gptme (the terminal AI agent) keeps its global configuration in
    ~/.config/gptme -- a directory none of the existing targets
    reach. Per the gptme configuration documentation (gptme.org,
    verified 2026-12-08), config.toml can carry provider API keys
    in its [env] section, and the documentation directs users to
    keep secrets in config.local.toml in the same directory (the
    web UI setup wizard writes keys there), with config.runtime.toml
    as a third layer. Those TOML files are scanned, along with the
    other top-level text records. The plugins/ definition tree
    stays out of scope.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".toml", ".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_gptme_targets(data_dir: Path):
    """Yield files to scan under ~/.local/share/gptme (gptme data).

    gptme stores every conversation under
    ~/.local/share/gptme/logs/<conversation-id>/ -- per the gptme
    glossary (gptme.org, verified 2026-12-08) each conversation
    directory holds conversation.jsonl (the full transcript,
    including tool calls and their output), branches/*.jsonl and
    the events.jsonl checkpoint log. The logs/ tree is scanned
    recursively, along with the top-level text records in the data
    directory (such as user-memories.md). No other top-level trees
    are documented as record stores, so they stay out of scope.
    Layout follows the gptme documentation; no local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    yield from _iter_tree(data_dir / "logs")
    if data_dir.is_dir():
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_qwen_targets(qwen_dir: Path):
    """Yield files to scan under ~/.qwen (Qwen Code).

    Qwen Code (the Qwen team's Gemini CLI fork) keeps its user state
    in ~/.qwen -- a directory none of the existing targets reach (the
    gemini target looks at ~/.gemini only). The user settings
    (~/.qwen/settings.json) hold modelProviders, env and mcpServers
    entries that can carry plaintext API keys, the OAuth sign-in is
    saved in ~/.qwen/oauth_creds.json, and API keys can also sit in
    ~/.qwen/.env -- a file name with no suffix a suffix-based filter
    could match, so it is named explicitly. Per-project session and
    memory records live under ~/.qwen/projects/. The agents/,
    commands/ and skills/ definition trees stay out of scope.
    Layout follows the Qwen Code documentation (verified 2026-12-08);
    no local install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    yield from _iter_tree(qwen_dir / "projects")
    if qwen_dir.is_dir():
        for path in sorted(qwen_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".env" or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def iter_aider_targets(home: Path):
    """Yield Aider's record files, which live in the home root itself.

    Aider keeps no state directory: its config (~/.aider.conf.yml, which
    can carry api-key entries), model settings
    (~/.aider.model.settings.json / ~/.aider.model.metadata.json),
    analytics (~/.aider.analytics.json) and the chat/input histories
    (~/.aider.chat.history.md / ~/.aider.input.history) are all loose
    files named ~/.aider* in the home root -- the same blind spot
    ~/.claude.json had for the claude target. The tags cache
    (~/.aider.tags.cache.v*) holds code-structure tags, not session
    records, so it stays out of scope.
    """
    if home.is_dir():
        for path in sorted(home.iterdir()):
            if not path.is_file() or not path.name.startswith(".aider"):
                continue
            if path.suffix in {".yml", ".yaml", ".json", ".md", ".txt",
                               ".log", ".history"}:
                yield path


def iter_zed_targets(data_dir: Path):
    """Yield files to scan under ~/.local/share/zed (Zed editor data).

    Zed (the open-source editor with a built-in AI agent panel)
    keeps its per-user data in $XDG_DATA_HOME/zed -- ~/.local/share/zed
    on Linux -- a directory none of the existing targets reach. Per
    the Zed documentation and the zed source's paths crate (verified
    2026-12-08), the native agent's conversation threads live in
    threads/threads.db, a SQLite store whose threads table holds one
    (possibly zstd-compressed) JSON document per thread -- prompts,
    responses and tool output included -- and the historical text
    threads live as conversations/*.zed.json in the same data
    directory, beside the process logs under logs/. Those trees are
    scanned; threads stored compressed may not expose their text to
    a byte scan, which is a stated limitation, not a guarantee of
    absence. Layout follows the Zed documentation and source; no
    local install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    yield from _iter_tree(data_dir / "threads")
    yield from _iter_tree(data_dir / "conversations")
    yield from _iter_tree(data_dir / "logs")


def iter_zed_config_targets(config_dir: Path):
    """Yield files to scan under ~/.config/zed (Zed editor config).

    Zed keeps its user settings in ~/.config/zed/settings.json --
    outside the data directory. Its context_servers (MCP) entries
    can carry plaintext secrets in their env blocks, and its
    language-model provider settings sit in the same file, beside
    the other top-level text records. Layout follows the Zed
    documentation (verified 2026-12-08); no local install existed
    on the measured machines, so the fixture layout is
    documentation-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonc", ".jsonl", ".txt", ".md", ".log"}:
                yield path


def iter_tabby_targets(tabby_dir: Path):
    """Yield files to scan under ~/.tabby (TabbyML coding assistant).

    Tabby (TabbyML/tabby), the self-hosted AI coding assistant,
    keeps its per-user server root in ~/.tabby (TABBY_ROOT overrides
    it). Per the official Tabby documentation (verified 2026-12-08),
    config.toml there holds the model connection blocks -- the http
    connectors carry a plaintext api_key -- and the repository
    entries whose git_url can embed credentials, while events/
    holds one JSON file per day (events/YYYY-MM-DD.json, JSON Lines
    despite the extension) recording every completion and chat
    event with its full prompt and code segments. Those are scanned,
    plus the other top-level text records. The models/ weight cache,
    the repositories/ clones and the index/ search index are code
    and derived data, not records, and stay out of scope. Layout
    follows the official Tabby documentation; no local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    if tabby_dir.is_dir():
        for path in sorted(tabby_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".toml", ".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path
    yield from _iter_tree(tabby_dir / "events")


def iter_lmstudio_targets(lmstudio_dir: Path):
    """Yield files to scan under ~/.lmstudio (LM Studio).

    LM Studio, the desktop app for running local LLMs, keeps its
    per-user data in ~/.lmstudio. Per the official LM Studio
    documentation (verified 2026-12-08), saved chats live in
    conversations/ as one JSON file per chat holding the full
    prompt/response history, and config-presets/ holds the saved
    load-time presets (system prompts and settings) as JSON. The
    top level holds the app settings records, which include the
    optional API token for the local server. Those are scanned.
    The models/ weight store, the bin/ and extensions/ program
    trees and the hub/ shared-preset cache stay out of scope.
    Layout follows the official LM Studio documentation; no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    if lmstudio_dir.is_dir():
        for path in sorted(lmstudio_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(lmstudio_dir / "conversations")
    yield from _iter_tree(lmstudio_dir / "config-presets")



def iter_jan_targets(jan_dir: Path):
    """Yield files to scan under ~/.local/share/Jan/data (Jan).

    Jan, the desktop app for running local and remote LLMs, keeps
    its per-user data in the Jan Data Folder -- on Linux
    ~/.local/share/Jan/data (XDG_DATA_HOME). Per the official Jan
    documentation (docs.jan.ai, verified 2026-12-08), each chat
    thread lives in threads/<thread_id>/ as messages.jsonl (the
    full prompt/response history) plus thread.json, the app log
    lives in logs/, and assistants/ holds the assistant records
    whose settings can carry remote-provider configuration. Those
    are scanned, together with the top-level settings records.
    The llamacpp/ and mlx/ model stores, the extensions/ program
    tree and the files/ user-document store stay out of scope.
    Layout follows the official Jan documentation; no local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if jan_dir.is_dir():
        for path in sorted(jan_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(jan_dir / "threads")
    yield from _iter_tree(jan_dir / "logs")
    yield from _iter_tree(jan_dir / "assistants")


def iter_anythingllm_targets(storage_dir: Path):
    """Yield files to scan under an AnythingLLM Desktop storage folder.

    AnythingLLM Desktop keeps all of its per-user data in one
    storage folder -- on Linux ~/.config/anythingllm-desktop/storage
    (macOS: ~/Library/Application Support/anythingllm-desktop/storage,
    Windows: %APPDATA%\\anythingllm-desktop\\storage) -- a directory
    none of the existing targets reach. Per the official AnythingLLM
    documentation (docs.anythingllm.com, verified 2026-12-08), the
    folder holds anythingllm.db, the SQLite application database
    whose tables hold the workspaces, the full chat history and the
    saved provider API keys, plus the app logs under logs/. Those
    are scanned, together with the top-level settings records. The
    documents/ parsed-upload store, the lancedb/ and vector-cache/
    derived vector stores, the models/ weight store and the
    plugins/ program tree (custom agent skills) stay out of scope.
    Layout follows the official AnythingLLM documentation; no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    db = storage_dir / "anythingllm.db"
    if db.is_file():
        yield db
    if storage_dir.is_dir():
        for path in sorted(storage_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(storage_dir / "logs")


def iter_roo_targets(storage_dir: Path):
    """Yield files to scan under a Roo Code globalStorage directory.

    Roo Code (the VS Code extension published by RooVeterinaryInc,
    extension id roo-cline) keeps its per-user records in the host
    editor's global storage -- on Linux
    ~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline
    (VSCodium and Code - Insiders use their own ~/.config roots) --
    a directory none of the existing targets reach (the Kilo Code
    target covers the Kilo CLI's own XDG stores, not this extension
    storage). Per the Roo Code source and documentation (verified
    2026-12-08), each task lives under tasks/<task_id>/ as
    api_conversation_history.json (the full prompt/response
    transcript sent to the model), ui_messages.json and
    task_metadata.json, and settings/cline_mcp_settings.json holds
    the MCP server definitions, whose env blocks can carry
    plaintext secrets. The per-task checkpoints/ shadow git
    repositories are working copies of project code, not records,
    so they stay out of scope. Layout follows the Roo Code source;
    no local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if storage_dir.is_dir():
        for path in sorted(storage_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path
    tasks_dir = storage_dir / "tasks"
    if tasks_dir.is_dir():
        for path in sorted(tasks_dir.rglob("*")):
            if not path.is_file():
                continue
            if "checkpoints" in path.relative_to(tasks_dir).parts:
                continue
            yield path
    yield from _iter_tree(storage_dir / "settings")


def iter_clineext_targets(storage_dir: Path):
    """Yield files to scan under a Cline VS Code extension globalStorage.

    The Cline VS Code extension (publisher saoudrizwan, extension
    claude-dev) keeps its per-user records in the host editor's
    global storage -- on Linux
    ~/.config/Code/User/globalStorage/saoudrizwan.claude-dev
    (VSCodium and Code - Insiders use their own ~/.config roots) --
    a directory none of the existing targets reach (the cline target
    covers the standalone CLI's ~/.cline store, and the roo target
    covers the Roo Code fork's storage, not this extension's). Per
    the Cline source and documentation (verified 2026-12-08), each
    task lives under tasks/<task_id>/ as
    api_conversation_history.json (the full prompt/response
    transcript sent to the model), ui_messages.json,
    context_history.json and task_metadata.json, state/taskHistory.json
    is the task index, globalState.json / secrets.json sit at the top
    level, and settings/cline_mcp_settings.json holds the MCP server
    definitions, whose env blocks can carry plaintext secrets. The
    checkpoints/ shadow git repositories are working copies of
    project code, not records, so they stay out of scope. Layout
    follows the Cline source; no local install existed on the
    measured machines, so the fixture layout is documentation-based.
    """
    if storage_dir.is_dir():
        for path in sorted(storage_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path
    tasks_dir = storage_dir / "tasks"
    if tasks_dir.is_dir():
        for path in sorted(tasks_dir.rglob("*")):
            if not path.is_file():
                continue
            if "checkpoints" in path.relative_to(tasks_dir).parts:
                continue
            yield path
    yield from _iter_tree(storage_dir / "settings")
    yield from _iter_tree(storage_dir / "state")


def iter_kiloext_targets(storage_dir: Path):
    """Yield files to scan under a Kilo Code VS Code extension globalStorage.

    The Kilo Code VS Code extension (publisher kilocode, extension
    id kilo-code) keeps its per-user records in the host editor's
    global storage -- on Linux
    ~/.config/Code/User/globalStorage/kilocode.kilo-code
    (VSCodium and Code - Insiders use their own ~/.config roots) --
    a directory none of the existing targets reach (the kilo target
    covers the Kilo CLI's own XDG stores under ~/.local/share/kilo
    and ~/.config/kilo, and the roo target covers the Roo Code
    fork's storage, not this extension's). Per the Kilo Code source
    and documentation (verified 2026-12-08), each task lives under
    tasks/<task_id>/ as api_conversation_history.json (the full
    prompt/response transcript sent to the model), ui_messages.json
    and task_metadata.json, and settings/mcp_settings.json holds
    the MCP server definitions, whose env blocks can carry
    plaintext secrets. The per-task checkpoints/ shadow git
    repositories are working copies of project code, not records,
    so they stay out of scope. Layout follows the Kilo Code source;
    no local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if storage_dir.is_dir():
        for path in sorted(storage_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log"}:
                yield path
    tasks_dir = storage_dir / "tasks"
    if tasks_dir.is_dir():
        for path in sorted(tasks_dir.rglob("*")):
            if not path.is_file():
                continue
            if "checkpoints" in path.relative_to(tasks_dir).parts:
                continue
            yield path
    yield from _iter_tree(storage_dir / "settings")


def iter_cherry_targets(app_dir: Path):
    """Yield files to scan under a Cherry Studio app data folder.

    Cherry Studio (the multi-provider desktop AI client) keeps all
    of its per-user data in one app data folder -- on Linux
    ~/.config/CherryStudio (macOS: ~/Library/Application
    Support/CherryStudio, Windows: %APPDATA%\\CherryStudio) -- a
    directory none of the existing targets reach. Per the official
    Cherry Studio documentation (cherryai.com, verified 2026-12-08),
    the folder holds Data/cherrystudio.sqlite, the version-2 SQLite
    database whose tables hold the conversations, the agent
    sessions and the provider settings (users paste an API key per
    provider into the app), and the agent session transcripts the
    app's built-in runtimes write under Data/Agents/. Those are
    scanned, together with the top-level settings records and the
    app logs under logs/. The Data/Files attachment store, the
    knowledge-base vector stores and the Electron browser-storage
    trees (Local Storage / IndexedDB) stay out of scope. Layout
    follows the official Cherry Studio documentation; no local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    data_dir = app_dir / "Data"
    db = data_dir / "cherrystudio.sqlite"
    if db.is_file():
        yield db
    if app_dir.is_dir():
        for path in sorted(app_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(data_dir / "Agents")
    yield from _iter_tree(app_dir / "logs")


def iter_claudedesktop_targets(app_dir: Path):
    """Yield files to scan under a Claude Desktop app data folder.

    Claude Desktop keeps its per-user app data in one folder -- on
    Linux ~/.config/Claude (macOS: ~/Library/Application
    Support/Claude, Windows: %APPDATA%\\Claude) -- a directory none
    of the existing targets reach (the claude target covers Claude
    Code's ~/.claude and ~/.claude.json, a different product's
    stores). Per the official Anthropic / MCP documentation
    (verified 2026-12-08), the folder holds
    claude_desktop_config.json, the MCP server configuration whose
    mcpServers entries can carry plaintext secrets in their env
    blocks and command arguments. That file is scanned, together
    with the other top-level settings records and the app / MCP
    logs under logs/ where the layout provides them. The Electron
    browser-storage trees (Local Storage / IndexedDB / Session
    Storage) and the cache trees stay out of scope. Layout follows
    the official documentation; no local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    if app_dir.is_dir():
        for path in sorted(app_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    yield from _iter_tree(app_dir / "logs")


def iter_openwebui_targets(data_dir: Path):
    """Yield files to scan under an Open WebUI data directory.

    Open WebUI (the self-hosted chat front end) keeps everything in
    one data folder, set by the DATA_DIR environment variable; the
    official backup documentation (docs.openwebui.com, verified
    2026-12-08) uses ~/.open-webui as the example DATA_DIR for pip
    installs, a directory none of the existing targets reach. The
    folder holds webui.db, the SQLite database (plus its -wal/-shm
    sidecars) whose tables hold the users, the full chat history,
    the model configurations and the persisted settings -- provider
    API keys entered in the admin UI are persisted in that database
    (the exported admin config contains them in plaintext). That
    database is scanned, together with audit.log and the other
    top-level text records. The uploads/ user-file store, the
    vector_db/ derived vector store and the cache/ tree stay out of
    scope. Layout follows the official Open WebUI documentation; no
    local install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name.startswith("webui.db") or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
            }:
                yield path


def iter_gpt4all_targets(data_dir: Path):
    """Yield files to scan under a GPT4All data folder.

    GPT4All, the local-LLM desktop app by Nomic, keeps its per-user
    data in one folder -- on Linux ~/.local/share/nomic.ai/GPT4All
    (the macOS ~/Library/Application Support/nomic.ai/GPT4All and
    Windows %LOCALAPPDATA%\\nomic.ai\\GPT4All roots are also
    checked). Per the GPT4All documentation (verified 2026-12-08),
    saved conversations are kept there as gpt4all-*.chat files
    holding the full prompt/response history, and the LocalDocs
    index lives in a localdocs_v*.db SQLite database whose rows
    hold chunks of the user's own documents (text pasted or indexed
    there can include secrets). Those are scanned, together with
    the diagnostic logs and the other top-level text records. The
    downloaded model weights (.gguf and other model files, which
    share the same folder) are bulk binary data and stay out of
    scope, as do cache subtrees. Layout follows the GPT4All
    documentation; no local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name.startswith("localdocs") or path.suffix in {
                ".chat", ".db", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
            }:
                yield path


def iter_ollama_targets(ollama_dir: Path):
    """Yield files to scan under ~/.ollama (Ollama).

    Ollama, the local-LLM runtime, keeps its per-user state in
    ~/.ollama (verified 2026-12-08 against the official Ollama
    documentation, docs.ollama.com/macos, and the observed layout):
    the CLI REPL prompt history in the suffix-less `history` file
    (plaintext prompts, which can include secrets pasted into a
    prompt, so it is named explicitly), `config.json`, and the
    app / server logs under `logs/`. Those stores were outside
    every existing target (the lmstudio target covers only
    ~/.lmstudio). The `models/` tree (downloaded model weights and
    their manifests) is bulk data and stays out of scope, as does
    the `id_ed25519` signing key pair, which is a key file itself
    rather than a record. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if ollama_dir.is_dir():
        for path in sorted(ollama_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == "history" or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml", ".db",
            }:
                yield path
        logs_dir = ollama_dir / "logs"
        if logs_dir.is_dir():
            for path in sorted(logs_dir.rglob("*")):
                if path.is_file() and path.suffix in {".log", ".txt", ".json", ".jsonl"}:
                    yield path


def iter_oterm_targets(data_dir: Path):
    """Yield files to scan under an oterm data folder.

    oterm, the text-based client for Ollama and other providers,
    keeps all of its per-user data in one data folder -- on Linux
    ~/.local/share/oterm (XDG_DATA_HOME replaces the base, and
    OTERM_DATA_DIR overrides the folder outright; the macOS
    ~/Library/Application Support/oterm and Windows
    %APPDATA%\\oterm roots are also checked). Per the official
    oterm documentation (ggozad.github.io/oterm, verified
    2026-12-08), the folder holds config.json (the provider
    configuration, whose provider entries can carry plaintext API
    keys for cloud providers), store.db (the SQLite database of
    every persistent chat session, with its messages and system
    prompts) and memory.db (the long-term memory store), plus the
    saved logs. Those stores were outside every existing target
    (the ollama target covers only the Ollama runtime's ~/.ollama
    home, a different product's store). The downloads/ folder of
    saved response images is user content, not a record, so it
    stays out of scope. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml",
            }:
                yield path
    yield from _iter_tree(data_dir / "logs")


def iter_chatbox_targets(app_dir: Path):
    """Yield files to scan under a Chatbox app data folder.

    Chatbox, the cross-platform AI chat client, keeps its per-user
    app data in one folder -- on Linux ~/.config/Chatbox (macOS:
    ~/Library/Application Support/Chatbox, Windows:
    %APPDATA%\\Chatbox) -- a directory none of the existing
    targets reach. The folder holds config.json, the configuration
    whose provider entries can carry plaintext API keys entered in
    Settings, together with the other top-level settings records
    and the app logs under logs/ where the layout provides them.
    The Electron browser-storage trees (Local Storage / IndexedDB /
    Session Storage) and the cache trees stay out of scope. Layout
    follows the Chatbox documentation / observed app-data layout
    (verified 2026-12-08); no local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if app_dir.is_dir():
        for path in sorted(app_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path
    yield from _iter_tree(app_dir / "logs")


def iter_deepchat_targets(app_dir: Path):
    """Yield files to scan under a DeepChat app data folder.

    DeepChat (ThinkInAIXYZ/deepchat), the open-source desktop AI
    client, keeps its per-user data in the Electron userData folder
    -- on Linux ~/.config/DeepChat (macOS:
    ~/Library/Application Support/DeepChat, Windows:
    %APPDATA%\\DeepChat) -- per its own data-locations reference
    (verified 2026-12-09). The folder holds app_db/agent.db, the
    SQLite store for provider, MCP and app settings and the chat
    projections (with the legacy app_db/chat.db beside it), the
    top-level JSON records (app-settings.json, whose providers
    entries can carry plaintext API keys, mcp-settings.json,
    custom_prompts.json, system_prompts.json and
    database-security.json), and the built-in agent's native
    session history under dim/. Those stores were outside every
    existing target. The Electron browser-storage trees and the
    cache trees stay out of scope. No local install existed on the
    measured machines, so the fixture layout follows the project's
    data-locations reference.
    """
    if app_dir.is_dir():
        for path in sorted(app_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path
    yield from _iter_tree(app_dir / "app_db")
    yield from _iter_tree(app_dir / "dim")

def iter_sillytavern_targets(data_dir: Path):
    """Yield files to scan under a SillyTavern data directory.

    SillyTavern (SillyTavern/SillyTavern), the self-hosted LLM
    front end, keeps every user's records under one data root --
    ./data relative to the install folder by default (the
    dataRoot key in default/config.yaml; a home install therefore
    lands in ~/SillyTavern/data, and the lowercase ~/sillytavern
    root is checked as well). Each user handle folder there (the
    default is default-user, per src/constants.js
    USER_DIRECTORY_TEMPLATE / DEFAULT_USER, verified 2026-12-09)
    holds secrets.json at its root -- the plaintext store for the
    provider API keys entered in the UI (src/endpoints/secrets.js
    SECRETS_FILE: api_key_openai, api_key_claude, api_key_makersuite
    and dozens more) -- plus settings.json, the chat transcripts
    under chats/ and group chats/, and the backups/ tree, whose
    files include chat backups and the secrets_migration_*.json
    secret-store backups. All of those were outside every existing
    target. The _storage / _uploads stores and the thumbnail and
    asset trees are bulk or derived data and stay out of scope.
    No local install existed on the measured machines, so the
    fixture layout follows the project's own source.
    """
    if not data_dir.is_dir():
        return
    text_suffixes = {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}
    for user_dir in sorted(data_dir.iterdir()):
        if not user_dir.is_dir() or user_dir.name.startswith("_"):
            continue
        for path in sorted(user_dir.iterdir()):
            if path.is_file() and path.suffix in text_suffixes:
                yield path
        for sub in ("chats", "group chats", "backups"):
            yield from _iter_tree(user_dir / sub)


def iter_textgen_targets(user_data_dir: Path):
    """Yield files to scan under a text-generation-webui user_data folder.

    text-generation-webui (oobabooga/text-generation-webui, now
    oobabooga/textgen), the self-hosted LLM web UI, keeps every
    per-user record under user_data/ inside the install folder --
    a home install therefore lands in ~/text-generation-webui or
    ~/textgen -- per its own README / install docs (verified
    2026-12-09). The conversation histories are saved as JSON logs
    under logs/ (chat/, instruct/ and notebook/ subfolders), the
    UI settings live under settings/ and as top-level records, and
    CMD_FLAGS.txt at the user_data root holds the persistent
    command-line flags, which can include the --api-key value that
    guards the built-in API. All of those were outside every
    existing target. The models/, loras/, cache/ and training/
    trees are bulk model or derived data and stay out of scope, as
    do the characters/ and presets/ definition trees. No local
    install existed on the measured machines, so the fixture
    layout follows the project's own documentation.
    """
    if user_data_dir.is_dir():
        for path in sorted(user_data_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path
    yield from _iter_tree(user_data_dir / "logs")
    yield from _iter_tree(user_data_dir / "settings")

def iter_letta_targets(letta_dir: Path):
    """Yield files to scan under ~/.letta (Letta / Letta Code).

    Letta (formerly MemGPT) and its current CLI, Letta Code
    (@letta-ai/letta-code), resolve all per-user state from the home
    directory plus .letta on every OS, per the Letta Code settings
    documentation and the letta-code source (settings-manager.ts,
    verified 2026-12-09). At the top level sit settings.json -- the
    global settings, whose env block and deprecated refreshToken can
    carry credentials -- sessions.jsonl (one record per ended CLI
    session) and, for the retired V1 Python server, letta.db /
    sqlite.db, the SQLite store of agent state, memories and the
    full message history. The transcripts/ tree holds the flattened
    per-agent, per-conversation transcript.jsonl records, and the
    local backend (lc-local-backend/) holds agents/*.json, the
    per-conversation messages.jsonl histories and
    providers/auth.json. All of those were outside every existing
    target. The agents/ MemFS memory clones are git working copies
    and the projects/ tree is spilled tool output per working
    directory, so both stay out of scope. No local install existed
    on the measured machines, so the fixture layout follows the
    project's own documentation and source.
    """
    if letta_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(letta_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}:
                yield path
    yield from _iter_tree(letta_dir / "transcripts")
    local_backend = letta_dir / "lc-local-backend"
    yield from _iter_tree(local_backend / "agents")
    yield from _iter_tree(local_backend / "conversations")
    yield from _iter_tree(local_backend / "providers")


def iter_tenere_targets(tenere_dir: Path):
    """Yield Tenere's config and chat-history files under one root.

    Tenere (pythops/tenere), the Rust TUI for chatting with LLMs,
    resolves its per-user folders through the `dirs` crate (its own
    src/config.rs and src/history.rs, verified 2026-12-09): the
    configuration is config.toml inside the OS config folder's
    tenere/ directory -- ~/.config/tenere on Linux,
    ~/Library/Application Support/tenere on macOS,
    ~/AppData/Roaming/tenere on Windows -- and its [chatgpt]
    openai_api_key and [llamacpp] api_key entries can carry
    plaintext API keys. Every saved chat is written as an
    extensionless tenere.archive-<index> file inside the OS data
    folder's tenere/ directory -- ~/.local/share/tenere on Linux,
    the same Application Support / Roaming folder as the config on
    macOS / Windows -- and the loader reads back every file in that
    folder as chat history. Both folders were outside every
    existing target, so a root's top-level text records and its
    tenere.archive* files are yielded. No local install existed on
    the measured machines, so the fixture layout is source-based.
    """
    if tenere_dir.is_dir():
        for path in sorted(tenere_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name.startswith("tenere.archive") or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml",
            }:
                yield path


def iter_smartcat_targets(smartcat_dir: Path):
    """Yield smartcat's credential, prompt and conversation files.

    smartcat (efugier/smartcat), the pipe-friendly CLI that puts an
    LLM behind `cat`, keeps all of its per-user state in one config
    folder -- $HOME/.config/smartcat by default, overridable with
    SMARTCAT_CONFIG_PATH (its own README "Configuration" section and
    src/config/mod.rs, verified 2026-12-09). Three TOML files live
    there: .api_configs.toml, the credential store whose per-provider
    sections carry a plaintext api_key; prompts.toml, the prompt
    templates; and conversation.toml, the auto-managed record of the
    latest conversation, which can quote anything piped through the
    tool. That folder was outside every existing target, so its
    top-level text records -- including the dotfile credential store,
    whose .toml suffix is matched explicitly -- are yielded. No local
    install existed on the measured machines, so the fixture layout
    is documentation-based.
    """
    if smartcat_dir.is_dir():
        for path in sorted(smartcat_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == ".api_configs.toml" or path.suffix in {
                ".toml", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
            }:
                yield path


def iter_konsolai_targets(konsolai_dir: Path):
    """Yield Konsolai's secrets file, config and config backups.

    Konsolai (SniksaX/Konsolai), the plan-first terminal coding
    agent, keeps its per-user configuration in the XDG config
    folder -- $XDG_CONFIG_HOME/konsolai or ~/.config/konsolai
    (its own README and docs/configuration.md, verified
    2026-12-09). Two stores there can carry secrets: the
    extensionless `secrets` file (mode 0600), where `/set key`
    saves each cloud provider's API key in plaintext -- the key
    never goes into config.yaml -- and config.yaml itself, whose
    MCP server entries can hold literal env/header values and
    whose database.url can hold a password. Every `/set default`
    rewrite first copies the real config to a timestamped
    config.yaml.bak-<YYYYmmdd-HHMMSS> backup beside it (only the
    last five are kept), and those backups carry the same content
    as the live file. That folder was outside every existing
    target, so its top-level text records are yielded, with the
    extensionless secrets file and the timestamped backups --
    whose final suffix is the timestamp, not a text extension --
    matched explicitly by name. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    if konsolai_dir.is_dir():
        for path in sorted(konsolai_dir.iterdir()):
            if not path.is_file():
                continue
            if (
                path.name == "secrets"
                or path.name.startswith("config.yaml.bak-")
                or path.suffix in {
                    ".toml", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
                }
            ):
                yield path


def iter_lemonpie_targets(config_dir: Path, sessions_dir: Path):
    """Yield LemonPie's config records and saved session histories.

    LemonPie (famousastronaut/lemonpie, distributed as the
    lemonpie-cli package on PyPI), a lightweight terminal client
    for a local Ollama server, keeps its configuration and its
    persisted chat sessions in the OS-standard user directories
    resolved through platformdirs (its PyPI README "Configuration"
    section, verified 2026-12-09): the config folder is
    ~/.config/lemonpie on Linux and ~/Library/Application
    Support/lemonpie on macOS, and the session histories live in a
    sessions/ folder under ~/.local/share/lemonpie on Linux and
    under the same Application Support folder on macOS. The config
    file there holds the server URL -- a URL that can embed
    credentials for a remote or proxied Ollama endpoint -- and
    every session file holds the full prompt/response history of a
    chat, which can quote anything the user discussed, including
    pasted secrets. Both folders were outside every existing
    target, so the config folder's top-level text records and the
    session folder's text records are yielded. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {
                ".toml", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
            }:
                yield path
    if sessions_dir.is_dir():
        for path in sorted(sessions_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {
                ".toml", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml",
            }:
                yield path


def iter_yaicli_targets(home: Path):
    """Yield YAICLI's config file and its interaction history file.

    YAICLI (the `yaicli` package on PyPI, the `ai` CLI), a
    terminal AI assistant, stores the provider API key in
    plaintext in its INI config file
    ~/.config/yaicli/config.ini (its PyPI README "Configuration"
    section, verified 2026-12-09, states the first run creates
    that file and the user edits it to add the API key), and it
    keeps the history of the user's interactions -- prompts and
    the commands discussed, up to 500 entries by default -- in
    ~/.yaicli_history in the home root. Both were outside every
    existing target: no target reaches the yaicli config folder,
    and the loose home-root history file is the same blind spot
    the aicommits target covers for its own home-root file. The
    saved-chat folder is user-configurable and defaults to a
    temp directory, so it stays out of scope. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    config_file = home / ".config" / "yaicli" / "config.ini"
    if config_file.is_file():
        yield config_file
    history_file = home / ".yaicli_history"
    if history_file.is_file():
        yield history_file


def iter_parllama_targets(data_dir: Path):
    """Yield record files under the PAR LLAMA data directory.

    PAR LLAMA (the `parllama` package on PyPI), a terminal UI for
    Ollama and the major cloud LLM providers, keeps everything in
    one data directory, which defaults to ~/.parllama (its PyPI
    README "Command line arguments" section, verified 2026-12-09:
    "-d DATA_DIR ... Defaults to ~/.parllama"; the PARLLAMA_DATA_DIR
    environment variable can relocate it, and the default layout is
    what is scanned here). Inside it, the .env file in the data
    directory root is one of the variable sources the app loads,
    the provider API keys entered on the Options tab are persisted
    with the app settings, and every saved chat session is stored
    as a JSON file (since v0.3.10 images are stored inside the chat
    session JSON files, per the same README's changelog) -- the
    full prompt/response record of each chat. All of that was
    outside every existing target: no target reaches ~/.parllama.
    The themes/ subtree holds theme definitions only, not records,
    so it stays out of scope. No local install existed on the
    measured machines, so the fixture layout is documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(data_dir).parts
            if rel_parts and rel_parts[0] == "themes":
                continue
            if path.name == ".env" or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".ini",
            }:
                yield path


def iter_langflow_targets(data_dir: Path):
    """Yield record files under a Langflow config folder.

    Langflow, the open-source visual framework for building LLM
    agents and workflows, keeps its config directory in
    ~/.langflow on macOS for the Desktop install (data/database.db
    there) and uses LANGFLOW_CONFIG_DIR for logs, file storage
    and secret keys in OSS installs; with
    LANGFLOW_SAVE_DB_IN_CONFIG_DIR=True the SQLite database
    (langflow.db / database.db, holding flows, saved variables /
    provider credentials, users and message / transaction
    records) is stored in that same config directory (verified
    against docs.langflow.org memory / storage documentation on
    2026-12-09). The secret_key file in the config directory
    decrypts the stored variables, so the database and the key
    belong together: a leftover copy is a working credential
    store, yet it sat outside every existing target. No local
    install existed on the measured machines, so the fixture
    layout is documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.name == "secret_key":
                yield path
            elif path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".key", ".env",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_n8n_targets(data_dir: Path):
    """Yield record files under an n8n user folder.

    n8n, the open-source workflow automation platform with
    native AI / LLM agent nodes, keeps its per-user state in
    ~/.n8n by default (N8N_USER_FOLDER changes the parent;
    verified against docs.n8n.io on 2026-12-09). That folder
    holds database.sqlite -- the SQLite database with the
    workflows, the saved Credentials (provider API keys and
    OAuth tokens, stored encrypted), users, variables and
    execution records -- and a file named config (no extension)
    whose JSON holds the instance encryptionKey that decrypts
    those credentials: n8n generates that key on first launch
    and saves it in the same folder as the database. The
    database and the key belong together: a leftover copy of
    this folder is a working credential store, yet it sat
    outside every existing target. Server logs under logs/
    are included as well. No local install existed on the
    measured machines, so the fixture layout is
    documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.name == "config":
                yield path
            elif path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".key", ".env",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_tabnine_targets(tabnine_dir: Path):
    """Yield record files under a Tabnine home directory.

    Tabnine, the AI code assistant, keeps its user-level state
    under ~/.tabnine (verified against docs.tabnine.com on
    2026-12-09). Its current distribution is a Tabnine-flavoured
    OpenCode: the launcher sets OPENCODE_CONFIG_DIR to
    ~/.tabnine/opencode/config, so that folder's opencode.json
    is a standard OpenCode config -- provider API keys and MCP
    server definitions with literal headers / env values live
    there in plaintext JSON -- and it is a different path from
    the personal ~/.config/opencode folder the opencode target
    already scans. The same home holds the Tabnine CLI's
    agent/settings.json and mcp_servers.json, whose MCP server
    entries carry Authorization headers with API keys. All of
    it sat outside every existing target. The models/ subtree
    (downloaded model files) is not records and stays out of
    scope. No local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    if tabnine_dir.is_dir():
        for path in sorted(tabnine_dir.rglob("*")):
            if not path.is_file():
                continue
            if "models" in path.parts:
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".env",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_atomic_agent_targets(atomic_dir: Path):
    """Yield record files under an Atomic Agent state directory.

    Atomic Agent, a local-first terminal / desktop AI agent,
    keeps everything it persists in one state directory,
    ~/.atomic-agent by default (ATOMIC_AGENT_STATE_DIR can
    relocate it; verified against atomicagent.io docs on
    2026-12-09). Inside it, the .env file in the root holds
    the secrets -- provider API keys and bot tokens such as
    TELEGRAM_BOT_TOKEN -- in plaintext (mode 0600), config.json
    is the plain-JSON user settings file, sessions.sqlite holds
    the chats and their history, memory.sqlite holds what the
    agent remembers, traces are NDJSON, and the backups /
    doctor-backups subtrees hold further copies of config.json
    and .env. All of it sat outside every existing target. The
    downloaded-models subtree is not records and stays out of
    scope. No local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    if atomic_dir.is_dir():
        for path in sorted(atomic_dir.rglob("*")):
            if not path.is_file():
                continue
            if "models" in path.parts:
                continue
            if path.name == ".env" or path.suffix in {
                ".json", ".jsonl", ".ndjson", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_kaggle_targets(kaggle_dir: Path):
    """Yield credential files under a Kaggle CLI config directory.

    The Kaggle CLI keeps its per-user credentials in ~/.kaggle
    on Linux and macOS (%USERPROFILE%\\.kaggle on Windows), a
    directory none of the existing targets reach. kaggle.json
    holds the legacy API credentials -- {"username": ..., "key":
    ...} with the API key in plaintext -- and the extensionless
    access_token file holds the OAuth access token that
    `kaggle auth login` / KAGGLE_API_TOKEN workflows rely on.
    Layout verified against the Kaggle/kaggle-cli documentation
    (docs/configuration.md and skills/references/auth.md) on
    2026-12-09. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if kaggle_dir.is_dir():
        for path in sorted(kaggle_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name == "access_token" or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_nodered_targets(data_dir: Path):
    """Yield record files under a Node-RED user directory.

    Node-RED, the flow-based automation tool widely used for
    home automation and LLM / API integrations, stores all user
    data by default in a directory called .node-red under the
    user's home directory (the userDir setting changes it;
    verified against nodered.org docs on 2026-12-09). That
    directory holds flows.json (the deployed flows),
    flows_cred.json -- the credentials of the flow nodes
    (service passwords, API keys and OAuth tokens), encrypted
    by default -- settings.js, whose credentialSecret property
    is the user-chosen key that decrypts flows_cred.json, and
    .config.runtime.json, which holds the system-generated
    credential key when no credentialSecret is set. The
    credential file and its key therefore sit in the same
    folder: a leftover copy of this directory is a working
    credential store, yet it sat outside every existing target.
    The node_modules subtree (installed palette node code) and
    the lib/ subtree (user library code) are not records and
    stay out of scope. No local install existed on the measured
    machines, so the fixture layout is documentation-based.
    """
    if data_dir.is_dir():
        for path in sorted(data_dir.rglob("*")):
            if not path.is_file():
                continue
            if "node_modules" in path.parts or "lib" in path.parts:
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".js", ".env",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_flowise_targets(data_dir: Path):
    """Yield record files under a Flowise data folder.

    Flowise, the open-source visual builder for LLM applications
    and agents, keeps its server state in ~/.flowise by default
    (DATABASE_PATH defaults to ~/.flowise, BLOB_STORAGE_PATH to
    ~/.flowise/storage and the documented deployments point
    SECRETKEY_PATH and LOG_PATH into the same folder; verified
    against the project's environment-variable documentation on
    2026-12-09). That folder holds database.sqlite -- the SQLite
    database with the chatflows, the saved Credentials (provider
    API keys, stored encrypted), chat messages and the API keys
    Flowise itself issues -- the encryption.key file that decrypts
    those credentials when SECRETKEY_PATH is pointed at the data
    folder, and the server logs under logs/. The database and the
    key belong together: a leftover copy of this folder is a
    working credential store, yet it sat outside every existing
    target. The storage/ subtree holds user-uploaded files rather
    than records, so it stays out of scope. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    excluded = {"storage"}
    if data_dir.is_dir():
        for path in sorted(data_dir.rglob("*")):
            if not path.is_file():
                continue
            if any(part in excluded for part in path.relative_to(data_dir).parts[:-1]):
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".key",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_witsy_targets(app_dir: Path):
    """Yield record files under a Witsy user data folder.

    Witsy, the BYOK desktop AI assistant and universal MCP client,
    keeps all persistent data under Electron's userData path -- on
    Linux ~/.config/Witsy (macOS: ~/Library/Application
    Support/Witsy, Windows: %APPDATA%\\Witsy) -- per the
    project's own source documentation (src/main/config.ts, via
    the DeepWiki mirror of the project docs, verified 2026-12-09).
    That folder holds settings.json (the primary configuration:
    per-engine base URLs and model lists, MCP server definitions
    whose env / headers can carry literal secrets, experts and
    plugin settings), engines/{engine}.json (per-engine model and
    voice lists), apiKeys.json (the OS-encrypted API key store;
    apiKeys-debug.json when DEBUG is set) and cli.json (the
    bundled CLI's persisted configuration and truncated
    conversation history). Conversation history is also stored
    locally in this folder. Current versions extract apiKey fields
    from settings.json into the encrypted apiKeys.json, but the
    rest of the configuration -- and any credential-shaped value
    pasted into chats, MCP env blocks or custom engine fields --
    stays in plaintext records here, all outside every existing
    target. The Electron browser-storage and cache trees stay out
    of scope. No local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    excluded = {
        "Cache", "Code Cache", "GPUCache", "DawnCache",
        "Local Storage", "IndexedDB", "Session Storage",
        "blob_storage", "Service Worker", "CachedData",
    }
    if app_dir.is_dir():
        for path in sorted(app_dir.rglob("*")):
            if not path.is_file():
                continue
            if any(part in excluded for part in path.relative_to(app_dir).parts[:-1]):
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".config",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_msty_targets(app_dir: Path):
    """Yield record files under a Msty app data folder.

    Msty, the multi-provider desktop AI chat client, keeps its
    per-user app data in one folder -- on Linux ~/.config/Msty
    (macOS: ~/Library/Application Support/Msty, Windows:
    %APPDATA%\\Msty) -- per its own documentation / DeepWiki
    mirror of the project docs (workspace structure and
    troubleshooting pages, verified 2026-12-09). The Default
    workspace is created inside that app data directory, and a
    workspace folder holds msty.db (the SQLite store of all chat
    history, message trees and branches), workspace.config,
    settings.json and -- only when the user unchecks "Save key
    securely in keychain" -- api_keys.json, the unencrypted
    plaintext JSON store of the provider API keys. Workspaces the
    user creates at custom locations outside the app data folder
    stay out of scope. The Electron browser-storage and cache
    trees, the knowledge_stacks/ embedding stores and the bundled
    msty-local binary / library trees stay out of scope. All of
    that was outside every existing target. No local install
    existed on the measured machines, so the fixture layout is
    documentation-based.
    """
    excluded = {
        "Cache", "Code Cache", "GPUCache", "DawnCache",
        "Local Storage", "IndexedDB", "Session Storage",
        "blob_storage", "Service Worker", "CachedData",
        "knowledge_stacks", "lib", "bin",
    }
    if app_dir.is_dir():
        for path in sorted(app_dir.rglob("*")):
            if not path.is_file():
                continue
            if any(part in excluded for part in path.relative_to(app_dir).parts[:-1]):
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".config",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_devin_targets(devin_dir: Path):
    """Yield record files under one Devin CLI per-user folder.

    Devin CLI (Cognition's terminal coding agent) follows the XDG
    base-directory layout on both macOS and Linux and keeps its
    per-user state in two folders (its official documentation,
    docs.devin.ai "Devin Auth", "Configuration File" and the
    air-gapped "On-Disk Formats" pages, verified 2026-12-09).
    The configuration folder -- ~/.config/devin -- holds
    config.json (user settings) and mcp_config.json, whose MCP
    server entries can carry plaintext secrets in their env
    blocks. The data folder -- ~/.local/share/devin -- holds
    credentials.toml, the persistent plaintext API token written
    by `devin auth login`, sso_tokens.toml, the SSO token cache,
    and the session history database cli/sessions.db (the
    standard build's product subdirectory is `cli`; the
    air-gapped build uses `cli-federal` beside it), whose rows
    hold conversation content. On Windows both folders collapse
    into %APPDATA%\\devin. The bundled SDK CLI keeps the same
    kinds of state under ~/.devin-sdk, wired separately in run().
    All of that was outside every existing target.
    No local install existed on the measured machines, so the
    fixture layout is documentation-based.
    """
    if devin_dir.is_dir():
        for path in sorted(devin_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".ini",
                ".db", ".sqlite", ".sqlite3",
            }:
                yield path


def iter_nanocoder_targets(nanocoder_dir: Path):
    """Yield record files under one Nanocoder per-user folder.

    Nanocoder (Nano-Collective/nanocoder), the local-first CLI
    coding agent, splits its per-user state across a configuration
    folder and an application data folder (its official
    documentation, docs.nanocollective.org "Configuration",
    "Preferences" and "Session Management", verified 2026-12-09).
    The configuration folder -- ~/.config/nanocoder on Linux,
    ~/Library/Preferences/nanocoder on macOS,
    ~/AppData/Roaming/nanocoder on Windows -- holds
    agents.config.json, whose provider entries carry a plaintext
    apiKey, and nanocoder-preferences.json. The data folder --
    ~/.local/share/nanocoder on Linux,
    ~/Library/Application Support/nanocoder on macOS, the same
    Roaming folder on Windows -- holds sessions/ with the full
    auto-saved conversation history (plus the sessions.json
    index) and artifacts/ with per-session plan/task files.
    Legacy user-level files ~/.agents.config.json and
    ~/.nanocoder-preferences.json are wired separately in run().
    All of that was outside every existing target. The lock file
    sessions.json.lock is not a record and stays out via its
    suffix. No local install existed on the measured machines,
    so the fixture layout is documentation-based.
    """
    if nanocoder_dir.is_dir():
        for path in sorted(nanocoder_dir.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".ini",
            }:
                yield path


def iter_khoj_targets(khoj_dir: Path):
    """Yield record files under the Khoj home directory.

    Khoj, the self-hosted personal AI assistant, keeps all of its
    per-user state in one home directory, ~/.khoj (its official
    self-hosting documentation, docs.khoj.dev "Self-Host",
    verified 2026-12-09, starts with `mkdir ~/.khoj` and places
    the deployment's docker-compose.yml there, whose environment
    entries hold KHOJ_ADMIN_PASSWORD, KHOJ_DJANGO_SECRET_KEY and
    the provider API keys such as OPENAI_API_KEY in plaintext).
    The classic pip install documented in the project's README
    keeps its configuration in ~/.khoj/khoj.yml, whose
    processor.conversation openai-api-key field holds the
    provider key in plaintext, and the conversation log file
    (conversation-logfile, by default
    ~/.khoj/processor/conversation/conversation_logs.json)
    holds the full chat record. All of that was outside every
    existing target: no target reaches ~/.khoj. The search/
    subtree holds downloaded search/embedding models, not
    records, so it stays out of scope. No local install existed
    on the measured machines, so the fixture layout is
    documentation-based.
    """
    if khoj_dir.is_dir():
        for path in sorted(khoj_dir.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(khoj_dir).parts
            if rel_parts and rel_parts[0] == "search":
                continue
            if path.name == ".env" or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log",
                ".yaml", ".yml", ".toml", ".ini",
            }:
                yield path


def iter_elia_targets(config_dir: Path, data_dir: Path):
    """Yield files to scan under the Elia config and data folders.

    Elia, the keyboard-centric terminal UI for chatting with LLMs,
    follows the XDG base directory specification (its own
    elia_chat/locations.py, verified 2026-12-08): the configuration
    lives in ~/.config/elia/config.toml, whose [[models]] entries
    can carry a plaintext api_key for a custom endpoint, and every
    conversation is stored in the SQLite database
    ~/.local/share/elia/elia.sqlite. Both folders were outside
    every existing target. The themes/ folder under the data
    directory holds user theme definitions, not records, so it
    stays out of scope. No local install existed on the measured
    machines, so the fixture layout is source-based.
    """
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if not path.is_file():
                continue
            if path.suffix in {".toml", ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml"}:
                yield path
    if data_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal|-shm)?$")
        for path in sorted(data_dir.iterdir()):
            if not path.is_file():
                continue
            if db_name.search(path.name) or path.suffix in {
                ".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml",
            }:
                yield path



def iter_chatgptcli_targets(cli_dir: Path):
    """Yield files to scan under ~/.chatgpt-cli (chatgpt-cli).

    kardolus/chatgpt-cli keeps all of its per-user state in one
    folder, ~/.chatgpt-cli (its own internal/utils.go constants
    DefaultConfigDir / DefaultDataDir / DefaultCacheDir, verified
    2026-12-08; OPENAI_CONFIG_HOME can override the root): the
    configuration config.yaml, whose api_key field holds the
    provider key in plaintext (config/config.go), the conversation
    history as one JSON file per thread under history/ (its own
    history/store.go), and the response cache as JSON files under
    cache/ (cache/store.go). The folder was outside every existing
    target. No local install existed on the measured machines, so
    the fixture layout is source-based.
    """
    if not cli_dir.is_dir():
        return
    text_suffixes = {".yaml", ".yml", ".json", ".jsonl", ".txt", ".md", ".log", ".toml"}
    for path in sorted(cli_dir.iterdir()):
        if path.is_file() and path.suffix in text_suffixes:
            yield path
    for sub in ("history", "cache"):
        sub_dir = cli_dir / sub
        if sub_dir.is_dir():
            for path in sorted(sub_dir.rglob("*")):
                if path.is_file() and path.suffix in text_suffixes:
                    yield path



def iter_mel_targets(config_dir: Path, data_dir: Path):
    """Yield files to scan under the Mel agentic terminal's folders.

    Mel keeps its settings in ~/.mel (settings.json plus the tab
    configs and tab settings stored under the same folder) and the
    rest of its per-user state under ~/.local/share/mel (the official
    Privacy documentation, openmel.dev/docs/settings/privacy,
    verified 2026-12-08): the sign-in token in the suffix-less
    auth_token file, the Drive objects (workflows, prompts,
    notebooks and environment sets) under drive/, and every saved
    conversation as JSON under accounts/<account>/conversations/.
    On Windows the pair is %APPDATA%\\mel\\config and
    %APPDATA%\\mel. Both Linux folders were outside every existing
    target. No local install existed on the measured machines, so
    the fixture layout is documentation-based.
    """
    text_suffixes = {".json", ".jsonl", ".txt", ".md", ".log", ".yaml", ".yml", ".toml"}
    if config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in text_suffixes:
                yield path
    if data_dir.is_dir():
        for path in sorted(data_dir.iterdir()):
            if path.is_file() and (path.name == "auth_token" or path.suffix in text_suffixes):
                yield path
        for sub in ("drive", "accounts"):
            sub_dir = data_dir / sub
            if sub_dir.is_dir():
                for path in sorted(sub_dir.rglob("*")):
                    if path.is_file() and path.suffix in text_suffixes:
                        yield path



def iter_chatblade_targets(cache_dir: Path, config_dir: Path | None):
    """Yield files to scan under Chatblade's cache and prompt folders.

    Chatblade (npiv/chatblade) stores every named session as one YAML
    file per session under its cache folder -- ~/.cache/chatblade
    when ~/.cache exists, otherwise the platform cache dir
    (~/Library/Caches/chatblade on macOS) -- via yaml.dump of the full
    message list (chatblade/storage.py get_cache_path /
    get_session_path / to_cache, verified 2026-12-08). Those session
    files are conversation records in exactly the same sense as the
    other agents' transcripts. Custom prompts (system messages loaded
    with -p) live as suffix-less files, or legacy <name>.yaml files,
    under ~/.config/chatblade (storage.py load_prompt_file and the
    README). Both folders were outside every existing target. No
    local install existed on the measured machines, so the fixture
    layout is source-based.
    """
    if cache_dir.is_dir():
        for path in sorted(cache_dir.iterdir()):
            if path.is_file() and path.suffix in {".yaml", ".yml"}:
                yield path
    if config_dir is not None and config_dir.is_dir():
        for path in sorted(config_dir.iterdir()):
            if path.is_file() and path.suffix in {"", ".yaml", ".yml", ".txt", ".md"}:
                yield path


def iter_mem0_targets(mem0_dir: Path):
    """Yield files to scan under ~/.mem0 (Mem0 memory layer).

    Mem0 keeps its local state in ~/.mem0 (MEM0_DIR overrides it), a
    directory none of the agent targets reach. Measured on a real
    install (2026-12-03, the Mem0 evaluation install): config.json
    sits at the top level, and the installed package's own default
    configuration (mem0/configs/base.py) points history_db_path at
    ~/.mem0/history.db -- a SQLite log of every memory ADD / UPDATE /
    DELETE holding the old and new memory text, which is
    session-derived content in exactly the same sense as the agent
    transcripts above. The default local vector store (Qdrant) lives
    under /tmp in this version, outside the home tree, so it stays
    out of scope.
    """
    if mem0_dir.is_dir():
        db_name = re.compile(r"\.(db|sqlite|sqlite3)(-wal)?$")
        for path in sorted(mem0_dir.iterdir()):
            if not path.is_file():
                continue
            # SQLite databases (incl. WAL) and top-level text records.
            if db_name.search(path.name) or path.suffix in {".jsonl", ".json", ".txt", ".md", ".log"}:
                yield path


def scan_file(
    path: Path,
    relative_path: str = "",
    baseline: set[tuple[str, str, str]] | None = None,
    recorded: set[tuple[str, str, str]] | None = None,
    netrc: bool = False,
    kafkactl: bool = False,
    dbeaver: bool = False,
) -> tuple[dict[str, dict], str | None]:
    try:
        size = path.stat().st_size
    except OSError:
        return {}, "read_error"
    if size > MAX_FILE_BYTES:
        print(f"warning: skipped oversized file ({size} bytes): {path}", file=sys.stderr)
        return {}, "oversized"
    try:
        data = path.read_bytes()
    except OSError as exc:
        print(f"warning: could not read {path}: {exc}", file=sys.stderr)
        return {}, "read_error"
    if dbeaver:
        if path.name == "data-sources.json":
            # Report only how many connections store their password
            # (save-password: true). Connection names, hosts and user
            # names are never shown; nothing is decrypted.
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return {}, None
            connections = parsed.get("connections") if isinstance(parsed, dict) else None
            if not isinstance(connections, dict):
                return {}, None
            count = sum(
                1
                for connection in connections.values()
                if isinstance(connection, dict) and connection.get("save-password") is True
            )
            if not count:
                return {}, None
            name = "dbeaver_save_password"
            fingerprint = (relative_path, name, hashlib.sha256(data).hexdigest())
            if recorded is not None:
                recorded.add(fingerprint)
            if baseline is not None and fingerprint in baseline:
                return {}, None
            return {name: {"count": count, "samples": []}}, None
        if not data:
            return {}, None
        name = "dbeaver_credential_store"
        fingerprint = (relative_path, name, hashlib.sha256(data).hexdigest())
        if recorded is not None:
            recorded.add(fingerprint)
        if baseline is not None and fingerprint in baseline:
            return {}, None
        return {name: {"count": 1, "samples": []}}, None
    return scan_bytes(data, relative_path, baseline, recorded, netrc, kafkactl), None


def run(
    home: Path,
    only: str | None,
    baseline: set[tuple[str, str, str]] | None = None,
    recorded: set[tuple[str, str, str]] | None = None,
) -> tuple[list[dict], int, dict[str, int]]:
    findings: list[dict] = []
    files_scanned = 0
    files_unscanned = {"oversized": 0, "read_error": 0}

    targets: list[Path] = []
    if only in (None, "codex"):
        codex_dir = home / ".codex"
        if codex_dir.is_dir():
            targets.extend(iter_codex_targets(codex_dir))
        else:
            print(f"note: {codex_dir} not found, skipped", file=sys.stderr)
    if only in (None, "claude"):
        claude_dir = home / ".claude"
        if claude_dir.is_dir():
            targets.extend(iter_claude_targets(claude_dir))
        else:
            print(f"note: {claude_dir} not found, skipped", file=sys.stderr)
        # The main config (~/.claude.json) lives in the home root,
        # outside ~/.claude; scan it as part of this target.
        targets.extend(iter_claude_main_config(home))
        # MCP logs live under ~/.cache, outside ~/.claude; scan them
        # as part of this target too.
        targets.extend(iter_claude_mcp_log_targets(home))
    if only in (None, "gemini"):
        gemini_dir = home / ".gemini"
        if gemini_dir.is_dir():
            targets.extend(iter_gemini_targets(gemini_dir))
        else:
            print(f"note: {gemini_dir} not found, skipped", file=sys.stderr)
    if only in (None, "antigravity"):
        antigravity_dir = home / ".gemini" / "antigravity-cli"
        if antigravity_dir.is_dir():
            targets.extend(iter_antigravity_targets(antigravity_dir))
        else:
            print(f"note: {antigravity_dir} not found, skipped", file=sys.stderr)
    if only in (None, "grok"):
        grok_dir = home / ".grok"
        if grok_dir.is_dir():
            targets.extend(iter_grok_targets(grok_dir))
        else:
            print(f"note: {grok_dir} not found, skipped", file=sys.stderr)
    if only in (None, "cursor"):
        cursor_dir = home / ".cursor"
        if cursor_dir.is_dir():
            targets.extend(iter_cursor_targets(cursor_dir))
        else:
            print(f"note: {cursor_dir} not found, skipped", file=sys.stderr)
        # The agent CLI keeps its plaintext login in ~/.config/cursor
        # (auth.json), outside ~/.cursor; scan it as part of this target.
        cursor_config_dir = home / ".config" / "cursor"
        if cursor_config_dir.is_dir():
            targets.extend(iter_cursor_config_targets(cursor_config_dir))
        # The desktop IDE keeps its composer / agent chat history in
        # the global state database under its own "Cursor" user-data
        # root, outside both stores above; scan it as part of this
        # target too.
        for cursor_app_dir in (
            home / ".config" / "Cursor" / "User" / "globalStorage",
            home / "Library" / "Application Support" / "Cursor" / "User" / "globalStorage",
            home / "AppData" / "Roaming" / "Cursor" / "User" / "globalStorage",
        ):
            if cursor_app_dir.is_dir():
                targets.extend(iter_cursor_app_targets(cursor_app_dir))
    if only in (None, "claude-mem"):
        mem_dir = home / ".claude-mem"
        if mem_dir.is_dir():
            targets.extend(iter_claude_mem_targets(mem_dir))
        else:
            print(f"note: {mem_dir} not found, skipped", file=sys.stderr)
    if only in (None, "aider"):
        aider_files = list(iter_aider_targets(home))
        if aider_files:
            targets.extend(aider_files)
        else:
            print("note: no ~/.aider* files found, skipped", file=sys.stderr)
    if only in (None, "wandb"):
        wandb_files = list(iter_wandb_targets(home))
        if wandb_files:
            targets.extend(wandb_files)
        else:
            print("note: ~/.netrc not found, skipped", file=sys.stderr)
    netrc_files = []
    if only in (None, "netrc"):
        netrc_files = list(iter_netrc_targets(home))
        if netrc_files:
            targets.extend(path for path in netrc_files if path not in targets)
        elif only == "netrc":
            print("note: ~/.netrc not found, skipped", file=sys.stderr)
    if only in (None, "supabase"):
        supabase_files = list(iter_supabase_targets(home))
        if supabase_files:
            targets.extend(supabase_files)
        else:
            print("note: ~/.supabase/access-token not found, skipped", file=sys.stderr)
    if only in (None, "netlify"):
        netlify_files = list(iter_netlify_targets(home))
        if netlify_files:
            targets.extend(netlify_files)
        else:
            print("note: netlify config.json not found, skipped", file=sys.stderr)
    if only in (None, "wrangler"):
        wrangler_files = list(iter_wrangler_targets(home))
        if wrangler_files:
            targets.extend(wrangler_files)
        else:
            print("note: wrangler default.toml not found, skipped", file=sys.stderr)
    if only in (None, "vercel"):
        vercel_files = list(iter_vercel_targets(home))
        if vercel_files:
            targets.extend(vercel_files)
        else:
            print("note: vercel auth.json not found, skipped", file=sys.stderr)
    if only in (None, "railway"):
        railway_files = list(iter_railway_targets(home))
        if railway_files:
            targets.extend(railway_files)
        else:
            print("note: railway config.json not found, skipped", file=sys.stderr)
    kafkactl_files = []
    if only in (None, "kafkactl"):
        kafkactl_files = list(iter_kafkactl_targets(home))
        targets.extend(kafkactl_files)
    if only in (None, "flyctl"):
        flyctl_files = list(iter_flyctl_targets(home))
        if flyctl_files:
            targets.extend(flyctl_files)
        else:
            print("note: flyctl config.yml not found, skipped", file=sys.stderr)
    if only in (None, "neon"):
        neon_files = list(iter_neon_targets(home))
        if neon_files:
            targets.extend(neon_files)
        else:
            print("note: neon credentials.json not found, skipped", file=sys.stderr)
    if only in (None, "hcloud"):
        hcloud_files = list(iter_hcloud_targets(home))
        if hcloud_files:
            targets.extend(hcloud_files)
        else:
            print("note: hcloud cli.toml not found, skipped", file=sys.stderr)
    if only in (None, "linode"):
        linode_files = list(iter_linode_targets(home))
        if linode_files:
            targets.extend(linode_files)
        else:
            print("note: linode-cli config not found, skipped", file=sys.stderr)
    if only in (None, "vultr"):
        vultr_files = list(iter_vultr_targets(home))
        if vultr_files:
            targets.extend(vultr_files)
        else:
            print("note: vultr-cli config not found, skipped", file=sys.stderr)
    if only in (None, "ionosctl"):
        ionosctl_files = list(iter_ionosctl_targets(home))
        if ionosctl_files:
            targets.extend(ionosctl_files)
        else:
            print("note: ionosctl config not found, skipped", file=sys.stderr)
    if only in (None, "stackit"):
        stackit_files = list(iter_stackit_targets(home))
        if stackit_files:
            targets.extend(stackit_files)
        else:
            print("note: stackit credentials not found, skipped", file=sys.stderr)
    if only in (None, "aliyun"):
        aliyun_files = list(iter_aliyun_targets(home))
        if aliyun_files:
            targets.extend(aliyun_files)
        else:
            print("note: aliyun config not found, skipped", file=sys.stderr)
    if only in (None, "yc"):
        yc_files = list(iter_yc_targets(home))
        if yc_files:
            targets.extend(yc_files)
        else:
            print("note: yc config not found, skipped", file=sys.stderr)
    if only in (None, "kubeconfig"):
        kubeconfig_files = list(iter_kubeconfig_targets(home))
        if kubeconfig_files:
            targets.extend(kubeconfig_files)
        else:
            print("note: kubeconfig not found, skipped", file=sys.stderr)
    if only in (None, "upctl"):
        upctl_files = list(iter_upctl_targets(home))
        if upctl_files:
            targets.extend(upctl_files)
        else:
            print("note: upctl config not found, skipped", file=sys.stderr)
    if only in (None, "exoscale"):
        exoscale_files = list(iter_exoscale_targets(home))
        if exoscale_files:
            targets.extend(exoscale_files)
        else:
            print("note: exoscale config not found, skipped", file=sys.stderr)
    if only in (None, "scaleway"):
        scaleway_files = list(iter_scaleway_targets(home))
        if scaleway_files:
            targets.extend(scaleway_files)
        else:
            print("note: scaleway config not found, skipped", file=sys.stderr)
    if only in (None, "tccli"):
        tccli_files = list(iter_tccli_targets(home))
        if tccli_files:
            targets.extend(tccli_files)
        else:
            print("note: tccli credentials not found, skipped", file=sys.stderr)
    if only in (None, "azure"):
        azure_files = list(iter_azure_targets(home))
        if azure_files:
            targets.extend(azure_files)
        else:
            print("note: azure token cache not found, skipped", file=sys.stderr)
    if only in (None, "gcloud"):
        gcloud_files = list(iter_gcloud_targets(home))
        if gcloud_files:
            targets.extend(gcloud_files)
        else:
            print("note: gcloud credentials not found, skipped", file=sys.stderr)
    if only in (None, "oci"):
        oci_files = list(iter_oci_targets(home))
        if oci_files:
            targets.extend(oci_files)
        else:
            print("note: oci credentials not found, skipped", file=sys.stderr)
    if only in (None, "vault"):
        vault_files = list(iter_vault_targets(home))
        if vault_files:
            targets.extend(vault_files)
        else:
            print("note: ~/.vault-token not found, skipped", file=sys.stderr)
    if only in (None, "openstack"):
        openstack_files = list(iter_openstack_targets(home))
        if openstack_files:
            targets.extend(openstack_files)
        else:
            print("note: openstack clouds.yaml not found, skipped", file=sys.stderr)
    if only in (None, "opennebula"):
        opennebula_files = list(iter_opennebula_targets(home))
        if opennebula_files:
            targets.extend(opennebula_files)
        else:
            print("note: OpenNebula one_auth file not found, skipped", file=sys.stderr)
    if only in (None, "npm"):
        npm_files = list(iter_npm_targets(home))
        if npm_files:
            targets.extend(npm_files)
        else:
            print("note: ~/.npmrc not found, skipped", file=sys.stderr)
    if only in (None, "pnpm"):
        pnpm_files = list(iter_pnpm_targets(home))
        if pnpm_files:
            targets.extend(pnpm_files)
        else:
            print("note: pnpm config not found, skipped", file=sys.stderr)
    if only in (None, "yarn"):
        yarn_files = list(iter_yarn_targets(home))
        if yarn_files:
            targets.extend(yarn_files)
        else:
            print("note: yarn config not found, skipped", file=sys.stderr)
    if only in (None, "hexpm"):
        hexpm_files = list(iter_hexpm_targets(home))
        if hexpm_files:
            targets.extend(hexpm_files)
        else:
            print("note: hexpm config not found, skipped", file=sys.stderr)
    if only in (None, "leiningen"):
        leiningen_files = list(iter_leiningen_targets(home))
        if leiningen_files:
            targets.extend(leiningen_files)
        else:
            print("note: leiningen config not found, skipped", file=sys.stderr)
    if only in (None, "lein-repl-history"):
        lein_repl_history_files = list(iter_lein_repl_history_targets(home))
        if lein_repl_history_files:
            targets.extend(lein_repl_history_files)
        else:
            print("note: lein repl history not found, skipped", file=sys.stderr)
    if only in (None, "scilab-history"):
        scilab_history_files = list(iter_scilab_history_targets(home))
        if scilab_history_files:
            targets.extend(scilab_history_files)
        else:
            print("note: scilab history not found, skipped", file=sys.stderr)
    if only in (None, "gremlin-history"):
        gremlin_history_files = list(iter_gremlin_history_targets(home))
        if gremlin_history_files:
            targets.extend(gremlin_history_files)
        else:
            print("note: gremlin history not found, skipped", file=sys.stderr)
    if only in (None, "gap-history"):
        gap_history_files = list(iter_gap_history_targets(home))
        if gap_history_files:
            targets.extend(gap_history_files)
        else:
            print("note: gap history not found, skipped", file=sys.stderr)
    if only in (None, "gp-history"):
        gp_history_files = list(iter_gp_history_targets(home))
        if gp_history_files:
            targets.extend(gp_history_files)
        else:
            print("note: gp history not found, skipped", file=sys.stderr)
    if only in (None, "crash-history"):
        crash_history_files = list(iter_crash_history_targets(home))
        if crash_history_files:
            targets.extend(crash_history_files)
        else:
            print("note: crash history not found, skipped", file=sys.stderr)
    if only in (None, "coursier"):
        coursier_files = list(iter_coursier_targets(home))
        if coursier_files:
            targets.extend(coursier_files)
        else:
            print("note: coursier config not found, skipped", file=sys.stderr)
    if only in (None, "pypirc"):
        pypirc_files = list(iter_pypirc_targets(home))
        if pypirc_files:
            targets.extend(pypirc_files)
        else:
            print("note: ~/.pypirc not found, skipped", file=sys.stderr)
    if only in (None, "rubygems"):
        rubygems_files = list(iter_rubygems_targets(home))
        if rubygems_files:
            targets.extend(rubygems_files)
        else:
            print("note: ~/.gem/credentials not found, skipped", file=sys.stderr)
    if only in (None, "nuget"):
        nuget_files = list(iter_nuget_targets(home))
        if nuget_files:
            targets.extend(nuget_files)
        else:
            print("note: NuGet.Config not found, skipped", file=sys.stderr)
    if only in (None, "cargo"):
        cargo_files = list(iter_cargo_targets(home))
        if cargo_files:
            targets.extend(cargo_files)
        else:
            print("note: cargo credentials not found, skipped", file=sys.stderr)
    if only in (None, "glab"):
        glab_files = list(iter_glab_targets(home))
        if glab_files:
            targets.extend(glab_files)
        else:
            print("note: glab config not found, skipped", file=sys.stderr)
    if only in (None, "stripe-cli"):
        stripe_cli_files = list(iter_stripe_cli_targets(home))
        if stripe_cli_files:
            targets.extend(stripe_cli_files)
        else:
            print("note: stripe-cli config not found, skipped", file=sys.stderr)
    if only in (None, "sentry-cli"):
        sentry_cli_files = list(iter_sentry_cli_targets(home))
        if sentry_cli_files:
            targets.extend(sentry_cli_files)
        else:
            print("note: sentry-cli config not found, skipped", file=sys.stderr)
    if only in (None, "composer"):
        composer_files = list(iter_composer_targets(home))
        if composer_files:
            targets.extend(composer_files)
        else:
            print("note: composer config not found, skipped", file=sys.stderr)
    if only in (None, "gh-cli"):
        gh_cli_files = list(iter_gh_cli_targets(home))
        if gh_cli_files:
            targets.extend(gh_cli_files)
        else:
            print("note: gh hosts.yml not found, skipped", file=sys.stderr)
    if only in (None, "hub-cli"):
        hub_cli_files = list(iter_hub_cli_targets(home))
        if hub_cli_files:
            targets.extend(hub_cli_files)
        else:
            print("note: hub config file not found, skipped", file=sys.stderr)
    if only in (None, "semgrep"):
        semgrep_files = list(iter_semgrep_targets(home))
        if semgrep_files:
            targets.extend(semgrep_files)
        else:
            print("note: semgrep credential files not found, skipped", file=sys.stderr)
    if only in (None, "snyk"):
        snyk_files = list(iter_snyk_targets(home))
        if snyk_files:
            targets.extend(snyk_files)
        else:
            print("note: snyk configstore file not found, skipped", file=sys.stderr)
    if only in (None, "circleci"):
        circleci_files = list(iter_circleci_targets(home))
        if circleci_files:
            targets.extend(circleci_files)
        else:
            print("note: circleci config file not found, skipped", file=sys.stderr)
    if only in (None, "expo"):
        expo_files = list(iter_expo_targets(home))
        if expo_files:
            targets.extend(expo_files)
        else:
            print("note: expo state file not found, skipped", file=sys.stderr)
    if only in (None, "aiven"):
        aiven_files = list(iter_aiven_targets(home))
        if aiven_files:
            targets.extend(aiven_files)
        else:
            print("note: aiven credentials file not found, skipped", file=sys.stderr)
    if only in (None, "balena"):
        balena_files = list(iter_balena_targets(home))
        if balena_files:
            targets.extend(balena_files)
        else:
            print("note: balena token file not found, skipped", file=sys.stderr)
    if only in (None, "confluent"):
        confluent_files = list(iter_confluent_targets(home))
        if confluent_files:
            targets.extend(confluent_files)
        else:
            print("note: confluent config file not found, skipped", file=sys.stderr)
    if only in (None, "twilio"):
        twilio_files = list(iter_twilio_targets(home))
        if twilio_files:
            targets.extend(twilio_files)
        else:
            print("note: twilio config file not found, skipped", file=sys.stderr)
    if only in (None, "okta"):
        okta_files = list(iter_okta_targets(home))
        if okta_files:
            targets.extend(okta_files)
        else:
            print("note: okta config file not found, skipped", file=sys.stderr)
    if only in (None, "salesforce"):
        salesforce_files = list(iter_salesforce_targets(home))
        if salesforce_files:
            targets.extend(salesforce_files)
        else:
            print("note: salesforce config file not found, skipped", file=sys.stderr)
    if only in (None, "civo"):
        civo_files = list(iter_civo_targets(home))
        if civo_files:
            targets.extend(civo_files)
        else:
            print("note: civo config file not found, skipped", file=sys.stderr)
    if only in (None, "contentful"):
        contentful_files = list(iter_contentful_targets(home))
        if contentful_files:
            targets.extend(contentful_files)
        else:
            print("note: contentful config file not found, skipped", file=sys.stderr)
    if only in (None, "dbt"):
        dbt_files = list(iter_dbt_targets(home))
        if dbt_files:
            targets.extend(dbt_files)
        else:
            print("note: dbt profiles file not found, skipped", file=sys.stderr)
    if only in (None, "appwrite"):
        appwrite_files = list(iter_appwrite_targets(home))
        if appwrite_files:
            targets.extend(appwrite_files)
        else:
            print("note: appwrite prefs file not found, skipped", file=sys.stderr)
    if only in (None, "convex"):
        convex_files = list(iter_convex_targets(home))
        if convex_files:
            targets.extend(convex_files)
        else:
            print("note: convex config file not found, skipped", file=sys.stderr)
    if only in (None, "datadog"):
        datadog_files = list(iter_datadog_targets(home))
        if datadog_files:
            targets.extend(datadog_files)
        else:
            print("note: datadog config file not found, skipped", file=sys.stderr)
    if only in (None, "tea"):
        tea_files = list(iter_tea_targets(home))
        if tea_files:
            targets.extend(tea_files)
        else:
            print("note: tea config file not found, skipped", file=sys.stderr)
    if only in (None, "buildkite"):
        buildkite_files = list(iter_buildkite_targets(home))
        if buildkite_files:
            targets.extend(buildkite_files)
        else:
            print("note: buildkite config file not found, skipped", file=sys.stderr)
    if only in (None, "travis-ci"):
        travis_files = list(iter_travis_targets(home))
        if travis_files:
            targets.extend(travis_files)
        else:
            print("note: travis-ci config file not found, skipped", file=sys.stderr)
    if only in (None, "concourse"):
        concourse_files = list(iter_concourse_targets(home))
        if concourse_files:
            targets.extend(concourse_files)
        else:
            print("note: concourse .flyrc file not found, skipped", file=sys.stderr)
    if only in (None, "rancher"):
        rancher_files = list(iter_rancher_targets(home))
        if rancher_files:
            targets.extend(rancher_files)
        else:
            print("note: rancher cli2.json file not found, skipped", file=sys.stderr)
    if only in (None, "render"):
        render_files = list(iter_render_targets(home))
        if render_files:
            targets.extend(render_files)
        else:
            print("note: render cli.yaml file not found, skipped", file=sys.stderr)
    if only in (None, "stellar"):
        stellar_files = list(iter_stellar_targets(home))
        if stellar_files:
            targets.extend(stellar_files)
        else:
            print("note: stellar identity files not found, skipped", file=sys.stderr)
    if only in (None, "sanity"):
        sanity_files = list(iter_sanity_targets(home))
        if sanity_files:
            targets.extend(sanity_files)
        else:
            print("note: sanity config file not found, skipped", file=sys.stderr)
    if only in (None, "fastly"):
        fastly_files = list(iter_fastly_targets(home))
        if fastly_files:
            targets.extend(fastly_files)
        else:
            print("note: fastly config file not found, skipped", file=sys.stderr)
    if only in (None, "jfrog"):
        jfrog_files = list(iter_jfrog_targets(home))
        if jfrog_files:
            targets.extend(jfrog_files)
        else:
            print("note: jfrog config file not found, skipped", file=sys.stderr)
    if only in (None, "wakatime"):
        wakatime_files = list(iter_wakatime_targets(home))
        if wakatime_files:
            targets.extend(wakatime_files)
        else:
            print("note: wakatime config file not found, skipped", file=sys.stderr)
    if only in (None, "ngrok"):
        ngrok_files = list(iter_ngrok_targets(home))
        if ngrok_files:
            targets.extend(ngrok_files)
        else:
            print("note: ngrok config not found, skipped", file=sys.stderr)
    if only in (None, "ipfs"):
        ipfs_files = list(iter_ipfs_targets(home))
        if ipfs_files:
            targets.extend(ipfs_files)
        else:
            print("note: ipfs config not found, skipped", file=sys.stderr)
    if only in (None, "grafanactl"):
        grafanactl_files = list(iter_grafanactl_targets(home))
        if grafanactl_files:
            targets.extend(grafanactl_files)
        else:
            print("note: grafanactl config not found, skipped", file=sys.stderr)
    if only in (None, "hut"):
        hut_files = list(iter_hut_targets(home))
        if hut_files:
            targets.extend(hut_files)
        else:
            print("note: hut config not found, skipped", file=sys.stderr)
    if only in (None, "ecctl"):
        ecctl_files = list(iter_ecctl_targets(home))
        if ecctl_files:
            targets.extend(ecctl_files)
        else:
            print("note: ecctl config not found, skipped", file=sys.stderr)
    if only in (None, "infracost"):
        infracost_files = list(iter_infracost_targets(home))
        if infracost_files:
            targets.extend(infracost_files)
        else:
            print("note: infracost credentials not found, skipped", file=sys.stderr)
    if only in (None, "lacework"):
        lacework_files = list(iter_lacework_targets(home))
        if lacework_files:
            targets.extend(lacework_files)
        else:
            print("note: lacework config not found, skipped", file=sys.stderr)
    if only in (None, "ovh"):
        ovh_files = list(iter_ovh_targets(home))
        if ovh_files:
            targets.extend(ovh_files)
        else:
            print("note: ovh config not found, skipped", file=sys.stderr)
    if only in (None, "temporal"):
        temporal_files = list(iter_temporal_targets(home))
        if temporal_files:
            targets.extend(temporal_files)
        else:
            print("note: temporal config not found, skipped", file=sys.stderr)
    if only in (None, "pinecone"):
        pinecone_files = list(iter_pinecone_targets(home))
        if pinecone_files:
            targets.extend(pinecone_files)
        else:
            print("note: pinecone config not found, skipped", file=sys.stderr)
    if only in (None, "ibmcloud"):
        ibmcloud_files = list(iter_ibmcloud_targets(home))
        if ibmcloud_files:
            targets.extend(ibmcloud_files)
        else:
            print("note: ibmcloud config not found, skipped", file=sys.stderr)
    if only in (None, "b2"):
        b2_files = list(iter_b2_targets(home))
        if b2_files:
            targets.extend(b2_files)
        else:
            print("note: b2 account info not found, skipped", file=sys.stderr)
    if only in (None, "transifex"):
        transifex_files = list(iter_transifex_targets(home))
        if transifex_files:
            targets.extend(transifex_files)
        else:
            print("note: transifex config not found, skipped", file=sys.stderr)
    if only in (None, "ivy-credentials"):
        ivy_files = list(iter_ivy_credentials_targets(home))
        if ivy_files:
            targets.extend(ivy_files)
        else:
            print("note: ivy credentials not found, skipped", file=sys.stderr)
    if only in (None, "sbt"):
        sbt_files = list(iter_sbt_targets(home))
        if sbt_files:
            targets.extend(sbt_files)
        else:
            print("note: sbt credentials not found, skipped", file=sys.stderr)
    if only in (None, "cloudfoundry"):
        cloudfoundry_files = list(iter_cloudfoundry_targets(home))
        if cloudfoundry_files:
            targets.extend(cloudfoundry_files)
        else:
            print("note: cloudfoundry config not found, skipped", file=sys.stderr)
    if only in (None, "pachyderm"):
        pachyderm_files = list(iter_pachyderm_targets(home))
        if pachyderm_files:
            targets.extend(pachyderm_files)
        else:
            print("note: pachyderm config not found, skipped", file=sys.stderr)
    if only in (None, "newrelic"):
        newrelic_files = list(iter_newrelic_targets(home))
        if newrelic_files:
            targets.extend(newrelic_files)
        else:
            print("note: newrelic config not found, skipped", file=sys.stderr)
    if only in (None, "gitlab-runner"):
        gitlab_runner_files = list(iter_gitlab_runner_targets(home))
        if gitlab_runner_files:
            targets.extend(gitlab_runner_files)
        else:
            print("note: gitlab-runner config not found, skipped", file=sys.stderr)
    if only in (None, "slack-cli"):
        slack_cli_files = list(iter_slack_cli_targets(home))
        if slack_cli_files:
            targets.extend(slack_cli_files)
        else:
            print("note: slack-cli credentials not found, skipped", file=sys.stderr)
    if only in (None, "ldcli"):
        ldcli_files = list(iter_ldcli_targets(home))
        if ldcli_files:
            targets.extend(ldcli_files)
        else:
            print("note: ldcli config not found, skipped", file=sys.stderr)
    if only in (None, "xata"):
        xata_files = list(iter_xata_targets(home))
        if xata_files:
            targets.extend(xata_files)
        else:
            print("note: xata credentials not found, skipped", file=sys.stderr)
    if only in (None, "hubspot"):
        hubspot_files = list(iter_hubspot_targets(home))
        if hubspot_files:
            targets.extend(hubspot_files)
        else:
            print("note: hubspot config not found, skipped", file=sys.stderr)
    if only in (None, "cassandra"):
        cassandra_files = list(iter_cassandra_targets(home))
        if cassandra_files:
            targets.extend(cassandra_files)
        else:
            print("note: cassandra cqlshrc not found, skipped", file=sys.stderr)
    if only in (None, "clickhouse"):
        clickhouse_files = list(iter_clickhouse_targets(home))
        if clickhouse_files:
            targets.extend(clickhouse_files)
        else:
            print("note: clickhouse config not found, skipped", file=sys.stderr)
    if only in (None, "sops"):
        sops_files = list(iter_sops_targets(home))
        if sops_files:
            targets.extend(sops_files)
        else:
            print("note: sops age keys not found, skipped", file=sys.stderr)
    if only in (None, "doppler"):
        doppler_files = list(iter_doppler_targets(home))
        if doppler_files:
            targets.extend(doppler_files)
        else:
            print("note: doppler config not found, skipped", file=sys.stderr)
    if only in (None, "pscale"):
        pscale_files = list(iter_pscale_targets(home))
        if pscale_files:
            targets.extend(pscale_files)
        else:
            print("note: pscale access-token not found, skipped", file=sys.stderr)
    if only in (None, "firebase"):
        firebase_files = list(iter_firebase_targets(home))
        if firebase_files:
            targets.extend(firebase_files)
        else:
            print("note: firebase-tools configstore not found, skipped", file=sys.stderr)
    if only in (None, "influxdb"):
        influxdb_files = list(iter_influxdb_targets(home))
        if influxdb_files:
            targets.extend(influxdb_files)
        else:
            print("note: influxdb configs not found, skipped", file=sys.stderr)
    if only in (None, "snowflake"):
        snowflake_files = list(iter_snowflake_targets(home))
        if snowflake_files:
            targets.extend(snowflake_files)
        else:
            print("note: snowflake configs not found, skipped", file=sys.stderr)
    if only in (None, "rclone"):
        rclone_files = list(iter_rclone_targets(home))
        if rclone_files:
            targets.extend(rclone_files)
        else:
            print("note: rclone config not found, skipped", file=sys.stderr)
    if only in (None, "docker"):
        docker_files = list(iter_docker_targets(home))
        if docker_files:
            targets.extend(docker_files)
        else:
            print("note: docker config not found, skipped", file=sys.stderr)
    if only in (None, "dockercfg"):
        dockercfg_files = list(iter_dockercfg_targets(home))
        if dockercfg_files:
            targets.extend(dockercfg_files)
        else:
            print("note: dockercfg file not found, skipped", file=sys.stderr)
    if only in (None, "bunfig"):
        bunfig_files = list(iter_bunfig_targets(home))
        if bunfig_files:
            targets.extend(bunfig_files)
        else:
            print("note: bunfig file not found, skipped", file=sys.stderr)
    if only in (None, "hasura"):
        hasura_files = list(iter_hasura_targets(home))
        if hasura_files:
            targets.extend(hasura_files)
        else:
            print("note: hasura file not found, skipped", file=sys.stderr)
    if only in (None, "okteto"):
        okteto_files = list(iter_okteto_targets(home))
        if okteto_files:
            targets.extend(okteto_files)
        else:
            print("note: okteto file not found, skipped", file=sys.stderr)
    if only in (None, "cbsh"):
        cbsh_files = list(iter_cbsh_targets(home))
        if cbsh_files:
            targets.extend(cbsh_files)
        else:
            print("note: cbsh file not found, skipped", file=sys.stderr)
    if only in (None, "podman"):
        podman_files = list(iter_podman_targets(home))
        if podman_files:
            targets.extend(podman_files)
        else:
            print("note: podman auth file not found, skipped", file=sys.stderr)
    if only in (None, "helm"):
        helm_files = list(iter_helm_targets(home))
        if helm_files:
            targets.extend(helm_files)
        else:
            print("note: helm registry config not found, skipped", file=sys.stderr)
    if only in (None, "argocd"):
        argocd_files = list(iter_argocd_targets(home))
        if argocd_files:
            targets.extend(argocd_files)
        else:
            print("note: argocd config not found, skipped", file=sys.stderr)
    if only in (None, "ansible"):
        ansible_files = list(iter_ansible_targets(home))
        if ansible_files:
            targets.extend(ansible_files)
        else:
            print("note: ansible files not found, skipped", file=sys.stderr)
    if only in (None, "pgservice"):
        pgservice_files = list(iter_pgservice_targets(home))
        if pgservice_files:
            targets.extend(pgservice_files)
        else:
            print("note: pgservice file not found, skipped", file=sys.stderr)
    if only in (None, "pgpass"):
        pgpass_files = list(iter_pgpass_targets(home))
        if pgpass_files:
            targets.extend(pgpass_files)
        else:
            print("note: pgpass file not found, skipped", file=sys.stderr)
    if only in (None, "subversion"):
        subversion_files = list(iter_subversion_targets(home))
        if subversion_files:
            targets.extend(subversion_files)
        else:
            print("note: subversion auth cache not found, skipped", file=sys.stderr)
    if only in (None, "wgetrc"):
        wgetrc_files = list(iter_wgetrc_targets(home))
        if wgetrc_files:
            targets.extend(wgetrc_files)
        else:
            print("note: wgetrc file not found, skipped", file=sys.stderr)
    if only in (None, "msmtp"):
        msmtp_files = list(iter_msmtp_targets(home))
        if msmtp_files:
            targets.extend(msmtp_files)
        else:
            print("note: msmtp config not found, skipped", file=sys.stderr)
    if only in (None, "fetchmail"):
        fetchmail_files = list(iter_fetchmail_targets(home))
        if fetchmail_files:
            targets.extend(fetchmail_files)
        else:
            print("note: fetchmail config not found, skipped", file=sys.stderr)
    if only in (None, "mailrc"):
        mailrc_files = list(iter_mailrc_targets(home))
        if mailrc_files:
            targets.extend(mailrc_files)
        else:
            print("note: mailrc config not found, skipped", file=sys.stderr)
    if only in (None, "clash"):
        clash_files = list(iter_clash_targets(home))
        if clash_files:
            targets.extend(clash_files)
        else:
            print("note: clash config not found, skipped", file=sys.stderr)
    if only in (None, "kodi"):
        kodi_files = list(iter_kodi_targets(home))
        if kodi_files:
            targets.extend(kodi_files)
        else:
            print("note: kodi passwords not found, skipped", file=sys.stderr)
    if only in (None, "conda"):
        conda_files = list(iter_conda_targets(home))
        if conda_files:
            targets.extend(conda_files)
        else:
            print("note: conda config not found, skipped", file=sys.stderr)
    if only in (None, "nix"):
        nix_files = list(iter_nix_targets(home))
        if nix_files:
            targets.extend(nix_files)
        else:
            print("note: nix config not found, skipped", file=sys.stderr)
    if only in (None, "pip"):
        pip_files = list(iter_pip_targets(home))
        if pip_files:
            targets.extend(pip_files)
        else:
            print("note: pip config not found, skipped", file=sys.stderr)
    if only in (None, "uv"):
        uv_files = list(iter_uv_targets(home))
        if uv_files:
            targets.extend(uv_files)
        else:
            print("note: uv credentials not found, skipped", file=sys.stderr)
    if only in (None, "dart-pub"):
        dart_pub_files = list(iter_dart_pub_targets(home))
        if dart_pub_files:
            targets.extend(dart_pub_files)
        else:
            print("note: dart pub credentials not found, skipped", file=sys.stderr)
    if only in (None, "cdsapi"):
        cdsapi_files = list(iter_cdsapi_targets(home))
        if cdsapi_files:
            targets.extend(cdsapi_files)
        else:
            print("note: cdsapi config not found, skipped", file=sys.stderr)
    if only in (None, "ecmwfapi"):
        ecmwfapi_files = list(iter_ecmwfapi_targets(home))
        if ecmwfapi_files:
            targets.extend(ecmwfapi_files)
        else:
            print("note: ecmwfapi config not found, skipped", file=sys.stderr)
    if only in (None, "twurl"):
        twurl_files = list(iter_twurl_targets(home))
        if twurl_files:
            targets.extend(twurl_files)
        else:
            print("note: twurl config not found, skipped", file=sys.stderr)
    if only in (None, "mycli"):
        mycli_files = list(iter_mycli_targets(home))
        if mycli_files:
            targets.extend(mycli_files)
        else:
            print("note: mycli config not found, skipped", file=sys.stderr)
    if only in (None, "pgcli"):
        pgcli_files = list(iter_pgcli_targets(home))
        if pgcli_files:
            targets.extend(pgcli_files)
        else:
            print("note: pgcli config not found, skipped", file=sys.stderr)
    if only in (None, "harlequin"):
        harlequin_files = list(iter_harlequin_targets(home))
        if harlequin_files:
            targets.extend(harlequin_files)
        else:
            print("note: harlequin config not found, skipped", file=sys.stderr)
    if only in (None, "sq"):
        sq_files = list(iter_sq_targets(home))
        if sq_files:
            targets.extend(sq_files)
        else:
            print("note: sq config not found, skipped", file=sys.stderr)
    if only in (None, "usql"):
        usql_files = list(iter_usql_targets(home))
        if usql_files:
            targets.extend(usql_files)
        else:
            print("note: usql config not found, skipped", file=sys.stderr)
    if only in (None, "senpai"):
        senpai_files = list(iter_senpai_targets(home))
        if senpai_files:
            targets.extend(senpai_files)
        else:
            print("note: senpai config not found, skipped", file=sys.stderr)
    if only in (None, "sylpheed"):
        sylpheed_files = list(iter_sylpheed_targets(home))
        if sylpheed_files:
            targets.extend(sylpheed_files)
        else:
            print("note: sylpheed config not found, skipped", file=sys.stderr)
    if only in (None, "slrn"):
        slrn_files = list(iter_slrn_targets(home))
        if slrn_files:
            targets.extend(slrn_files)
        else:
            print("note: slrn config not found, skipped", file=sys.stderr)
    if only in (None, "bip"):
        bip_files = list(iter_bip_targets(home))
        if bip_files:
            targets.extend(bip_files)
        else:
            print("note: bip config not found, skipped", file=sys.stderr)
    if only in (None, "pan"):
        pan_files = list(iter_pan_targets(home))
        if pan_files:
            targets.extend(pan_files)
        else:
            print("note: pan config not found, skipped", file=sys.stderr)
    if only in (None, "tin"):
        tin_files = list(iter_tin_targets(home))
        if tin_files:
            targets.extend(tin_files)
        else:
            print("note: tin config not found, skipped", file=sys.stderr)
    if only in (None, "meli"):
        meli_files = list(iter_meli_targets(home))
        if meli_files:
            targets.extend(meli_files)
        else:
            print("note: meli config not found, skipped", file=sys.stderr)
    if only in (None, "yt-dlp"):
        ytdlp_files = list(iter_ytdlp_targets(home))
        if ytdlp_files:
            targets.extend(ytdlp_files)
        else:
            print("note: yt-dlp config not found, skipped", file=sys.stderr)
    if only in (None, "cmus"):
        cmus_files = list(iter_cmus_targets(home))
        if cmus_files:
            targets.extend(cmus_files)
        else:
            print("note: cmus config not found, skipped", file=sys.stderr)
    if only in (None, "httpie"):
        httpie_files = list(iter_httpie_targets(home))
        if httpie_files:
            targets.extend(httpie_files)
        else:
            print("note: HTTPie sessions not found, skipped", file=sys.stderr)
    if only in (None, "xh"):
        xh_files = list(iter_xh_targets(home))
        if xh_files:
            targets.extend(xh_files)
        else:
            print("note: xh sessions not found, skipped", file=sys.stderr)
    if only in (None, "cloudflared"):
        cloudflared_files = list(iter_cloudflared_targets(home))
        if cloudflared_files:
            targets.extend(cloudflared_files)
        else:
            print("note: cloudflared credentials not found, skipped", file=sys.stderr)
    if only in (None, "remmina"):
        remmina_files = list(iter_remmina_targets(home))
        if remmina_files:
            targets.extend(remmina_files)
        else:
            print("note: remmina connections not found, skipped", file=sys.stderr)
    dbeaver_files = []
    if only in (None, "dbeaver"):
        dbeaver_files = list(iter_dbeaver_targets(home))
        if dbeaver_files:
            targets.extend(dbeaver_files)
        else:
            print("note: DBeaver credential stores not found, skipped", file=sys.stderr)
    if only in (None, "sentinelhub"):
        sentinelhub_files = list(iter_sentinelhub_targets(home))
        if sentinelhub_files:
            targets.extend(sentinelhub_files)
        else:
            print("note: sentinelhub config not found, skipped", file=sys.stderr)
    if only in (None, "mpd"):
        mpd_files = list(iter_mpd_targets(home))
        if mpd_files:
            targets.extend(mpd_files)
        else:
            print("note: mpd config not found, skipped", file=sys.stderr)
    if only in (None, "ncmpc"):
        ncmpc_files = list(iter_ncmpc_targets(home))
        if ncmpc_files:
            targets.extend(ncmpc_files)
        else:
            print("note: ncmpc config not found, skipped", file=sys.stderr)
    if only in (None, "ncmpcpp"):
        ncmpcpp_files = list(iter_ncmpcpp_targets(home))
        if ncmpcpp_files:
            targets.extend(ncmpcpp_files)
        else:
            print("note: ncmpcpp config not found, skipped", file=sys.stderr)
    if only in (None, "pianobar"):
        pianobar_files = list(iter_pianobar_targets(home))
        if pianobar_files:
            targets.extend(pianobar_files)
        else:
            print("note: pianobar config not found, skipped", file=sys.stderr)
    if only in (None, "vdirsyncer"):
        vdirsyncer_files = list(iter_vdirsyncer_targets(home))
        if vdirsyncer_files:
            targets.extend(vdirsyncer_files)
        else:
            print("note: vdirsyncer config not found, skipped", file=sys.stderr)
    if only in (None, "curlrc"):
        curlrc_files = list(iter_curlrc_targets(home))
        if curlrc_files:
            targets.extend(curlrc_files)
        else:
            print("note: curlrc config not found, skipped", file=sys.stderr)
    if only in (None, "taskwarrior"):
        taskwarrior_files = list(iter_taskwarrior_targets(home))
        if taskwarrior_files:
            targets.extend(taskwarrior_files)
        else:
            print("note: taskwarrior config not found, skipped", file=sys.stderr)
    if only in (None, "poezio"):
        poezio_files = list(iter_poezio_targets(home))
        if poezio_files:
            targets.extend(poezio_files)
        else:
            print("note: poezio config not found, skipped", file=sys.stderr)
    if only in (None, "fdm"):
        fdm_files = list(iter_fdm_targets(home))
        if fdm_files:
            targets.extend(fdm_files)
        else:
            print("note: fdm config not found, skipped", file=sys.stderr)
    if only in (None, "sublime-music"):
        sublime_music_files = list(iter_sublime_music_targets(home))
        if sublime_music_files:
            targets.extend(sublime_music_files)
        else:
            print("note: sublime-music config not found, skipped", file=sys.stderr)
    if only in (None, "mopidy"):
        mopidy_files = list(iter_mopidy_targets(home))
        if mopidy_files:
            targets.extend(mopidy_files)
        else:
            print("note: mopidy config not found, skipped", file=sys.stderr)
    if only in (None, "mongosh"):
        mongosh_files = list(iter_mongosh_targets(home))
        if mongosh_files:
            targets.extend(mongosh_files)
        else:
            print("note: mongosh history not found, skipped", file=sys.stderr)
    if only in (None, "dbshell-history"):
        dbshell_history_files = list(iter_dbshell_history_targets(home))
        if dbshell_history_files:
            targets.extend(dbshell_history_files)
        else:
            print("note: dbshell history not found, skipped", file=sys.stderr)
    if only in (None, "flink-sql-history"):
        flink_sql_history_files = list(iter_flink_sql_history_targets(home))
        if flink_sql_history_files:
            targets.extend(flink_sql_history_files)
        else:
            print("note: flink sql history not found, skipped", file=sys.stderr)
    if only in (None, "impala-history"):
        impala_history_files = list(iter_impala_history_targets(home))
        if impala_history_files:
            targets.extend(impala_history_files)
        else:
            print("note: impala history not found, skipped", file=sys.stderr)
    if only in (None, "jboss-cli-history"):
        jboss_cli_history_files = list(iter_jboss_cli_history_targets(home))
        if jboss_cli_history_files:
            targets.extend(jboss_cli_history_files)
        else:
            print("note: jboss cli history not found, skipped", file=sys.stderr)
    if only in (None, "ksh-history"):
        ksh_history_files = list(iter_ksh_history_targets(home))
        if ksh_history_files:
            targets.extend(ksh_history_files)
        else:
            print("note: ksh history not found, skipped", file=sys.stderr)
    if only in (None, "cbq-history"):
        cbq_history_files = list(iter_cbq_history_targets(home))
        if cbq_history_files:
            targets.extend(cbq_history_files)
        else:
            print("note: cbq history not found, skipped", file=sys.stderr)
    if only in (None, "rabbitmqadmin"):
        rabbitmqadmin_files = list(iter_rabbitmqadmin_targets(home))
        if rabbitmqadmin_files:
            targets.extend(rabbitmqadmin_files)
        else:
            print("note: rabbitmqadmin config not found, skipped", file=sys.stderr)
    if only in (None, "python-history"):
        python_history_files = list(iter_python_history_targets(home))
        if python_history_files:
            targets.extend(python_history_files)
        else:
            print("note: python history not found, skipped", file=sys.stderr)
    if only in (None, "bpython-history"):
        bpython_history_files = list(iter_bpython_history_targets(home))
        if bpython_history_files:
            targets.extend(bpython_history_files)
        else:
            print("note: bpython history not found, skipped", file=sys.stderr)
    if only in (None, "ptpython-history"):
        ptpython_history_files = list(iter_ptpython_history_targets(home))
        if ptpython_history_files:
            targets.extend(ptpython_history_files)
        else:
            print("note: ptpython history not found, skipped", file=sys.stderr)
    if only in (None, "node-history"):
        node_history_files = list(iter_node_history_targets(home))
        if node_history_files:
            targets.extend(node_history_files)
        else:
            print("note: node repl history not found, skipped", file=sys.stderr)
    if only in (None, "bun-repl-history"):
        bun_repl_history_files = list(iter_bun_repl_history_targets(home))
        if bun_repl_history_files:
            targets.extend(bun_repl_history_files)
        else:
            print("note: bun repl history not found, skipped", file=sys.stderr)
    if only in (None, "deno-repl-history"):
        deno_repl_history_files = list(iter_deno_repl_history_targets(home))
        if deno_repl_history_files:
            targets.extend(deno_repl_history_files)
        else:
            print("note: deno repl history not found, skipped", file=sys.stderr)
    if only in (None, "irb-history"):
        irb_history_files = list(iter_irb_history_targets(home))
        if irb_history_files:
            targets.extend(irb_history_files)
        else:
            print("note: irb history not found, skipped", file=sys.stderr)
    if only in (None, "julia-history"):
        julia_history_files = list(iter_julia_history_targets(home))
        if julia_history_files:
            targets.extend(julia_history_files)
        else:
            print("note: julia repl history not found, skipped", file=sys.stderr)
    if only in (None, "r-history"):
        r_history_files = list(iter_r_history_targets(home))
        if r_history_files:
            targets.extend(r_history_files)
        else:
            print("note: r history not found, skipped", file=sys.stderr)
    if only in (None, "pry-history"):
        pry_history_files = list(iter_pry_history_targets(home))
        if pry_history_files:
            targets.extend(pry_history_files)
        else:
            print("note: pry history not found, skipped", file=sys.stderr)
    if only in (None, "yacas-history"):
        yacas_history_files = list(iter_yacas_history_targets(home))
        if yacas_history_files:
            targets.extend(yacas_history_files)
        else:
            print("note: yacas history not found, skipped", file=sys.stderr)
    if only in (None, "qalc-history"):
        qalc_history_files = list(iter_qalc_history_targets(home))
        if qalc_history_files:
            targets.extend(qalc_history_files)
        else:
            print("note: qalc history not found, skipped", file=sys.stderr)
    if only in (None, "csi-history"):
        csi_history_files = list(iter_csi_history_targets(home))
        if csi_history_files:
            targets.extend(csi_history_files)
        else:
            print("note: csi history not found, skipped", file=sys.stderr)
    if only in (None, "gosh-history"):
        gosh_history_files = list(iter_gosh_history_targets(home))
        if gosh_history_files:
            targets.extend(gosh_history_files)
        else:
            print("note: gosh history not found, skipped", file=sys.stderr)
    if only in (None, "hy-history"):
        hy_history_files = list(iter_hy_history_targets(home))
        if hy_history_files:
            targets.extend(hy_history_files)
        else:
            print("note: hy history not found, skipped", file=sys.stderr)
    if only in (None, "macaulay2-history"):
        macaulay2_history_files = list(iter_macaulay2_history_targets(home))
        if macaulay2_history_files:
            targets.extend(macaulay2_history_files)
        else:
            print("note: macaulay2 history not found, skipped", file=sys.stderr)
    if only in (None, "ksql-history"):
        ksql_history_files = list(iter_ksql_history_targets(home))
        if ksql_history_files:
            targets.extend(ksql_history_files)
        else:
            print("note: ksql history not found, skipped", file=sys.stderr)
    if only in (None, "pig-history"):
        pig_history_files = list(iter_pig_history_targets(home))
        if pig_history_files:
            targets.extend(pig_history_files)
        else:
            print("note: pig history not found, skipped", file=sys.stderr)
    if only in (None, "singular-history"):
        singular_history_files = list(iter_singular_history_targets(home))
        if singular_history_files:
            targets.extend(singular_history_files)
        else:
            print("note: singular history not found, skipped", file=sys.stderr)
    if only in (None, "numbat-history"):
        numbat_history_files = list(iter_numbat_history_targets(home))
        if numbat_history_files:
            targets.extend(numbat_history_files)
        else:
            print("note: numbat history not found, skipped", file=sys.stderr)
    if only in (None, "idris-history"):
        idris_history_files = list(iter_idris_history_targets(home))
        if idris_history_files:
            targets.extend(idris_history_files)
        else:
            print("note: idris history not found, skipped", file=sys.stderr)
    if only in (None, "gore-history"):
        gore_history_files = list(iter_gore_history_targets(home))
        if gore_history_files:
            targets.extend(gore_history_files)
        else:
            print("note: gore history not found, skipped", file=sys.stderr)
    if only in (None, "gambit-history"):
        gambit_history_files = list(iter_gambit_history_targets(home))
        if gambit_history_files:
            targets.extend(gambit_history_files)
        else:
            print("note: gambit history not found, skipped", file=sys.stderr)
    if only in (None, "hilbish-history"):
        hilbish_history_files = list(iter_hilbish_history_targets(home))
        if hilbish_history_files:
            targets.extend(hilbish_history_files)
        else:
            print("note: hilbish history not found, skipped", file=sys.stderr)
    if only in (None, "osh-history"):
        osh_history_files = list(iter_osh_history_targets(home))
        if osh_history_files:
            targets.extend(osh_history_files)
        else:
            print("note: osh history not found, skipped", file=sys.stderr)
    if only in (None, "ion-history"):
        ion_history_files = list(iter_ion_history_targets(home))
        if ion_history_files:
            targets.extend(ion_history_files)
        else:
            print("note: ion history not found, skipped", file=sys.stderr)
    if only in (None, "basex-history"):
        basex_history_files = list(iter_basex_history_targets(home))
        if basex_history_files:
            targets.extend(basex_history_files)
        else:
            print("note: basex history not found, skipped", file=sys.stderr)
    if only in (None, "rakudo-history"):
        rakudo_history_files = list(iter_rakudo_history_targets(home))
        if rakudo_history_files:
            targets.extend(rakudo_history_files)
        else:
            print("note: rakudo history not found, skipped", file=sys.stderr)
    if only in (None, "vcli-history"):
        vcli_history_files = list(iter_vcli_history_targets(home))
        if vcli_history_files:
            targets.extend(vcli_history_files)
        else:
            print("note: vcli history not found, skipped", file=sys.stderr)
    if only in (None, "babashka-history"):
        babashka_history_files = list(iter_babashka_history_targets(home))
        if babashka_history_files:
            targets.extend(babashka_history_files)
        else:
            print("note: babashka history not found, skipped", file=sys.stderr)
    if only in (None, "lftp-history"):
        lftp_history_files = list(iter_lftp_history_targets(home))
        if lftp_history_files:
            targets.extend(lftp_history_files)
        else:
            print("note: lftp history not found, skipped", file=sys.stderr)
    if only in (None, "sqsh-history"):
        sqsh_history_files = list(iter_sqsh_history_targets(home))
        if sqsh_history_files:
            targets.extend(sqsh_history_files)
        else:
            print("note: sqsh history not found, skipped", file=sys.stderr)
    if only in (None, "aws-shell-history"):
        aws_shell_history_files = list(iter_aws_shell_history_targets(home))
        if aws_shell_history_files:
            targets.extend(aws_shell_history_files)
        else:
            print("note: aws-shell history not found, skipped", file=sys.stderr)
    if only in (None, "osquery-history"):
        osquery_history_files = list(iter_osquery_history_targets(home))
        if osquery_history_files:
            targets.extend(osquery_history_files)
        else:
            print("note: osquery history not found, skipped", file=sys.stderr)
    if only in (None, "bendsql-history"):
        bendsql_history_files = list(iter_bendsql_history_targets(home))
        if bendsql_history_files:
            targets.extend(bendsql_history_files)
        else:
            print("note: bendsql history not found, skipped", file=sys.stderr)
    if only in (None, "orientdb-history"):
        orientdb_history_files = list(iter_orientdb_history_targets(home))
        if orientdb_history_files:
            targets.extend(orientdb_history_files)
        else:
            print("note: orientdb history not found, skipped", file=sys.stderr)
    if only in (None, "isql-history"):
        isql_history_files = list(iter_isql_history_targets(home))
        if isql_history_files:
            targets.extend(isql_history_files)
        else:
            print("note: isql history not found, skipped", file=sys.stderr)
    if only in (None, "taos-history"):
        taos_history_files = list(iter_taos_history_targets(home))
        if taos_history_files:
            targets.extend(taos_history_files)
        else:
            print("note: taos history not found, skipped", file=sys.stderr)
    if only in (None, "kuzu-history"):
        kuzu_history_files = list(iter_kuzu_history_targets(home))
        if kuzu_history_files:
            targets.extend(kuzu_history_files)
        else:
            print("note: kuzu history not found, skipped", file=sys.stderr)
    if only in (None, "athenacli-history"):
        athenacli_history_files = list(iter_athenacli_history_targets(home))
        if athenacli_history_files:
            targets.extend(athenacli_history_files)
        else:
            print("note: athenacli history not found, skipped", file=sys.stderr)
    if only in (None, "litecli-history"):
        litecli_history_files = list(iter_litecli_history_targets(home))
        if litecli_history_files:
            targets.extend(litecli_history_files)
        else:
            print("note: litecli history not found, skipped", file=sys.stderr)
    if only in (None, "sqlite-history"):
        sqlite_history_files = list(iter_sqlite_history_targets(home))
        if sqlite_history_files:
            targets.extend(sqlite_history_files)
        else:
            print("note: sqlite history not found, skipped", file=sys.stderr)
    if only in (None, "fish-history"):
        fish_history_files = list(iter_fish_history_targets(home))
        if fish_history_files:
            targets.extend(fish_history_files)
        else:
            print("note: fish history not found, skipped", file=sys.stderr)
    if only in (None, "nushell-history"):
        nushell_history_files = list(iter_nushell_history_targets(home))
        if nushell_history_files:
            targets.extend(nushell_history_files)
        else:
            print("note: nushell history not found, skipped", file=sys.stderr)
    if only in (None, "elvish-history"):
        elvish_history_files = list(iter_elvish_history_targets(home))
        if elvish_history_files:
            targets.extend(elvish_history_files)
        else:
            print("note: elvish history not found, skipped", file=sys.stderr)
    if only in (None, "tcsh-history"):
        tcsh_history_files = list(iter_tcsh_history_targets(home))
        if tcsh_history_files:
            targets.extend(tcsh_history_files)
        else:
            print("note: tcsh history not found, skipped", file=sys.stderr)
    if only in (None, "bash-history"):
        bash_history_files = list(iter_bash_history_targets(home))
        if bash_history_files:
            targets.extend(bash_history_files)
        else:
            print("note: bash history not found, skipped", file=sys.stderr)
    if only in (None, "zsh-history"):
        zsh_history_files = list(iter_zsh_history_targets(home))
        if zsh_history_files:
            targets.extend(zsh_history_files)
        else:
            print("note: zsh history not found, skipped", file=sys.stderr)
    if only in (None, "xonsh-history"):
        xonsh_history_files = list(iter_xonsh_history_targets(home))
        if xonsh_history_files:
            targets.extend(xonsh_history_files)
        else:
            print("note: xonsh history not found, skipped", file=sys.stderr)
    if only in (None, "powershell-history"):
        powershell_history_files = list(iter_powershell_history_targets(home))
        if powershell_history_files:
            targets.extend(powershell_history_files)
        else:
            print("note: powershell history not found, skipped", file=sys.stderr)
    if only in (None, "ipython-history"):
        ipython_history_files = list(iter_ipython_history_targets(home))
        if ipython_history_files:
            targets.extend(ipython_history_files)
        else:
            print("note: ipython history not found, skipped", file=sys.stderr)
    if only in (None, "gdb-history"):
        gdb_history_files = list(iter_gdb_history_targets(home))
        if gdb_history_files:
            targets.extend(gdb_history_files)
        else:
            print("note: gdb history not found, skipped", file=sys.stderr)
    if only in (None, "lldb-history"):
        lldb_history_files = list(iter_lldb_history_targets(home))
        if lldb_history_files:
            targets.extend(lldb_history_files)
        else:
            print("note: lldb history not found, skipped", file=sys.stderr)
    if only in (None, "ammonite-history"):
        ammonite_history_files = list(iter_ammonite_history_targets(home))
        if ammonite_history_files:
            targets.extend(ammonite_history_files)
        else:
            print("note: ammonite history not found, skipped", file=sys.stderr)
    if only in (None, "psysh-history"):
        psysh_history_files = list(iter_psysh_history_targets(home))
        if psysh_history_files:
            targets.extend(psysh_history_files)
        else:
            print("note: psysh history not found, skipped", file=sys.stderr)
    if only in (None, "atuin-history"):
        atuin_history_files = list(iter_atuin_history_targets(home))
        if atuin_history_files:
            targets.extend(atuin_history_files)
        else:
            print("note: atuin history not found, skipped", file=sys.stderr)
    if only in (None, "mcfly-history"):
        mcfly_history_files = list(iter_mcfly_history_targets(home))
        if mcfly_history_files:
            targets.extend(mcfly_history_files)
        else:
            print("note: mcfly history not found, skipped", file=sys.stderr)
    if only in (None, "swipl-history"):
        swipl_history_files = list(iter_swipl_history_targets(home))
        if swipl_history_files:
            targets.extend(swipl_history_files)
        else:
            print("note: swipl history not found, skipped", file=sys.stderr)
    if only in (None, "erlang-history"):
        erlang_history_files = list(iter_erlang_history_targets(home))
        if erlang_history_files:
            targets.extend(erlang_history_files)
        else:
            print("note: erlang history not found, skipped", file=sys.stderr)
    if only in (None, "racket-history"):
        racket_history_files = list(iter_racket_history_targets(home))
        if racket_history_files:
            targets.extend(racket_history_files)
        else:
            print("note: racket history not found, skipped", file=sys.stderr)
    if only in (None, "chez-history"):
        chez_history_files = list(iter_chez_history_targets(home))
        if chez_history_files:
            targets.extend(chez_history_files)
        else:
            print("note: chez history not found, skipped", file=sys.stderr)
    if only in (None, "octave-history"):
        octave_history_files = list(iter_octave_history_targets(home))
        if octave_history_files:
            targets.extend(octave_history_files)
        else:
            print("note: octave history not found, skipped", file=sys.stderr)
    if only in (None, "ghci-history"):
        ghci_history_files = list(iter_ghci_history_targets(home))
        if ghci_history_files:
            targets.extend(ghci_history_files)
        else:
            print("note: GHCi history not found, skipped", file=sys.stderr)
    if only in (None, "groovysh-history"):
        groovysh_history_files = list(iter_groovysh_history_targets(home))
        if groovysh_history_files:
            targets.extend(groovysh_history_files)
        else:
            print("note: groovysh history not found, skipped", file=sys.stderr)
    if only in (None, "php-history"):
        php_history_files = list(iter_php_history_targets(home))
        if php_history_files:
            targets.extend(php_history_files)
        else:
            print("note: php history not found, skipped", file=sys.stderr)
    if only in (None, "psql"):
        psql_files = list(iter_psql_targets(home))
        if psql_files:
            targets.extend(psql_files)
        else:
            print("note: psql history not found, skipped", file=sys.stderr)
    if only in (None, "redis-cli"):
        rediscli_files = list(iter_rediscli_targets(home))
        if rediscli_files:
            targets.extend(rediscli_files)
        else:
            print("note: redis-cli history not found, skipped", file=sys.stderr)
    if only in (None, "iredis-history"):
        iredis_history_files = list(iter_iredis_history_targets(home))
        if iredis_history_files:
            targets.extend(iredis_history_files)
        else:
            print("note: iredis history not found, skipped", file=sys.stderr)
    if only in (None, "valkey-history"):
        valkey_history_files = list(iter_valkey_history_targets(home))
        if valkey_history_files:
            targets.extend(valkey_history_files)
        else:
            print("note: valkey history not found, skipped", file=sys.stderr)
    if only in (None, "henplus-history"):
        henplus_history_files = list(iter_henplus_history_targets(home))
        if henplus_history_files:
            targets.extend(henplus_history_files)
        else:
            print("note: henplus history not found, skipped", file=sys.stderr)
    if only in (None, "sybase-isql-history"):
        sybase_isql_history_files = list(iter_sybase_isql_history_targets(home))
        if sybase_isql_history_files:
            targets.extend(sybase_isql_history_files)
        else:
            print("note: sybase isql history not found, skipped", file=sys.stderr)
    if only in (None, "tclsh-history"):
        tclsh_history_files = list(iter_tclsh_history_targets(home))
        if tclsh_history_files:
            targets.extend(tclsh_history_files)
        else:
            print("note: tclsh history not found, skipped", file=sys.stderr)
    if only in (None, "xmaxima-history"):
        xmaxima_history_files = list(iter_xmaxima_history_targets(home))
        if xmaxima_history_files:
            targets.extend(xmaxima_history_files)
        else:
            print("note: xmaxima history not found, skipped", file=sys.stderr)
    if only in (None, "gnuplot-history"):
        gnuplot_history_files = list(iter_gnuplot_history_targets(home))
        if gnuplot_history_files:
            targets.extend(gnuplot_history_files)
        else:
            print("note: gnuplot history not found, skipped", file=sys.stderr)
    if only in (None, "arangosh-history"):
        arangosh_history_files = list(iter_arangosh_history_targets(home))
        if arangosh_history_files:
            targets.extend(arangosh_history_files)
        else:
            print("note: arangosh history not found, skipped", file=sys.stderr)
    if only in (None, "code-server"):
        code_server_files = list(iter_code_server_targets(home))
        if code_server_files:
            targets.extend(code_server_files)
        else:
            print("note: code-server config not found, skipped", file=sys.stderr)
    if only in (None, "bazaar"):
        bazaar_files = list(iter_bazaar_targets(home))
        if bazaar_files:
            targets.extend(bazaar_files)
        else:
            print("note: bazaar authentication file not found, skipped", file=sys.stderr)
    if only in (None, "cvs"):
        cvs_files = list(iter_cvs_targets(home))
        if cvs_files:
            targets.extend(cvs_files)
        else:
            print("note: cvs password file not found, skipped", file=sys.stderr)
    if only in (None, "flexget"):
        flexget_files = list(iter_flexget_targets(home))
        if flexget_files:
            targets.extend(flexget_files)
        else:
            print("note: flexget config not found, skipped", file=sys.stderr)
    if only in (None, "duckdb"):
        duckdb_files = list(iter_duckdb_targets(home))
        if duckdb_files:
            targets.extend(duckdb_files)
        else:
            print("note: duckdb history not found, skipped", file=sys.stderr)
    if only in (None, "mysql-history"):
        mysql_history_files = list(iter_mysql_history_targets(home))
        if mysql_history_files:
            targets.extend(mysql_history_files)
        else:
            print("note: mysql history not found, skipped", file=sys.stderr)
    if only in (None, "snowsql"):
        snowsql_files = list(iter_snowsql_targets(home))
        if snowsql_files:
            targets.extend(snowsql_files)
        else:
            print("note: snowsql config not found, skipped", file=sys.stderr)
    if only in (None, "snowsql-history"):
        snowsql_history_files = list(iter_snowsql_history_targets(home))
        if snowsql_history_files:
            targets.extend(snowsql_history_files)
        else:
            print("note: snowsql history not found, skipped", file=sys.stderr)
    if only in (None, "mariadb-history"):
        mariadb_history_files = list(iter_mariadb_history_targets(home))
        if mariadb_history_files:
            targets.extend(mariadb_history_files)
        else:
            print("note: mariadb history not found, skipped", file=sys.stderr)
    if only in (None, "clickhouse-history"):
        clickhouse_history_files = list(iter_clickhouse_history_targets(home))
        if clickhouse_history_files:
            targets.extend(clickhouse_history_files)
        else:
            print("note: clickhouse client history not found, skipped", file=sys.stderr)
    if only in (None, "cqlsh-history"):
        cqlsh_history_files = list(iter_cqlsh_history_targets(home))
        if cqlsh_history_files:
            targets.extend(cqlsh_history_files)
        else:
            print("note: cqlsh history not found, skipped", file=sys.stderr)
    if only in (None, "beeline-history"):
        beeline_history_files = list(iter_beeline_history_targets(home))
        if beeline_history_files:
            targets.extend(beeline_history_files)
        else:
            print("note: beeline history not found, skipped", file=sys.stderr)
    if only in (None, "sqlline-history"):
        sqlline_history_files = list(iter_sqlline_history_targets(home))
        if sqlline_history_files:
            targets.extend(sqlline_history_files)
        else:
            print("note: sqlline history not found, skipped", file=sys.stderr)
    if only in (None, "impala-shell"):
        impala_files = list(iter_impala_targets(home))
        if impala_files:
            targets.extend(impala_files)
        else:
            print("note: impala-shell config not found, skipped", file=sys.stderr)
    if only in (None, "cypher-shell-history"):
        cypher_shell_history_files = list(iter_cypher_shell_history_targets(home))
        if cypher_shell_history_files:
            targets.extend(cypher_shell_history_files)
        else:
            print("note: cypher shell history not found, skipped", file=sys.stderr)
    if only in (None, "vsql-history"):
        vsql_history_files = list(iter_vsql_history_targets(home))
        if vsql_history_files:
            targets.extend(vsql_history_files)
        else:
            print("note: vsql history not found, skipped", file=sys.stderr)
    if only in (None, "cockroach-history"):
        cockroach_history_files = list(iter_cockroach_history_targets(home))
        if cockroach_history_files:
            targets.extend(cockroach_history_files)
        else:
            print("note: cockroach history not found, skipped", file=sys.stderr)
    if only in (None, "trino-history"):
        trino_history_files = list(iter_trino_history_targets(home))
        if trino_history_files:
            targets.extend(trino_history_files)
        else:
            print("note: trino history not found, skipped", file=sys.stderr)
    if only in (None, "presto-history"):
        presto_history_files = list(iter_presto_history_targets(home))
        if presto_history_files:
            targets.extend(presto_history_files)
        else:
            print("note: presto history not found, skipped", file=sys.stderr)
    if only in (None, "scala-history"):
        scala_history_files = list(iter_scala_history_targets(home))
        if scala_history_files:
            targets.extend(scala_history_files)
        else:
            print("note: scala history not found, skipped", file=sys.stderr)
    if only in (None, "clj-history"):
        clj_history_files = list(iter_clj_history_targets(home))
        if clj_history_files:
            targets.extend(clj_history_files)
        else:
            print("note: clj history not found, skipped", file=sys.stderr)
    if only in (None, "utop-history"):
        utop_history_files = list(iter_utop_history_targets(home))
        if utop_history_files:
            targets.extend(utop_history_files)
        else:
            print("note: utop history not found, skipped", file=sys.stderr)
    if only in (None, "guile-history"):
        guile_history_files = list(iter_guile_history_targets(home))
        if guile_history_files:
            targets.extend(guile_history_files)
        else:
            print("note: guile history not found, skipped", file=sys.stderr)
    if only in (None, "pgcli-history"):
        pgcli_history_files = list(iter_pgcli_history_targets(home))
        if pgcli_history_files:
            targets.extend(pgcli_history_files)
        else:
            print("note: pgcli history not found, skipped", file=sys.stderr)
    if only in (None, "hive-history"):
        hive_history_files = list(iter_hive_history_targets(home))
        if hive_history_files:
            targets.extend(hive_history_files)
        else:
            print("note: hive history not found, skipped", file=sys.stderr)
    if only in (None, "iotdb-history"):
        iotdb_history_files = list(iter_iotdb_history_targets(home))
        if iotdb_history_files:
            targets.extend(iotdb_history_files)
        else:
            print("note: iotdb history not found, skipped", file=sys.stderr)
    if only in (None, "mclient-history"):
        mclient_history_files = list(iter_mclient_history_targets(home))
        if mclient_history_files:
            targets.extend(mclient_history_files)
        else:
            print("note: mclient history not found, skipped", file=sys.stderr)
    if only in (None, "mssqlcli-history"):
        mssqlcli_history_files = list(iter_mssqlcli_history_targets(home))
        if mssqlcli_history_files:
            targets.extend(mssqlcli_history_files)
        else:
            print("note: mssql-cli history not found, skipped", file=sys.stderr)
    if only in (None, "mycli-history"):
        mycli_history_files = list(iter_mycli_history_targets(home))
        if mycli_history_files:
            targets.extend(mycli_history_files)
        else:
            print("note: mycli history not found, skipped", file=sys.stderr)
    if only in (None, "usql-history"):
        usql_history_files = list(iter_usql_history_targets(home))
        if usql_history_files:
            targets.extend(usql_history_files)
        else:
            print("note: usql history not found, skipped", file=sys.stderr)
    if only in (None, "mysqlsh-history"):
        mysqlsh_history_files = list(iter_mysqlsh_history_targets(home))
        if mysqlsh_history_files:
            targets.extend(mysqlsh_history_files)
        else:
            print("note: mysqlsh history not found, skipped", file=sys.stderr)
    if only in (None, "influx-history"):
        influx_history_files = list(iter_influx_history_targets(home))
        if influx_history_files:
            targets.extend(influx_history_files)
        else:
            print("note: influx history not found, skipped", file=sys.stderr)
    if only in (None, "spotifyd"):
        spotifyd_files = list(iter_spotifyd_targets(home))
        if spotifyd_files:
            targets.extend(spotifyd_files)
        else:
            print("note: spotifyd config not found, skipped", file=sys.stderr)
    if only in (None, "authinfo"):
        authinfo_files = list(iter_authinfo_targets(home))
        if authinfo_files:
            targets.extend(authinfo_files)
        else:
            print("note: authinfo file not found, skipped", file=sys.stderr)
    if only in (None, "mutt"):
        mutt_files = list(iter_mutt_targets(home))
        if mutt_files:
            targets.extend(mutt_files)
        else:
            print("note: mutt config not found, skipped", file=sys.stderr)
    if only in (None, "neomutt"):
        neomutt_files = list(iter_neomutt_targets(home))
        if neomutt_files:
            targets.extend(neomutt_files)
        else:
            print("note: neomutt config file not found, skipped", file=sys.stderr)
    if only in (None, "offlineimap"):
        offlineimap_files = list(iter_offlineimap_targets(home))
        if offlineimap_files:
            targets.extend(offlineimap_files)
        else:
            print("note: offlineimap config not found, skipped", file=sys.stderr)
    if only in (None, "mbsync"):
        mbsync_files = list(iter_mbsync_targets(home))
        if mbsync_files:
            targets.extend(mbsync_files)
        else:
            print("note: mbsync config not found, skipped", file=sys.stderr)
    if only in (None, "mpop"):
        mpop_files = list(iter_mpop_targets(home))
        if mpop_files:
            targets.extend(mpop_files)
        else:
            print("note: mpop config not found, skipped", file=sys.stderr)
    if only in (None, "getmail"):
        getmail_files = list(iter_getmail_targets(home))
        if getmail_files:
            targets.extend(getmail_files)
        else:
            print("note: getmail config not found, skipped", file=sys.stderr)
    if only in (None, "pidgin"):
        pidgin_files = list(iter_pidgin_targets(home))
        if pidgin_files:
            targets.extend(pidgin_files)
        else:
            print("note: pidgin accounts file not found, skipped", file=sys.stderr)
    if only in (None, "weechat"):
        weechat_files = list(iter_weechat_targets(home))
        if weechat_files:
            targets.extend(weechat_files)
        else:
            print("note: weechat config not found, skipped", file=sys.stderr)
    if only in (None, "irssi"):
        irssi_files = list(iter_irssi_targets(home))
        if irssi_files:
            targets.extend(irssi_files)
        else:
            print("note: irssi config not found, skipped", file=sys.stderr)
    if only in (None, "hexchat"):
        hexchat_files = list(iter_hexchat_targets(home))
        if hexchat_files:
            targets.extend(hexchat_files)
        else:
            print("note: hexchat servlist not found, skipped", file=sys.stderr)
    if only in (None, "filezilla"):
        filezilla_files = list(iter_filezilla_targets(home))
        if filezilla_files:
            targets.extend(filezilla_files)
        else:
            print("note: filezilla site files not found, skipped", file=sys.stderr)
    if only in (None, "lftp"):
        lftp_files = list(iter_lftp_targets(home))
        if lftp_files:
            targets.extend(lftp_files)
        else:
            print("note: lftp bookmarks not found, skipped", file=sys.stderr)
    if only in (None, "quassel"):
        quassel_files = list(iter_quassel_targets(home))
        if quassel_files:
            targets.extend(quassel_files)
        else:
            print("note: quassel client config not found, skipped", file=sys.stderr)
    if only in (None, "ncftp"):
        ncftp_files = list(iter_ncftp_targets(home))
        if ncftp_files:
            targets.extend(ncftp_files)
        else:
            print("note: ncftp bookmarks file not found, skipped", file=sys.stderr)
    if only in (None, "gftp"):
        gftp_files = list(iter_gftp_targets(home))
        if gftp_files:
            targets.extend(gftp_files)
        else:
            print("note: gftp bookmarks file not found, skipped", file=sys.stderr)
    if only in (None, "aria2"):
        aria2_files = list(iter_aria2_targets(home))
        if aria2_files:
            targets.extend(aria2_files)
        else:
            print("note: aria2 config file not found, skipped", file=sys.stderr)
    if only in (None, "qbittorrent"):
        qbittorrent_files = list(iter_qbittorrent_targets(home))
        if qbittorrent_files:
            targets.extend(qbittorrent_files)
        else:
            print("note: qbittorrent config file not found, skipped", file=sys.stderr)
    if only in (None, "transmission"):
        transmission_files = list(iter_transmission_targets(home))
        if transmission_files:
            targets.extend(transmission_files)
        else:
            print("note: transmission config file not found, skipped", file=sys.stderr)
    if only in (None, "jackett"):
        jackett_files = list(iter_jackett_targets(home))
        if jackett_files:
            targets.extend(jackett_files)
        else:
            print("note: jackett config file not found, skipped", file=sys.stderr)
    if only in (None, "syncthing"):
        syncthing_files = list(iter_syncthing_targets(home))
        if syncthing_files:
            targets.extend(syncthing_files)
        else:
            print("note: syncthing config file not found, skipped", file=sys.stderr)
    if only in (None, "bazarr"):
        bazarr_files = list(iter_bazarr_targets(home))
        if bazarr_files:
            targets.extend(bazarr_files)
        else:
            print("note: bazarr config file not found, skipped", file=sys.stderr)
    if only in (None, "tautulli"):
        tautulli_files = list(iter_tautulli_targets(home))
        if tautulli_files:
            targets.extend(tautulli_files)
        else:
            print("note: tautulli config file not found, skipped", file=sys.stderr)
    if only in (None, "readarr"):
        readarr_files = list(iter_readarr_targets(home))
        if readarr_files:
            targets.extend(readarr_files)
        else:
            print("note: readarr config file not found, skipped", file=sys.stderr)
    if only in (None, "mylar3"):
        mylar3_files = list(iter_mylar3_targets(home))
        if mylar3_files:
            targets.extend(mylar3_files)
        else:
            print("note: mylar3 config file not found, skipped", file=sys.stderr)
    if only in (None, "whisparr"):
        whisparr_files = list(iter_whisparr_targets(home))
        if whisparr_files:
            targets.extend(whisparr_files)
        else:
            print("note: whisparr config file not found, skipped", file=sys.stderr)
    if only in (None, "couchpotato"):
        couchpotato_files = list(iter_couchpotato_targets(home))
        if couchpotato_files:
            targets.extend(couchpotato_files)
        else:
            print("note: couchpotato settings file not found, skipped", file=sys.stderr)
    if only in (None, "listenarr"):
        listenarr_files = list(iter_listenarr_targets(home))
        if listenarr_files:
            targets.extend(listenarr_files)
        else:
            print("note: listenarr config file not found, skipped", file=sys.stderr)
    if only in (None, "jellyseerr"):
        jellyseerr_files = list(iter_jellyseerr_targets(home))
        if jellyseerr_files:
            targets.extend(jellyseerr_files)
        else:
            print("note: jellyseerr config file not found, skipped", file=sys.stderr)
    if only in (None, "gallerydl"):
        gallerydl_files = list(iter_gallerydl_targets(home))
        if gallerydl_files:
            targets.extend(gallerydl_files)
        else:
            print("note: gallery-dl config file not found, skipped", file=sys.stderr)
    if only in (None, "newsboat"):
        newsboat_files = list(iter_newsboat_targets(home))
        if newsboat_files:
            targets.extend(newsboat_files)
        else:
            print("note: Newsboat config file not found, skipped", file=sys.stderr)
    if only in (None, "overseerr"):
        overseerr_files = list(iter_overseerr_targets(home))
        if overseerr_files:
            targets.extend(overseerr_files)
        else:
            print("note: overseerr config file not found, skipped", file=sys.stderr)
    if only in (None, "kavita"):
        kavita_files = list(iter_kavita_targets(home))
        if kavita_files:
            targets.extend(kavita_files)
        else:
            print("note: kavita config file not found, skipped", file=sys.stderr)
    if only in (None, "akamai"):
        akamai_files = list(iter_akamai_targets(home))
        if akamai_files:
            targets.extend(akamai_files)
        else:
            print("note: akamai config file not found, skipped", file=sys.stderr)
    if only in (None, "toot"):
        toot_files = list(iter_toot_targets(home))
        if toot_files:
            targets.extend(toot_files)
        else:
            print("note: toot config file not found, skipped", file=sys.stderr)
    if only in (None, "legendary"):
        legendary_files = list(iter_legendary_targets(home))
        if legendary_files:
            targets.extend(legendary_files)
        else:
            print("note: legendary user file not found, skipped", file=sys.stderr)
    if only in (None, "bitcoin"):
        bitcoin_files = list(iter_bitcoin_targets(home))
        if bitcoin_files:
            targets.extend(bitcoin_files)
        else:
            print("note: bitcoin config file not found, skipped", file=sys.stderr)
    if only in (None, "borgmatic"):
        borgmatic_files = list(iter_borgmatic_targets(home))
        if borgmatic_files:
            targets.extend(borgmatic_files)
        else:
            print("note: borgmatic config file not found, skipped", file=sys.stderr)
    if only in (None, "obsstudio"):
        obsstudio_files = list(iter_obsstudio_targets(home))
        if obsstudio_files:
            targets.extend(obsstudio_files)
        else:
            print("note: obsstudio service files not found, skipped", file=sys.stderr)
    if only in (None, "signal"):
        signal_files = list(iter_signal_targets(home))
        if signal_files:
            targets.extend(signal_files)
        else:
            print("note: signal config file not found, skipped", file=sys.stderr)
    if only in (None, "himalaya"):
        himalaya_files = list(iter_himalaya_targets(home))
        if himalaya_files:
            targets.extend(himalaya_files)
        else:
            print("note: himalaya config file not found, skipped", file=sys.stderr)
    if only in (None, "aerc"):
        aerc_files = list(iter_aerc_targets(home))
        if aerc_files:
            targets.extend(aerc_files)
        else:
            print("note: aerc accounts.conf not found, skipped", file=sys.stderr)
    if only in (None, "komga"):
        komga_files = list(iter_komga_targets(home))
        if komga_files:
            targets.extend(komga_files)
        else:
            print("note: komga config file not found, skipped", file=sys.stderr)
    if only in (None, "glances"):
        glances_files = list(iter_glances_targets(home))
        if glances_files:
            targets.extend(glances_files)
        else:
            print("note: glances config file not found, skipped", file=sys.stderr)
    if only in (None, "notifiarr"):
        notifiarr_files = list(iter_notifiarr_targets(home))
        if notifiarr_files:
            targets.extend(notifiarr_files)
        else:
            print("note: notifiarr config file not found, skipped", file=sys.stderr)
    if only in (None, "autobrr"):
        autobrr_files = list(iter_autobrr_targets(home))
        if autobrr_files:
            targets.extend(autobrr_files)
        else:
            print("note: autobrr config file not found, skipped", file=sys.stderr)
    if only in (None, "nzbhydra"):
        nzbhydra_files = list(iter_nzbhydra_targets(home))
        if nzbhydra_files:
            targets.extend(nzbhydra_files)
        else:
            print("note: nzbhydra config file not found, skipped", file=sys.stderr)
    if only in (None, "navidrome"):
        navidrome_files = list(iter_navidrome_targets(home))
        if navidrome_files:
            targets.extend(navidrome_files)
        else:
            print("note: navidrome config file not found, skipped", file=sys.stderr)
    if only in (None, "plex"):
        plex_files = list(iter_plex_targets(home))
        if plex_files:
            targets.extend(plex_files)
        else:
            print("note: plex preferences file not found, skipped", file=sys.stderr)
    if only in (None, "medusa"):
        medusa_files = list(iter_medusa_targets(home))
        if medusa_files:
            targets.extend(medusa_files)
        else:
            print("note: medusa config file not found, skipped", file=sys.stderr)
    if only in (None, "sickchill"):
        sickchill_files = list(iter_sickchill_targets(home))
        if sickchill_files:
            targets.extend(sickchill_files)
        else:
            print("note: sickchill config file not found, skipped", file=sys.stderr)
    if only in (None, "headphones"):
        headphones_files = list(iter_headphones_targets(home))
        if headphones_files:
            targets.extend(headphones_files)
        else:
            print("note: headphones config file not found, skipped", file=sys.stderr)
    if only in (None, "lazylibrarian"):
        lazylibrarian_files = list(iter_lazylibrarian_targets(home))
        if lazylibrarian_files:
            targets.extend(lazylibrarian_files)
        else:
            print("note: lazylibrarian config file not found, skipped", file=sys.stderr)
    if only in (None, "prowlarr"):
        prowlarr_files = list(iter_prowlarr_targets(home))
        if prowlarr_files:
            targets.extend(prowlarr_files)
        else:
            print("note: prowlarr config file not found, skipped", file=sys.stderr)
    if only in (None, "lidarr"):
        lidarr_files = list(iter_lidarr_targets(home))
        if lidarr_files:
            targets.extend(lidarr_files)
        else:
            print("note: lidarr config file not found, skipped", file=sys.stderr)
    if only in (None, "radarr"):
        radarr_files = list(iter_radarr_targets(home))
        if radarr_files:
            targets.extend(radarr_files)
        else:
            print("note: radarr config file not found, skipped", file=sys.stderr)
    if only in (None, "sonarr"):
        sonarr_files = list(iter_sonarr_targets(home))
        if sonarr_files:
            targets.extend(sonarr_files)
        else:
            print("note: sonarr config file not found, skipped", file=sys.stderr)
    if only in (None, "nzbget"):
        nzbget_files = list(iter_nzbget_targets(home))
        if nzbget_files:
            targets.extend(nzbget_files)
        else:
            print("note: nzbget config file not found, skipped", file=sys.stderr)
    if only in (None, "sabnzbd"):
        sabnzbd_files = list(iter_sabnzbd_targets(home))
        if sabnzbd_files:
            targets.extend(sabnzbd_files)
        else:
            print("note: sabnzbd config file not found, skipped", file=sys.stderr)
    if only in (None, "deluge"):
        deluge_files = list(iter_deluge_targets(home))
        if deluge_files:
            targets.extend(deluge_files)
        else:
            print("note: deluge auth file not found, skipped", file=sys.stderr)
    if only in (None, "davfs2"):
        davfs2_files = list(iter_davfs2_targets(home))
        if davfs2_files:
            targets.extend(davfs2_files)
        else:
            print("note: davfs2 secrets file not found, skipped", file=sys.stderr)
    if only in (None, "sitecopy"):
        sitecopy_files = list(iter_sitecopy_targets(home))
        if sitecopy_files:
            targets.extend(sitecopy_files)
        else:
            print("note: sitecopy rcfile not found, skipped", file=sys.stderr)
    if only in (None, "znc"):
        znc_files = list(iter_znc_targets(home))
        if znc_files:
            targets.extend(znc_files)
        else:
            print("note: znc config file not found, skipped", file=sys.stderr)
    if only in (None, "psi"):
        psi_files = list(iter_psi_targets(home))
        if psi_files:
            targets.extend(psi_files)
        else:
            print("note: psi accounts file not found, skipped", file=sys.stderr)
    if only in (None, "profanity"):
        profanity_files = list(iter_profanity_targets(home))
        if profanity_files:
            targets.extend(profanity_files)
        else:
            print("note: profanity accounts file not found, skipped", file=sys.stderr)
    if only in (None, "mcabber"):
        mcabber_files = list(iter_mcabber_targets(home))
        if mcabber_files:
            targets.extend(mcabber_files)
        else:
            print("note: mcabber config not found, skipped", file=sys.stderr)
    if only in (None, "mercurial"):
        mercurial_files = list(iter_mercurial_targets(home))
        if mercurial_files:
            targets.extend(mercurial_files)
        else:
            print("note: mercurial config file not found, skipped", file=sys.stderr)
    if only in (None, "boto"):
        boto_files = list(iter_boto_targets(home))
        if boto_files:
            targets.extend(boto_files)
        else:
            print("note: boto config file not found, skipped", file=sys.stderr)
    if only in (None, "poetry"):
        poetry_files = list(iter_poetry_targets(home))
        if poetry_files:
            targets.extend(poetry_files)
        else:
            print("note: poetry auth file not found, skipped", file=sys.stderr)
    if only in (None, "gradle"):
        gradle_files = list(iter_gradle_targets(home))
        if gradle_files:
            targets.extend(gradle_files)
        else:
            print("note: gradle properties file not found, skipped", file=sys.stderr)
    if only in (None, "maven"):
        maven_files = list(iter_maven_targets(home))
        if maven_files:
            targets.extend(maven_files)
        else:
            print("note: maven settings file not found, skipped", file=sys.stderr)
    if only in (None, "git-credentials"):
        git_credentials_files = list(iter_git_credentials_targets(home))
        if git_credentials_files:
            targets.extend(git_credentials_files)
        else:
            print("note: git credentials file not found, skipped", file=sys.stderr)
    if only in (None, "prefect"):
        prefect_files = list(iter_prefect_targets(home))
        if prefect_files:
            targets.extend(prefect_files)
        else:
            print("note: prefect profiles not found, skipped", file=sys.stderr)
    if only in (None, "s3cmd"):
        s3cmd_files = list(iter_s3cmd_targets(home))
        if s3cmd_files:
            targets.extend(s3cmd_files)
        else:
            print("note: s3cmd config not found, skipped", file=sys.stderr)
    if only in (None, "minio-mc"):
        minio_mc_files = list(iter_minio_mc_targets(home))
        if minio_mc_files:
            targets.extend(minio_mc_files)
        else:
            print("note: minio mc config not found, skipped", file=sys.stderr)
    if only in (None, "atlascli"):
        atlascli_files = list(iter_atlascli_targets(home))
        if atlascli_files:
            targets.extend(atlascli_files)
        else:
            print("note: atlas cli config not found, skipped", file=sys.stderr)
    if only in (None, "mysql"):
        mysql_files = list(iter_mysql_targets(home))
        if mysql_files:
            targets.extend(mysql_files)
        else:
            print("note: mysql client config not found, skipped", file=sys.stderr)
    if only in (None, "databricks"):
        databricks_files = list(iter_databricks_targets(home))
        if databricks_files:
            targets.extend(databricks_files)
        else:
            print("note: .databrickscfg not found, skipped", file=sys.stderr)
    if only in (None, "turso"):
        turso_files = list(iter_turso_targets(home))
        if turso_files:
            targets.extend(turso_files)
        else:
            print("note: turso settings not found, skipped", file=sys.stderr)
    if only in (None, "aws"):
        aws_files = list(iter_aws_targets(home))
        if aws_files:
            targets.extend(aws_files)
        else:
            print("note: aws config not found, skipped", file=sys.stderr)
    if only in (None, "pulumi"):
        pulumi_files = list(iter_pulumi_targets(home))
        if pulumi_files:
            targets.extend(pulumi_files)
        else:
            print("note: ~/.pulumi/credentials.json not found, skipped", file=sys.stderr)
    if only in (None, "cloudmonkey"):
        cloudmonkey_files = list(iter_cloudmonkey_targets(home))
        if cloudmonkey_files:
            targets.extend(cloudmonkey_files)
        else:
            print("note: cloudmonkey config not found, skipped", file=sys.stderr)
    if only in (None, "doctl"):
        doctl_files = list(iter_doctl_targets(home))
        if doctl_files:
            targets.extend(doctl_files)
        else:
            print("note: ~/.config/doctl/config.yaml not found, skipped", file=sys.stderr)
    if only in (None, "terraform"):
        terraform_files = list(iter_terraform_targets(home))
        if terraform_files:
            targets.extend(terraform_files)
        else:
            print("note: ~/.terraform.d/credentials.tfrc.json not found, skipped", file=sys.stderr)
    if only in (None, "mlflow"):
        mlflow_files = list(iter_mlflow_targets(home))
        if mlflow_files:
            targets.extend(mlflow_files)
        else:
            print("note: ~/.mlflow/credentials not found, skipped", file=sys.stderr)
    if only in (None, "comet"):
        comet_files = list(iter_comet_targets(home))
        if comet_files:
            targets.extend(comet_files)
        else:
            print("note: ~/.comet.config not found, skipped", file=sys.stderr)
    if only in (None, "clearml"):
        clearml_files = list(iter_clearml_targets(home))
        if clearml_files:
            targets.extend(clearml_files)
        else:
            print("note: ~/clearml.conf not found, skipped", file=sys.stderr)
    if only in (None, "modal"):
        modal_files = list(iter_modal_targets(home))
        if modal_files:
            targets.extend(modal_files)
        else:
            print("note: ~/.modal.toml not found, skipped", file=sys.stderr)
    if only in (None, "opencommit"):
        opencommit_files = list(iter_opencommit_targets(home))
        if opencommit_files:
            targets.extend(opencommit_files)
        else:
            print("note: ~/.opencommit not found, skipped", file=sys.stderr)
    if only in (None, "aicommits"):
        aicommits_files = list(iter_aicommits_targets(home))
        if aicommits_files:
            targets.extend(aicommits_files)
        else:
            print("note: ~/.aicommits not found, skipped", file=sys.stderr)
    if only in (None, "aicommit2"):
        aicommit2_files = list(iter_aicommit2_targets(home))
        if aicommit2_files:
            targets.extend(aicommit2_files)
        else:
            print("note: aicommit2 stores not found, skipped", file=sys.stderr)
    if only in (None, "howtfdoi"):
        howtfdoi_files = list(iter_howtfdoi_targets(home))
        if howtfdoi_files:
            targets.extend(howtfdoi_files)
        else:
            print("note: howtfdoi stores not found, skipped", file=sys.stderr)
    if only in (None, "claude-code-router"):
        ccrouter_files = list(iter_ccrouter_targets(home))
        if ccrouter_files:
            targets.extend(ccrouter_files)
        else:
            print("note: claude-code-router stores not found, skipped", file=sys.stderr)
    if only in (None, "shell-ai"):
        shellai_files = list(iter_shellai_targets(home))
        if shellai_files:
            targets.extend(shellai_files)
        else:
            print("note: shell-ai stores not found, skipped", file=sys.stderr)
    if only in (None, "shellix"):
        shellix_dir = home / ".config" / "shellix"
        if shellix_dir.is_dir():
            targets.extend(iter_shellix_targets(shellix_dir))
        else:
            print(f"note: {shellix_dir} not found, skipped", file=sys.stderr)
    if only in (None, "k8sgpt"):
        k8sgpt_found = False
        for k8sgpt_dir in (
            home / ".config" / "k8sgpt",
            home / "Library" / "Application Support" / "k8sgpt",
            home / "AppData" / "Local" / "k8sgpt",
        ):
            if k8sgpt_dir.is_dir():
                k8sgpt_found = True
                targets.extend(iter_k8sgpt_targets(k8sgpt_dir))
        legacy_k8sgpt = home / ".k8sgpt.yaml"
        if legacy_k8sgpt.is_file():
            k8sgpt_found = True
            targets.append(legacy_k8sgpt)
        if not k8sgpt_found:
            k8sgpt_default = home / ".config" / "k8sgpt"
            print(f"note: {k8sgpt_default} not found, skipped", file=sys.stderr)
    if only in (None, "cody"):
        cody_found = False
        for editor in ("Code", "VSCodium", "Code - Insiders"):
            for cody_dir in (
                home / ".config" / editor / "User" / "globalStorage",
                home / "Library" / "Application Support" / editor / "User" / "globalStorage",
                home / "AppData" / "Roaming" / editor / "User" / "globalStorage",
            ):
                if cody_dir.is_dir():
                    cody_files = list(iter_cody_targets(cody_dir))
                    if cody_files:
                        cody_found = True
                        targets.extend(cody_files)
        if not cody_found:
            cody_default = home / ".config" / "Code" / "User" / "globalStorage" / "state.vscdb"
            print(f"note: {cody_default} not found, skipped", file=sys.stderr)
    if only in (None, "void"):
        void_found = False
        for void_dir in (
            home / ".config" / "Void" / "User" / "globalStorage",
            home / "Library" / "Application Support" / "Void" / "User" / "globalStorage",
            home / "AppData" / "Roaming" / "Void" / "User" / "globalStorage",
        ):
            if void_dir.is_dir():
                void_files = list(iter_void_targets(void_dir))
                if void_files:
                    void_found = True
                    targets.extend(void_files)
        if not void_found:
            void_default = home / ".config" / "Void" / "User" / "globalStorage" / "state.vscdb"
            print(f"note: {void_default} not found, skipped", file=sys.stderr)
    if only in (None, "qoder"):
        qoder_found = False
        qoder_dir = home / ".qoder"
        if qoder_dir.is_dir():
            qoder_found = True
            targets.extend(iter_qoder_targets(qoder_dir))
        for qoder_gs in (
            home / ".config" / "Qoder" / "User" / "globalStorage",
            home / "Library" / "Application Support" / "Qoder" / "User" / "globalStorage",
            home / "AppData" / "Roaming" / "Qoder" / "User" / "globalStorage",
        ):
            if qoder_gs.is_dir():
                qoder_files = list(iter_qoder_ide_targets(qoder_gs))
                if qoder_files:
                    qoder_found = True
                    targets.extend(qoder_files)
        if not qoder_found:
            print(f"note: {qoder_dir} not found, skipped", file=sys.stderr)
    if only in (None, "trae"):
        trae_found = False
        for trae_user in (
            home / ".config" / "Trae" / "User",
            home / "Library" / "Application Support" / "Trae" / "User",
            home / "AppData" / "Roaming" / "Trae" / "User",
        ):
            if trae_user.is_dir():
                trae_files = list(iter_trae_targets(trae_user))
                if trae_files:
                    trae_found = True
                    targets.extend(trae_files)
        if not trae_found:
            trae_default = home / ".config" / "Trae" / "User" / "globalStorage" / "state.vscdb"
            print(f"note: {trae_default} not found, skipped", file=sys.stderr)
    if only in (None, "plandex"):
        plandex_dir = home / ".plandex-home-v2"
        if plandex_dir.is_dir():
            targets.extend(iter_plandex_targets(plandex_dir))
        else:
            print(f"note: {plandex_dir} not found, skipped", file=sys.stderr)
    if only in (None, "kiro-ide"):
        kiro_ide_found = False
        for kiro_ide_user in (
            home / ".config" / "Kiro" / "User",
            home / "Library" / "Application Support" / "Kiro" / "User",
            home / "AppData" / "Roaming" / "Kiro" / "User",
        ):
            if kiro_ide_user.is_dir():
                kiro_ide_files = list(iter_kiro_ide_targets(kiro_ide_user))
                if kiro_ide_files:
                    kiro_ide_found = True
                    targets.extend(kiro_ide_files)
        if not kiro_ide_found:
            kiro_ide_default = home / ".config" / "Kiro" / "User" / "globalStorage" / "kiro.kiroagent"
            print(f"note: {kiro_ide_default} not found, skipped", file=sys.stderr)
    if only in (None, "ai-shell"):
        aishell_files = list(iter_aishell_targets(home))
        if aishell_files:
            targets.extend(aishell_files)
        else:
            print("note: ~/.ai-shell not found, skipped", file=sys.stderr)
    if only in (None, "yottacode"):
        yottacode_dir = home / ".yottacode"
        if yottacode_dir.is_dir():
            targets.extend(iter_yottacode_targets(yottacode_dir))
        else:
            print(f"note: {yottacode_dir} not found, skipped", file=sys.stderr)
    if only in (None, "iflow"):
        iflow_dir = home / ".iflow"
        if iflow_dir.is_dir():
            targets.extend(iter_iflow_targets(iflow_dir))
        else:
            print(f"note: {iflow_dir} not found, skipped", file=sys.stderr)
    if only in (None, "codebuddy"):
        codebuddy_dir = home / ".codebuddy"
        if codebuddy_dir.is_dir():
            targets.extend(iter_codebuddy_targets(codebuddy_dir, home))
        else:
            print(f"note: {codebuddy_dir} not found, skipped", file=sys.stderr)
    if only in (None, "anixcode"):
        anixcode_dir = home / ".config" / "anixcode"
        if anixcode_dir.is_dir():
            targets.extend(iter_anixcode_targets(anixcode_dir))
        else:
            print(f"note: {anixcode_dir} not found, skipped", file=sys.stderr)
    if only in (None, "mentat"):
        mentat_dir = home / ".mentat"
        if mentat_dir.is_dir():
            targets.extend(iter_mentat_targets(mentat_dir))
        else:
            print(f"note: {mentat_dir} not found, skipped", file=sys.stderr)
    if only in (None, "tgpt"):
        tgpt_found = False
        for tgpt_dir in (
            home / ".config" / "tgpt",
            home / "Library" / "Application Support" / "tgpt",
        ):
            if tgpt_dir.is_dir():
                tgpt_found = True
                targets.extend(iter_tgpt_targets(tgpt_dir))
        if not tgpt_found:
            tgpt_default = home / ".config" / "tgpt"
            print(f"note: {tgpt_default} not found, skipped", file=sys.stderr)
    if only in (None, "hermes"):
        hermes_dir = home / ".hermes"
        if hermes_dir.is_dir():
            targets.extend(iter_hermes_targets(hermes_dir))
        else:
            print(f"note: {hermes_dir} not found, skipped", file=sys.stderr)
    if only in (None, "huggingface"):
        hf_files = list(iter_huggingface_targets(home))
        if hf_files:
            targets.extend(hf_files)
        else:
            print("note: ~/.cache/huggingface/token not found, skipped", file=sys.stderr)
    if only in (None, "kiro"):
        kiro_dir = home / ".kiro"
        if kiro_dir.is_dir():
            targets.extend(iter_kiro_targets(kiro_dir))
        else:
            print(f"note: {kiro_dir} not found, skipped", file=sys.stderr)
    if only in (None, "windsurf"):
        windsurf_dir = home / ".codeium" / "windsurf"
        if windsurf_dir.is_dir():
            targets.extend(iter_windsurf_targets(windsurf_dir))
        else:
            print(f"note: {windsurf_dir} not found, skipped", file=sys.stderr)
    if only in (None, "goose"):
        goose_data_dir = home / ".local" / "share" / "goose"
        if goose_data_dir.is_dir():
            targets.extend(iter_goose_targets(goose_data_dir))
        else:
            print(f"note: {goose_data_dir} not found, skipped", file=sys.stderr)
        # The global config (~/.config/goose) lives outside the data
        # directory; scan it as part of this target too.
        goose_config_dir = home / ".config" / "goose"
        if goose_config_dir.is_dir():
            targets.extend(iter_goose_config_targets(goose_config_dir))
    if only in (None, "amp"):
        amp_data_dir = home / ".local" / "share" / "amp"
        if amp_data_dir.is_dir():
            targets.extend(iter_amp_targets(amp_data_dir))
        else:
            print(f"note: {amp_data_dir} not found, skipped", file=sys.stderr)
        # The user settings (~/.config/amp) live outside the data
        # directory; scan them as part of this target too.
        amp_config_dir = home / ".config" / "amp"
        if amp_config_dir.is_dir():
            targets.extend(iter_amp_config_targets(amp_config_dir))
    if only in (None, "qwen"):
        qwen_dir = home / ".qwen"
        if qwen_dir.is_dir():
            targets.extend(iter_qwen_targets(qwen_dir))
        else:
            print(f"note: {qwen_dir} not found, skipped", file=sys.stderr)
    if only in (None, "crush"):
        crush_data_dir = home / ".local" / "share" / "crush"
        if crush_data_dir.is_dir():
            targets.extend(iter_crush_targets(crush_data_dir))
        else:
            print(f"note: {crush_data_dir} not found, skipped", file=sys.stderr)
        crush_config_dir = home / ".config" / "crush"
        if crush_config_dir.is_dir():
            targets.extend(iter_crush_config_targets(crush_config_dir))
    if only in (None, "llm"):
        llm_dir = home / ".config" / "io.datasette.llm"
        if llm_dir.is_dir():
            targets.extend(iter_llm_targets(llm_dir))
        else:
            print(f"note: {llm_dir} not found, skipped", file=sys.stderr)
    if only in (None, "factory"):
        factory_dir = home / ".factory"
        if factory_dir.is_dir():
            targets.extend(iter_factory_targets(factory_dir))
        else:
            print(f"note: {factory_dir} not found, skipped", file=sys.stderr)
    if only in (None, "cline"):
        cline_dir = home / ".cline"
        if cline_dir.is_dir():
            targets.extend(iter_cline_targets(cline_dir))
        else:
            print(f"note: {cline_dir} not found, skipped", file=sys.stderr)
    if only in (None, "aichat"):
        aichat_dir = home / ".config" / "aichat"
        if aichat_dir.is_dir():
            targets.extend(iter_aichat_targets(aichat_dir))
        else:
            print(f"note: {aichat_dir} not found, skipped", file=sys.stderr)
    if only in (None, "vibe"):
        vibe_dir = home / ".vibe"
        if vibe_dir.is_dir():
            targets.extend(iter_vibe_targets(vibe_dir))
        else:
            print(f"note: {vibe_dir} not found, skipped", file=sys.stderr)
    if only in (None, "pi"):
        pi_dir = home / ".pi" / "agent"
        if pi_dir.is_dir():
            targets.extend(iter_pi_targets(pi_dir))
        else:
            print(f"note: {pi_dir} not found, skipped", file=sys.stderr)
    if only in (None, "kimi"):
        kimi_dir = home / ".kimi-code"
        if kimi_dir.is_dir():
            targets.extend(iter_kimi_targets(kimi_dir))
        else:
            print(f"note: {kimi_dir} not found, skipped", file=sys.stderr)
    if only in (None, "openhands"):
        openhands_dir = home / ".openhands"
        if openhands_dir.is_dir():
            targets.extend(iter_openhands_targets(openhands_dir))
        else:
            print(f"note: {openhands_dir} not found, skipped", file=sys.stderr)
    if only in (None, "amazonq"):
        amazonq_dir = home / ".aws" / "amazonq"
        if amazonq_dir.is_dir():
            targets.extend(iter_amazonq_targets(amazonq_dir))
        else:
            print(f"note: {amazonq_dir} not found, skipped", file=sys.stderr)
    if only in (None, "shellgpt"):
        shellgpt_dir = home / ".config" / "shell_gpt"
        if shellgpt_dir.is_dir():
            targets.extend(iter_shellgpt_targets(shellgpt_dir))
        else:
            print(f"note: {shellgpt_dir} not found, skipped", file=sys.stderr)
    if only in (None, "gptme"):
        gptme_config_dir = home / ".config" / "gptme"
        if gptme_config_dir.is_dir():
            targets.extend(iter_gptme_config_targets(gptme_config_dir))
        else:
            print(f"note: {gptme_config_dir} not found, skipped", file=sys.stderr)
        gptme_data_dir = home / ".local" / "share" / "gptme"
        if gptme_data_dir.is_dir():
            targets.extend(iter_gptme_targets(gptme_data_dir))
        else:
            print(f"note: {gptme_data_dir} not found, skipped", file=sys.stderr)
    if only in (None, "mods"):
        mods_config_dir = home / ".config" / "mods"
        if mods_config_dir.is_dir():
            targets.extend(iter_mods_config_targets(mods_config_dir))
        else:
            print(f"note: {mods_config_dir} not found, skipped", file=sys.stderr)
        mods_cache_dir = home / ".cache" / "mods"
        if mods_cache_dir.is_dir():
            targets.extend(iter_mods_targets(mods_cache_dir))
        else:
            print(f"note: {mods_cache_dir} not found, skipped", file=sys.stderr)
    if only in (None, "fabric"):
        fabric_dir = home / ".config" / "fabric"
        if fabric_dir.is_dir():
            targets.extend(iter_fabric_targets(fabric_dir))
        else:
            print(f"note: {fabric_dir} not found, skipped", file=sys.stderr)
    if only in (None, "copilot"):
        copilot_dir = home / ".copilot"
        if copilot_dir.is_dir():
            targets.extend(iter_copilot_targets(copilot_dir))
        else:
            print(f"note: {copilot_dir} not found, skipped", file=sys.stderr)
    if only in (None, "opencode"):
        opencode_dir = home / ".local" / "share" / "opencode"
        if opencode_dir.is_dir():
            targets.extend(iter_opencode_targets(opencode_dir))
        else:
            print(f"note: {opencode_dir} not found, skipped", file=sys.stderr)
        # The global config (~/.config/opencode) lives outside the
        # data directory; scan it as part of this target too.
        opencode_config_dir = home / ".config" / "opencode"
        if opencode_config_dir.is_dir():
            targets.extend(iter_opencode_config_targets(opencode_config_dir))
    if only in (None, "kilo"):
        kilo_dir = home / ".local" / "share" / "kilo"
        if kilo_dir.is_dir():
            targets.extend(iter_kilo_targets(kilo_dir))
        else:
            print(f"note: {kilo_dir} not found, skipped", file=sys.stderr)
        # The global config (~/.config/kilo) lives outside the data
        # directory; scan it as part of this target too.
        kilo_config_dir = home / ".config" / "kilo"
        if kilo_config_dir.is_dir():
            targets.extend(iter_kilo_config_targets(kilo_config_dir))
    if only in (None, "augment"):
        augment_dir = home / ".augment"
        if augment_dir.is_dir():
            targets.extend(iter_augment_targets(augment_dir))
        else:
            print(f"note: {augment_dir} not found, skipped", file=sys.stderr)
    if only in (None, "openinterpreter"):
        oi_dir = home / ".openinterpreter"
        if oi_dir.is_dir():
            targets.extend(iter_openinterpreter_targets(oi_dir))
        else:
            print(f"note: {oi_dir} not found, skipped", file=sys.stderr)
        oi_legacy_dir = home / ".config" / "open-interpreter"
        if oi_legacy_dir.is_dir():
            targets.extend(iter_openinterpreter_legacy_targets(oi_legacy_dir))
    if only in (None, "continue"):
        continue_dir = home / ".continue"
        if continue_dir.is_dir():
            targets.extend(iter_continue_targets(continue_dir))
        else:
            print(f"note: {continue_dir} not found, skipped", file=sys.stderr)
    if only in (None, "zed"):
        zed_dir = home / ".local" / "share" / "zed"
        if zed_dir.is_dir():
            targets.extend(iter_zed_targets(zed_dir))
        else:
            print(f"note: {zed_dir} not found, skipped", file=sys.stderr)
        # The user settings (~/.config/zed) live outside the data
        # directory; scan them as part of this target too.
        zed_config_dir = home / ".config" / "zed"
        if zed_config_dir.is_dir():
            targets.extend(iter_zed_config_targets(zed_config_dir))
    if only in (None, "tabby"):
        tabby_dir = home / ".tabby"
        if tabby_dir.is_dir():
            targets.extend(iter_tabby_targets(tabby_dir))
        else:
            print(f"note: {tabby_dir} not found, skipped", file=sys.stderr)
    if only in (None, "lmstudio"):
        lmstudio_dir = home / ".lmstudio"
        if lmstudio_dir.is_dir():
            targets.extend(iter_lmstudio_targets(lmstudio_dir))
        else:
            print(f"note: {lmstudio_dir} not found, skipped", file=sys.stderr)
    if only in (None, "jan"):
        jan_dir = home / ".local" / "share" / "Jan" / "data"
        if jan_dir.is_dir():
            targets.extend(iter_jan_targets(jan_dir))
        else:
            print(f"note: {jan_dir} not found, skipped", file=sys.stderr)
    if only in (None, "anythingllm"):
        anythingllm_found = False
        for anythingllm_dir in (
            home / ".config" / "anythingllm-desktop" / "storage",
            home / "Library" / "Application Support" / "anythingllm-desktop" / "storage",
            home / "AppData" / "Roaming" / "anythingllm-desktop" / "storage",
        ):
            if anythingllm_dir.is_dir():
                anythingllm_found = True
                targets.extend(iter_anythingllm_targets(anythingllm_dir))
        if not anythingllm_found:
            anythingllm_default = home / ".config" / "anythingllm-desktop" / "storage"
            print(f"note: {anythingllm_default} not found, skipped", file=sys.stderr)
    if only in (None, "roo"):
        roo_found = False
        for editor in ("Code", "VSCodium", "Code - Insiders"):
            roo_dir = (
                home / ".config" / editor / "User" / "globalStorage"
                / "rooveterinaryinc.roo-cline"
            )
            if roo_dir.is_dir():
                roo_found = True
                targets.extend(iter_roo_targets(roo_dir))
        if not roo_found:
            roo_default = (
                home / ".config" / "Code" / "User" / "globalStorage"
                / "rooveterinaryinc.roo-cline"
            )
            print(f"note: {roo_default} not found, skipped", file=sys.stderr)
    if only in (None, "clineext"):
        clineext_found = False
        for editor in ("Code", "VSCodium", "Code - Insiders"):
            clineext_dir = (
                home / ".config" / editor / "User" / "globalStorage"
                / "saoudrizwan.claude-dev"
            )
            if clineext_dir.is_dir():
                clineext_found = True
                targets.extend(iter_clineext_targets(clineext_dir))
        if not clineext_found:
            clineext_default = (
                home / ".config" / "Code" / "User" / "globalStorage"
                / "saoudrizwan.claude-dev"
            )
            print(f"note: {clineext_default} not found, skipped", file=sys.stderr)
    if only in (None, "kiloext"):
        kiloext_found = False
        for editor in ("Code", "VSCodium", "Code - Insiders"):
            kiloext_dir = (
                home / ".config" / editor / "User" / "globalStorage"
                / "kilocode.kilo-code"
            )
            if kiloext_dir.is_dir():
                kiloext_found = True
                targets.extend(iter_kiloext_targets(kiloext_dir))
        if not kiloext_found:
            kiloext_default = (
                home / ".config" / "Code" / "User" / "globalStorage"
                / "kilocode.kilo-code"
            )
            print(f"note: {kiloext_default} not found, skipped", file=sys.stderr)
    if only in (None, "cherry"):
        cherry_found = False
        for cherry_dir in (
            home / ".config" / "CherryStudio",
            home / "Library" / "Application Support" / "CherryStudio",
            home / "AppData" / "Roaming" / "CherryStudio",
        ):
            if cherry_dir.is_dir():
                cherry_found = True
                targets.extend(iter_cherry_targets(cherry_dir))
        if not cherry_found:
            cherry_default = home / ".config" / "CherryStudio"
            print(f"note: {cherry_default} not found, skipped", file=sys.stderr)
    if only in (None, "claudedesktop"):
        claudedesktop_found = False
        for claudedesktop_dir in (
            home / ".config" / "Claude",
            home / "Library" / "Application Support" / "Claude",
            home / "AppData" / "Roaming" / "Claude",
        ):
            if claudedesktop_dir.is_dir():
                claudedesktop_found = True
                targets.extend(iter_claudedesktop_targets(claudedesktop_dir))
        if not claudedesktop_found:
            claudedesktop_default = home / ".config" / "Claude"
            print(f"note: {claudedesktop_default} not found, skipped", file=sys.stderr)
    if only in (None, "openwebui"):
        openwebui_dir = home / ".open-webui"
        if openwebui_dir.is_dir():
            targets.extend(iter_openwebui_targets(openwebui_dir))
        else:
            print(f"note: {openwebui_dir} not found, skipped", file=sys.stderr)
    if only in (None, "gpt4all"):
        gpt4all_found = False
        for gpt4all_dir in (
            home / ".local" / "share" / "nomic.ai" / "GPT4All",
            home / "Library" / "Application Support" / "nomic.ai" / "GPT4All",
            home / "AppData" / "Local" / "nomic.ai" / "GPT4All",
        ):
            if gpt4all_dir.is_dir():
                gpt4all_found = True
                targets.extend(iter_gpt4all_targets(gpt4all_dir))
        if not gpt4all_found:
            gpt4all_default = home / ".local" / "share" / "nomic.ai" / "GPT4All"
            print(f"note: {gpt4all_default} not found, skipped", file=sys.stderr)
    if only in (None, "ollama"):
        ollama_dir = home / ".ollama"
        if ollama_dir.is_dir():
            targets.extend(iter_ollama_targets(ollama_dir))
        else:
            print(f"note: {ollama_dir} not found, skipped", file=sys.stderr)
    if only in (None, "oterm"):
        oterm_found = False
        for oterm_dir in (
            home / ".local" / "share" / "oterm",
            home / "Library" / "Application Support" / "oterm",
            home / "AppData" / "Roaming" / "oterm",
        ):
            if oterm_dir.is_dir():
                oterm_found = True
                targets.extend(iter_oterm_targets(oterm_dir))
        if not oterm_found:
            oterm_default = home / ".local" / "share" / "oterm"
            print(f"note: {oterm_default} not found, skipped", file=sys.stderr)
    if only in (None, "chatbox"):
        chatbox_found = False
        for chatbox_dir in (
            home / ".config" / "Chatbox",
            home / "Library" / "Application Support" / "Chatbox",
            home / "AppData" / "Roaming" / "Chatbox",
        ):
            if chatbox_dir.is_dir():
                chatbox_found = True
                targets.extend(iter_chatbox_targets(chatbox_dir))
        if not chatbox_found:
            chatbox_default = home / ".config" / "Chatbox"
            print(f"note: {chatbox_default} not found, skipped", file=sys.stderr)
    if only in (None, "deepchat"):
        deepchat_found = False
        for deepchat_dir in (
            home / ".config" / "DeepChat",
            home / "Library" / "Application Support" / "DeepChat",
            home / "AppData" / "Roaming" / "DeepChat",
        ):
            if deepchat_dir.is_dir():
                deepchat_found = True
                targets.extend(iter_deepchat_targets(deepchat_dir))
        if not deepchat_found:
            deepchat_default = home / ".config" / "DeepChat"
            print(f"note: {deepchat_default} not found, skipped", file=sys.stderr)
    if only in (None, "sillytavern"):
        sillytavern_found = False
        sillytavern_seen: set[str] = set()
        for sillytavern_dir in (
            home / "SillyTavern" / "data",
            home / "sillytavern" / "data",
        ):
            if sillytavern_dir.is_dir():
                # On case-insensitive filesystems both roots are the
                # same folder; scan it only once.
                sillytavern_key = str(sillytavern_dir.resolve()).casefold()
                if sillytavern_key in sillytavern_seen:
                    continue
                sillytavern_seen.add(sillytavern_key)
                sillytavern_found = True
                targets.extend(iter_sillytavern_targets(sillytavern_dir))
        if not sillytavern_found:
            sillytavern_default = home / "SillyTavern" / "data"
            print(f"note: {sillytavern_default} not found, skipped", file=sys.stderr)
    if only in (None, "textgen"):
        textgen_found = False
        textgen_seen: set[str] = set()
        for textgen_dir in (
            home / "text-generation-webui" / "user_data",
            home / "textgen" / "user_data",
        ):
            if textgen_dir.is_dir():
                textgen_key = str(textgen_dir.resolve()).casefold()
                if textgen_key in textgen_seen:
                    continue
                textgen_seen.add(textgen_key)
                textgen_found = True
                targets.extend(iter_textgen_targets(textgen_dir))
        if not textgen_found:
            textgen_default = home / "text-generation-webui" / "user_data"
            print(f"note: {textgen_default} not found, skipped", file=sys.stderr)
    if only in (None, "letta"):
        letta_dir = home / ".letta"
        if letta_dir.is_dir():
            targets.extend(iter_letta_targets(letta_dir))
        else:
            print(f"note: {letta_dir} not found, skipped", file=sys.stderr)
        # A legacy settings path lives under ~/.config/letta, outside
        # ~/.letta; scan its top-level records as part of this target.
        letta_config_dir = home / ".config" / "letta"
        if letta_config_dir.is_dir():
            targets.extend(iter_letta_targets(letta_config_dir))
    if only in (None, "tenere"):
        tenere_found = False
        tenere_seen: set[str] = set()
        for tenere_dir in (
            home / ".config" / "tenere",
            home / ".local" / "share" / "tenere",
            home / "Library" / "Application Support" / "tenere",
            home / "AppData" / "Roaming" / "tenere",
        ):
            if tenere_dir.is_dir():
                tenere_key = str(tenere_dir.resolve()).casefold()
                if tenere_key in tenere_seen:
                    continue
                tenere_seen.add(tenere_key)
                tenere_found = True
                targets.extend(iter_tenere_targets(tenere_dir))
        if not tenere_found:
            print(f"note: {home / '.config' / 'tenere'} not found, skipped", file=sys.stderr)
    if only in (None, "smartcat"):
        smartcat_dir = home / ".config" / "smartcat"
        if smartcat_dir.is_dir():
            targets.extend(iter_smartcat_targets(smartcat_dir))
        else:
            print(f"note: {smartcat_dir} not found, skipped", file=sys.stderr)
    if only in (None, "konsolai"):
        konsolai_dir = home / ".config" / "konsolai"
        if konsolai_dir.is_dir():
            targets.extend(iter_konsolai_targets(konsolai_dir))
        else:
            print(f"note: {konsolai_dir} not found, skipped", file=sys.stderr)
    if only in (None, "lemonpie"):
        lemonpie_found = False
        for lemonpie_config, lemonpie_sessions in (
            (home / ".config" / "lemonpie", home / ".local" / "share" / "lemonpie" / "sessions"),
            (
                home / "Library" / "Application Support" / "lemonpie",
                home / "Library" / "Application Support" / "lemonpie" / "sessions",
            ),
        ):
            if lemonpie_config.is_dir() or lemonpie_sessions.is_dir():
                lemonpie_found = True
                targets.extend(iter_lemonpie_targets(lemonpie_config, lemonpie_sessions))
        if not lemonpie_found:
            print(f"note: {home / '.config' / 'lemonpie'} not found, skipped", file=sys.stderr)
    if only in (None, "yaicli"):
        yaicli_config = home / ".config" / "yaicli" / "config.ini"
        yaicli_history = home / ".yaicli_history"
        if yaicli_config.is_file() or yaicli_history.is_file():
            targets.extend(iter_yaicli_targets(home))
        else:
            print(f"note: {yaicli_config} not found, skipped", file=sys.stderr)
    if only in (None, "parllama"):
        parllama_dir = home / ".parllama"
        if parllama_dir.is_dir():
            targets.extend(iter_parllama_targets(parllama_dir))
        else:
            print(f"note: {parllama_dir} not found, skipped", file=sys.stderr)
    if only in (None, "langflow"):
        langflow_dir = home / ".langflow"
        if langflow_dir.is_dir():
            targets.extend(iter_langflow_targets(langflow_dir))
        else:
            print(f"note: {langflow_dir} not found, skipped", file=sys.stderr)
    if only in (None, "n8n"):
        n8n_dir = home / ".n8n"
        if n8n_dir.is_dir():
            targets.extend(iter_n8n_targets(n8n_dir))
        else:
            print(f"note: {n8n_dir} not found, skipped", file=sys.stderr)
    if only in (None, "kaggle"):
        kaggle_dir = home / ".kaggle"
        if kaggle_dir.is_dir():
            targets.extend(iter_kaggle_targets(kaggle_dir))
        else:
            print(f"note: {kaggle_dir} not found, skipped", file=sys.stderr)
    if only in (None, "atomic-agent"):
        atomic_dir = home / ".atomic-agent"
        if atomic_dir.is_dir():
            targets.extend(iter_atomic_agent_targets(atomic_dir))
        else:
            print(f"note: {atomic_dir} not found, skipped", file=sys.stderr)
    if only in (None, "tabnine"):
        tabnine_dir = home / ".tabnine"
        if tabnine_dir.is_dir():
            targets.extend(iter_tabnine_targets(tabnine_dir))
        else:
            print(f"note: {tabnine_dir} not found, skipped", file=sys.stderr)
    if only in (None, "nodered"):
        nodered_dir = home / ".node-red"
        if nodered_dir.is_dir():
            targets.extend(iter_nodered_targets(nodered_dir))
        else:
            print(f"note: {nodered_dir} not found, skipped", file=sys.stderr)
    if only in (None, "flowise"):
        flowise_dir = home / ".flowise"
        if flowise_dir.is_dir():
            targets.extend(iter_flowise_targets(flowise_dir))
        else:
            print(f"note: {flowise_dir} not found, skipped", file=sys.stderr)
    if only in (None, "witsy"):
        witsy_found = False
        witsy_seen: set[str] = set()
        for witsy_dir in (
            home / ".config" / "Witsy",
            home / "Library" / "Application Support" / "Witsy",
            home / "AppData" / "Roaming" / "Witsy",
        ):
            if witsy_dir.is_dir():
                witsy_key = str(witsy_dir.resolve()).casefold()
                if witsy_key in witsy_seen:
                    continue
                witsy_seen.add(witsy_key)
                witsy_found = True
                targets.extend(iter_witsy_targets(witsy_dir))
        if not witsy_found:
            print(f"note: {home / '.config' / 'Witsy'} not found, skipped", file=sys.stderr)
    if only in (None, "msty"):
        msty_found = False
        msty_seen: set[str] = set()
        for msty_dir in (
            home / ".config" / "Msty",
            home / "Library" / "Application Support" / "Msty",
            home / "AppData" / "Roaming" / "Msty",
        ):
            if msty_dir.is_dir():
                msty_key = str(msty_dir.resolve()).casefold()
                if msty_key in msty_seen:
                    continue
                msty_seen.add(msty_key)
                msty_found = True
                targets.extend(iter_msty_targets(msty_dir))
        if not msty_found:
            print(f"note: {home / '.config' / 'Msty'} not found, skipped", file=sys.stderr)
    if only in (None, "devin"):
        devin_found = False
        devin_seen: set[str] = set()
        for devin_dir in (
            home / ".config" / "devin",
            home / ".local" / "share" / "devin",
            home / ".devin-sdk",
            home / "AppData" / "Roaming" / "devin",
        ):
            if devin_dir.is_dir():
                devin_key = str(devin_dir.resolve()).casefold()
                if devin_key in devin_seen:
                    continue
                devin_seen.add(devin_key)
                devin_found = True
                targets.extend(iter_devin_targets(devin_dir))
        if not devin_found:
            print(f"note: {home / '.config' / 'devin'} not found, skipped", file=sys.stderr)
    if only in (None, "nanocoder"):
        nanocoder_found = False
        nanocoder_seen: set[str] = set()
        for nanocoder_dir in (
            home / ".config" / "nanocoder",
            home / ".local" / "share" / "nanocoder",
            home / "Library" / "Preferences" / "nanocoder",
            home / "Library" / "Application Support" / "nanocoder",
            home / "AppData" / "Roaming" / "nanocoder",
        ):
            if nanocoder_dir.is_dir():
                nanocoder_key = str(nanocoder_dir.resolve()).casefold()
                if nanocoder_key in nanocoder_seen:
                    continue
                nanocoder_seen.add(nanocoder_key)
                nanocoder_found = True
                targets.extend(iter_nanocoder_targets(nanocoder_dir))
        for legacy_file in (
            home / ".agents.config.json",
            home / ".nanocoder-preferences.json",
        ):
            if legacy_file.is_file():
                nanocoder_found = True
                targets.append(legacy_file)
        if not nanocoder_found:
            print(f"note: {home / '.config' / 'nanocoder'} not found, skipped", file=sys.stderr)
    if only in (None, "khoj"):
        khoj_dir = home / ".khoj"
        if khoj_dir.is_dir():
            targets.extend(iter_khoj_targets(khoj_dir))
        else:
            print(f"note: {khoj_dir} not found, skipped", file=sys.stderr)
    if only in (None, "elia"):
        elia_config = home / ".config" / "elia"
        elia_data = home / ".local" / "share" / "elia"
        if elia_config.is_dir() or elia_data.is_dir():
            targets.extend(iter_elia_targets(elia_config, elia_data))
        else:
            print(f"note: {elia_data} not found, skipped", file=sys.stderr)
    if only in (None, "chatgptcli"):
        chatgptcli_dir = home / ".chatgpt-cli"
        if chatgptcli_dir.is_dir():
            targets.extend(iter_chatgptcli_targets(chatgptcli_dir))
        else:
            print(f"note: {chatgptcli_dir} not found, skipped", file=sys.stderr)
    if only in (None, "mel"):
        mel_found = False
        for mel_config, mel_data in (
            (home / ".mel", home / ".local" / "share" / "mel"),
            (home / "AppData" / "Roaming" / "mel" / "config", home / "AppData" / "Roaming" / "mel"),
        ):
            if mel_config.is_dir() or mel_data.is_dir():
                mel_found = True
                targets.extend(iter_mel_targets(mel_config, mel_data))
        if not mel_found:
            print(f"note: {home / '.local' / 'share' / 'mel'} not found, skipped", file=sys.stderr)
    if only in (None, "chatblade"):
        chatblade_found = False
        chatblade_config_seen = False
        for cb_cache in (home / ".cache" / "chatblade", home / "Library" / "Caches" / "chatblade"):
            cb_config = home / ".config" / "chatblade"
            if cb_cache.is_dir() or (not chatblade_config_seen and cb_config.is_dir()):
                chatblade_found = True
                targets.extend(iter_chatblade_targets(cb_cache, None if chatblade_config_seen else cb_config))
                chatblade_config_seen = True
        if not chatblade_found:
            print(f"note: {home / '.cache' / 'chatblade'} not found, skipped", file=sys.stderr)
    if only in (None, "mem0"):
        mem0_dir = home / ".mem0"
        if mem0_dir.is_dir():
            targets.extend(iter_mem0_targets(mem0_dir))
        else:
            print(f"note: {mem0_dir} not found, skipped", file=sys.stderr)

    for path in targets:
        try:
            relative_path = path.relative_to(home).as_posix()
        except ValueError:
            relative_path = path.as_posix()
        per_pattern, skip_reason = scan_file(
            path, relative_path, baseline, recorded,
            path in netrc_files, path in kafkactl_files, path in dbeaver_files,
        )
        if skip_reason is not None:
            files_unscanned[skip_reason] += 1
            continue
        files_scanned += 1
        for name, info in per_pattern.items():
            findings.append(
                {
                    "path": str(path),
                    "pattern": name,
                    "count": info["count"],
                    "samples": info["samples"],
                }
            )
    findings.sort(key=lambda f: (f["path"], f["pattern"]))
    return findings, files_scanned, files_unscanned


def load_baseline(path: Path) -> set[tuple[str, str, str]]:
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("unsupported or missing baseline version")
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise ValueError("baseline findings must be a list")
    result: set[tuple[str, str, str]] = set()
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not entry["path"]
            or not isinstance(entry.get("pattern"), str)
            or not entry["pattern"]
            or not isinstance(entry.get("sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is None
        ):
            raise ValueError("invalid baseline finding")
        result.add((entry["path"], entry["pattern"], entry["sha256"]))
    return result


def print_human(
    findings: list[dict], files_scanned: int, files_unscanned: dict[str, int],
    baseline_applied: bool = False,
) -> None:
    unscanned = (
        f"{files_unscanned['oversized']} oversized, "
        f"{files_unscanned['read_error']} unreadable"
    )
    if not findings:
        message = "No new secret-like leftovers found." if baseline_applied else "No secret-like leftovers found."
        print(
            f"{message} ({files_scanned} files scanned; "
            f"{unscanned} files not scanned)"
        )
        return
    total = sum(f["count"] for f in findings)
    n_files = len({f["path"] for f in findings})
    print(
        f"Summary: {total} secret-like leftover(s) in {n_files} file(s). "
        f"({files_scanned} files scanned; {unscanned} files not scanned)"
    )
    current_path = None
    for f in findings:
        if f["path"] != current_path:
            current_path = f["path"]
            print(f"\n{current_path}")
        samples = ", ".join(f["samples"])
        print(f"  [{f['pattern']}] x{f['count']}: {samples}")
    print(
        f"\n{total} secret-like leftover(s) in {n_files} "
        f"file(s). ({files_scanned} files scanned; {unscanned} files not scanned)"
    )
    print("Values are masked. This tool is read-only and never modifies the files above.")
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["pattern"]] = counts.get(f["pattern"], 0) + f["count"]
    print("\nFindings by pattern:")
    for pattern, count in sorted(counts.items()):
        print(f"  {pattern}: {count}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trace-leftover",
        description=(
            "Read-only scanner for secret-like leftovers in AI agent session "
            "records (Codex CLI / Claude Code / Gemini CLI / Antigravity CLI / "
            "Grok Build / Cursor / Aider / Mem0 / OpenCode / Continue). Masked output, "
            "fully offline."
        ),
    )
    parser.add_argument(
        "--home",
        type=Path,
        default=Path.home(),
        help="Home directory to scan (default: current user's home).",
    )
    only_argument = parser.add_argument(
        "--only",
        choices=["codex", "claude", "gemini", "antigravity", "grok", "cursor", "claude-mem", "aider", "mem0", "opencode", "continue", "modal", "opencommit", "aicommits", "aicommit2", "howtfdoi", "claude-code-router", "shell-ai", "ai-shell", "huggingface", "copilot", "kiro", "windsurf", "goose", "amp", "qwen", "crush", "llm", "cline", "factory", "aichat", "vibe", "pi", "kimi", "openhands", "amazonq", "shellgpt", "gptme", "mods", "fabric", "kilo", "augment", "openinterpreter", "zed", "tabby", "lmstudio", "jan", "roo", "anythingllm", "clineext", "cherry", "kiloext", "claudedesktop", "openwebui", "gpt4all", "ollama", "oterm", "chatbox", "elia", "chatgptcli", "mel", "chatblade", "mentat", "tgpt", "hermes", "yottacode", "iflow", "codebuddy", "anixcode", "shellix", "k8sgpt", "cody", "void", "qoder", "trae", "kiro-ide", "plandex", "deepchat", "sillytavern", "textgen", "letta", "tenere", "smartcat", "konsolai", "lemonpie", "yaicli", "parllama", "khoj", "nanocoder", "devin", "msty", "witsy", "flowise", "langflow", "n8n", "nodered", "tabnine", "atomic-agent", "kaggle", "wandb", "clearml", "comet", "mlflow", "terraform", "pulumi", "cloudmonkey", "doctl", "supabase", "netlify", "wrangler", "vercel", "railway", "flyctl", "neon", "hcloud", "linode", "vultr", "ionosctl", "stackit", "aliyun", "yc", "kubeconfig", "upctl", "exoscale", "scaleway", "aws", "tccli", "azure", "gcloud", "oci", "vault", "openstack", "npm", "pnpm", "yarn", "hexpm", "leiningen", "pypirc", "rubygems", "nuget", "cargo", "glab", "stripe-cli", "sentry-cli", "composer", "gh-cli", "hub-cli", "snyk", "circleci", "wakatime", "jfrog", "expo", "aiven", "balena", "confluent", "twilio", "fastly", "okta", "salesforce", "civo", "contentful", "dbt", "sanity", "appwrite", "convex", "datadog", "tea", "buildkite", "travis-ci", "concourse", "rancher", "render", "stellar", "ipfs", "grafanactl", "hut", "ecctl", "infracost", "lacework", "ovh", "temporal", "pinecone", "ibmcloud", "b2", "transifex", "sbt", "ivy-credentials", "cloudfoundry", "pachyderm", "newrelic", "gitlab-runner", "slack-cli", "ldcli", "xata", "hubspot", "cassandra", "clickhouse", "sops", "ngrok", "doppler", "pscale", "turso", "firebase", "databricks", "influxdb", "snowflake", "rclone", "docker", "podman", "helm", "argocd", "ansible", "prefect", "s3cmd", "minio-mc", "atlascli", "mysql", "pgpass", "git-credentials", "maven", "gradle", "poetry", "boto", "mercurial", "subversion", "wgetrc", "msmtp", "fetchmail", "mutt", "offlineimap", "mbsync", "mpop", "getmail", "aerc", "pidgin", "weechat", "irssi", "hexchat", "filezilla", "lftp", "mcabber", "quassel", "profanity", "psi", "ncftp", "gftp", "znc", "sitecopy", "davfs2", "aria2", "deluge", "sabnzbd", "nzbget", "sonarr", "syncthing", "jackett", "qbittorrent", "transmission", "tautulli", "bazarr", "radarr", "lidarr", "prowlarr", "readarr", "mylar3", "whisparr", "lazylibrarian", "headphones", "sickchill", "couchpotato", "medusa", "plex", "navidrome", "nzbhydra", "autobrr", "notifiarr", "glances", "komga", "listenarr", "jellyseerr", "kavita", "overseerr", "gallerydl", "authinfo", "newsboat", "himalaya", "signal", "borgmatic", "bitcoin", "akamai"],
        default=None,
        help="Scan only one agent's records.",
    )
    only_argument.choices.append("semgrep")
    only_argument.choices.append("coursier")
    only_argument.choices.append("toot")
    only_argument.choices.append("legendary")
    only_argument.choices.append("obsstudio")
    only_argument.choices.append("neomutt")
    only_argument.choices.append("netrc")
    only_argument.choices.append("mailrc")
    only_argument.choices.append("clash")
    only_argument.choices.append("kafkactl")
    only_argument.choices.append("kodi")
    only_argument.choices.append("conda")
    only_argument.choices.append("nix")
    only_argument.choices.append("cdsapi")
    only_argument.choices.append("ecmwfapi")
    only_argument.choices.append("twurl")
    only_argument.choices.append("cmus")
    only_argument.choices.append("yt-dlp")
    only_argument.choices.append("mycli")
    only_argument.choices.append("pgcli")
    only_argument.choices.append("harlequin")
    only_argument.choices.append("sq")
    only_argument.choices.append("usql")
    only_argument.choices.append("meli")
    only_argument.choices.append("senpai")
    only_argument.choices.append("sylpheed")
    only_argument.choices.append("slrn")
    only_argument.choices.append("tin")
    only_argument.choices.append("pan")
    only_argument.choices.append("bip")
    only_argument.choices.append("httpie")
    only_argument.choices.append("xh")
    only_argument.choices.append("pip")
    only_argument.choices.append("uv")
    only_argument.choices.append("dart-pub")
    only_argument.choices.append("dockercfg")
    only_argument.choices.append("bunfig")
    only_argument.choices.append("hasura")
    only_argument.choices.append("okteto")
    only_argument.choices.append("cbsh")
    only_argument.choices.append("cloudflared")
    only_argument.choices.append("remmina")
    only_argument.choices.append("dbeaver")
    only_argument.choices.append("sentinelhub")
    only_argument.choices.append("mpd")
    only_argument.choices.append("ncmpc")
    only_argument.choices.append("ncmpcpp")
    only_argument.choices.append("pianobar")
    only_argument.choices.append("vdirsyncer")
    only_argument.choices.append("curlrc")
    only_argument.choices.append("taskwarrior")
    only_argument.choices.append("poezio")
    only_argument.choices.append("fdm")
    only_argument.choices.append("sublime-music")
    only_argument.choices.append("mopidy")
    only_argument.choices.append("mongosh")
    only_argument.choices.append("dbshell-history")
    only_argument.choices.append("flink-sql-history")
    only_argument.choices.append("impala-history")
    only_argument.choices.append("jboss-cli-history")
    only_argument.choices.append("ksh-history")
    only_argument.choices.append("cbq-history")
    only_argument.choices.append("rabbitmqadmin")
    only_argument.choices.append("python-history")
    only_argument.choices.append("bpython-history")
    only_argument.choices.append("ptpython-history")
    only_argument.choices.append("node-history")
    only_argument.choices.append("bun-repl-history")
    only_argument.choices.append("deno-repl-history")
    only_argument.choices.append("irb-history")
    only_argument.choices.append("julia-history")
    only_argument.choices.append("r-history")
    only_argument.choices.append("pry-history")
    only_argument.choices.append("yacas-history")
    only_argument.choices.append("qalc-history")
    only_argument.choices.append("csi-history")
    only_argument.choices.append("gosh-history")
    only_argument.choices.append("hy-history")
    only_argument.choices.append("macaulay2-history")
    only_argument.choices.append("ksql-history")
    only_argument.choices.append("pig-history")
    only_argument.choices.append("singular-history")
    only_argument.choices.append("numbat-history")
    only_argument.choices.append("idris-history")
    only_argument.choices.append("gore-history")
    only_argument.choices.append("gambit-history")
    only_argument.choices.append("hilbish-history")
    only_argument.choices.append("osh-history")
    only_argument.choices.append("ion-history")
    only_argument.choices.append("basex-history")
    only_argument.choices.append("rakudo-history")
    only_argument.choices.append("litecli-history")
    only_argument.choices.append("aws-shell-history")
    only_argument.choices.append("osquery-history")
    only_argument.choices.append("bendsql-history")
    only_argument.choices.append("orientdb-history")
    only_argument.choices.append("isql-history")
    only_argument.choices.append("taos-history")
    only_argument.choices.append("kuzu-history")
    only_argument.choices.append("athenacli-history")
    only_argument.choices.append("vcli-history")
    only_argument.choices.append("babashka-history")
    only_argument.choices.append("lftp-history")
    only_argument.choices.append("sqsh-history")
    only_argument.choices.append("sqlite-history")
    only_argument.choices.append("fish-history")
    only_argument.choices.append("nushell-history")
    only_argument.choices.append("elvish-history")
    only_argument.choices.append("tcsh-history")
    only_argument.choices.append("bash-history")
    only_argument.choices.append("zsh-history")
    only_argument.choices.append("xonsh-history")
    only_argument.choices.append("powershell-history")
    only_argument.choices.append("ipython-history")
    only_argument.choices.append("gdb-history")
    only_argument.choices.append("lldb-history")
    only_argument.choices.append("ammonite-history")
    only_argument.choices.append("psysh-history")
    only_argument.choices.append("atuin-history")
    only_argument.choices.append("mcfly-history")
    only_argument.choices.append("swipl-history")
    only_argument.choices.append("erlang-history")
    only_argument.choices.append("racket-history")
    only_argument.choices.append("chez-history")
    only_argument.choices.append("lein-repl-history")
    only_argument.choices.append("scilab-history")
    only_argument.choices.append("gremlin-history")
    only_argument.choices.append("gap-history")
    only_argument.choices.append("gp-history")
    only_argument.choices.append("crash-history")
    only_argument.choices.append("octave-history")
    only_argument.choices.append("ghci-history")
    only_argument.choices.append("groovysh-history")
    only_argument.choices.append("php-history")
    only_argument.choices.append("psql")
    only_argument.choices.append("redis-cli")
    only_argument.choices.append("iredis-history")
    only_argument.choices.append("valkey-history")
    only_argument.choices.append("henplus-history")
    only_argument.choices.append("sybase-isql-history")
    only_argument.choices.append("tclsh-history")
    only_argument.choices.append("xmaxima-history")
    only_argument.choices.append("gnuplot-history")
    only_argument.choices.append("arangosh-history")
    only_argument.choices.append("code-server")
    only_argument.choices.append("bazaar")
    only_argument.choices.append("cvs")
    only_argument.choices.append("flexget")
    only_argument.choices.append("duckdb")
    only_argument.choices.append("mysql-history")
    only_argument.choices.append("pgservice")
    only_argument.choices.append("snowsql")
    only_argument.choices.append("snowsql-history")
    only_argument.choices.append("mariadb-history")
    only_argument.choices.append("clickhouse-history")
    only_argument.choices.append("cqlsh-history")
    only_argument.choices.append("beeline-history")
    only_argument.choices.append("sqlline-history")
    only_argument.choices.append("impala-shell")
    only_argument.choices.append("cypher-shell-history")
    only_argument.choices.append("vsql-history")
    only_argument.choices.append("cockroach-history")
    only_argument.choices.append("trino-history")
    only_argument.choices.append("presto-history")
    only_argument.choices.append("scala-history")
    only_argument.choices.append("clj-history")
    only_argument.choices.append("utop-history")
    only_argument.choices.append("guile-history")
    only_argument.choices.append("pgcli-history")
    only_argument.choices.append("hive-history")
    only_argument.choices.append("iotdb-history")
    only_argument.choices.append("mclient-history")
    only_argument.choices.append("mssqlcli-history")
    only_argument.choices.append("mycli-history")
    only_argument.choices.append("usql-history")
    only_argument.choices.append("mysqlsh-history")
    only_argument.choices.append("influx-history")
    only_argument.choices.append("spotifyd")
    only_argument.choices.append("opennebula")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit findings as JSON.",
    )
    baseline_options = parser.add_mutually_exclusive_group()
    baseline_options.add_argument(
        "--baseline", type=Path, help="Show only findings absent from this baseline JSON file."
    )
    baseline_options.add_argument(
        "--write-baseline", type=Path, help="Save findings to a new baseline JSON file."
    )
    args = parser.parse_args(argv)

    home = args.home.expanduser()
    if not home.is_dir():
        print(f"error: home directory not found: {home}", file=sys.stderr)
        return 2

    baseline = None
    if args.baseline is not None:
        try:
            baseline = load_baseline(args.baseline.expanduser())
        except (OSError, UnicodeError, ValueError) as exc:
            print(f"error: cannot read baseline: {exc}", file=sys.stderr)
            return 2
    recorded: set[tuple[str, str, str]] | None = set() if args.write_baseline is not None else None
    findings, files_scanned, files_unscanned = run(home, args.only, baseline, recorded)

    if args.write_baseline is not None:
        data = {
            "version": 1,
            "findings": [
                {"path": path, "pattern": pattern, "sha256": digest}
                for path, pattern, digest in sorted(recorded)
            ],
        }
        try:
            with args.write_baseline.expanduser().open("x", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.write("\n")
        except (OSError, UnicodeError) as exc:
            print(f"error: cannot write baseline: {exc}", file=sys.stderr)
            return 2

    if args.json:
        payload = {
            "home": str(home),
            "files_scanned": files_scanned,
            "files_unscanned": files_unscanned,
            "total_findings": sum(f["count"] for f in findings),
            "findings": findings,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_human(findings, files_scanned, files_unscanned, baseline is not None)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
