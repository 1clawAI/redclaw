# Privacy in the RedClaw CLI

The standalone CLI runs `scan`, `report`, `demo` and `engage` **locally**. It has
no usage analytics and never uploads findings to 1Claw on its own. **Local output
can still contain source code and conversation text**, and a CI runner may retain
that output even when you never write a report file.

This page describes the open-source CLI (AGPL-3.0). The
[1Claw hosted beta](SELF-HOSTING.md#how-the-1claw-hosted-beta-differs) adds its
own storage and access controls; for hosted runs, see the
[1Claw privacy notice](https://1claw.co/privacy) and ask the service operator
about access, retention and deletion. For a suspected security issue in RedClaw
itself, follow [SECURITY.md](SECURITY.md).

## Who receives data?

| Operation | Data flow |
| --- | --- |
| `scan`, or a static-analysis (SAST) `engage` | The reviewer reads files under the selected path locally. The walk honours `.gitignore` and `.redclawignore`, so excluded files are never read. **No source is sent to any model provider.** |
| `report` | Reads a local findings array (file or stdin) and prints a report. No network. |
| `demo` | Simulated agent plus a listener on the loopback interface. No external service, no API key. |
| Web / API / identity (DAST) `engage` | The targets you list receive requests — URLs, object IDs, headers and values derived from the credentials you supply — according to the plan (passive checks, optional active injection, OpenAPI-driven API and identity checks). |
| Network (`kind=net`) `engage` | The built-in probe opens rate-capped **TCP connections** to each `host:port` in the authorized CIDRs. It sends no payload beyond establishing the connection; the scanned hosts and any network in between can log the attempts and your runner's IP. |
| Agent (`agentred`) `engage` | The agent endpoint, and an optional tools endpoint, receive requests with the headers you configure. Messages can carry a planted canary token and its sink host. With an adaptive section (below), transcripts also go to a second model provider. |

Live web, network and agent runs require a build with the `http-target` and/or
`net-target` feature. Point them only at systems you own or are authorized to
test; use disposable test accounts, synthetic records and a unique test canary.

For web runs, RedClaw also runs **Nuclei** if it is installed on `PATH`,
best-effort and independent of the plan's `active` flag (if Nuclei is absent the
run stays passive). It passes target URLs on the command line, runs only the
non-intrusive template folders (from `/opt/nuclei-templates`, or `NUCLEI_TEMPLATES`),
writes results to a temporary `.jsonl` file, and attempts to delete that file
after reading it. Keep secrets out of URLs, and check temporary storage after an
interrupted run.

## When does a separate model see agent data?

An `agentred` plan can carry an `adaptive` section. With one present **and** a
non-empty `VENICE_API_KEY`, RedClaw drives the attack with a second, tool-calling
model — so agent data leaves your machine even when the target agent is local.
The default destination is `https://api.venice.ai/api/v1/chat/completions`;
`VENICE_ENDPOINT` changes who receives both the API key and the requests, and
`VENICE_MODEL` selects the model.

- The **first** request includes the objective (goal), the target's tool names
  and descriptions, the canary token and the sink host.
- **Later** requests also include the earlier adaptive messages, the target's
  replies, and any tool calls with their arguments — which may contain personal
  data or secrets.

Redaction applied to a report does **not** remove data already sent to the model.
To skip this transfer entirely, omit the `adaptive` section **or** leave
`VENICE_API_KEY` unset — with no key the adaptive pass is skipped (not an error),
and the fixed checks still run against the target. Review the provider's data-
handling terms before enabling an adaptive run.

## What gets saved?

- **Reports and findings.** `render_json` serializes the whole finding, including
  the `detail` field, which can hold file paths, line numbers, matched source
  text and agent transcripts. `render_markdown` **omits `detail`** and redacts
  every interpolated string. That difference matters when you choose which
  artifact to share — prefer Markdown, and review either format before sharing.
- **Streams and files.** By default a report goes to **stdout**. `engage --out`
  writes findings to a file. `--progress` writes events to **stderr**, which can
  include paths, hostnames and model explanations. Protect both streams, and the
  plan file itself, which can contain credentials.
- **Library storage (`redclaw-store`).** Applications that embed this crate with
  the SQLite backend encrypt **evidence blobs** with AES-256-GCM (content-addressed
  by the SHA-256 of their plaintext). The `engagements`, `runs`, `findings` and
  `checkpoints` tables are stored as **plaintext JSON**, without that encryption.
  The CLI does not use this store to encrypt report files.

The SPEC describes a 30-day evidence-retention floor and a hard-delete action, but
**the CLI does not automatically delete reports, logs or exported files after any
period** — remove them when they are no longer needed. (`redclaw-store` exposes a
blob hard-delete for library users.) Deleting local copies does not erase copies
held by the targets you scanned, a model provider, or your CI service, so set
access and expiry rules for plans, reports, logs, CI artifacts and backups, and
keep real plans, transcripts and reports out of public issues.
