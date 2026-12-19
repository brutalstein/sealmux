# SSH servers and personal records

Status: approved by the owner on 2026-12-19, with the additions in "Least effort for the owner".
macOS is out of scope for testing this change.

Items marked **[call]** were settled by the author of this document, not by the owner.

## Intent

SealMux today is useful for services that have an HTTP API. The owner also wants it to hold things
no provider covers, and to let AI agents work with them. The first use is the owner's project on an
Oracle Cloud server: an agent should be able to work on that server with full root rights while the
SSH key stays in the vault.

## Goals

1. Store an SSH server (address, user, key or password) and let agents run commands on it as root.
2. Store free-form personal records with any fields. Every field is secret. Agents use values through
   SealMux and never read them.
3. Keep the existing promise: an agent never receives a secret value, and every use is audited.
4. Ask as little as possible from the owner: paste the secret, and SealMux and the agent do the rest.

## Non-goals

- Interactive shells, port forwarding, jump hosts, agent forwarding.
- File attachments and binary records.
- Filling web forms with record values. Each browser action runs in a fresh page today, so a filled
  form cannot be submitted by a later action.
- Asking for approval before each command. The owner wants agents to work without prompts.

## Anti-goals

- A private key or password written to disk, placed in argv, or shown to an agent.
- An agent choosing the host it connects to.
- A tool that lets an agent without file access read or write files on the owner's computer.

## Approaches

| Approach | Trade-off |
| :--- | :--- |
| **A. SealMux connects itself (`russh`)** — picked by the owner | Key stays in memory, password login works, output is masked, every command is audited, the kill-switch applies. Costs one new dependency. |
| B. SealMux runs the system `ssh` program | No SSH library and `~/.ssh/config` keeps working. The key needs a temporary file or a helper, and password login is awkward. |
| C. SealMux only serves the key as an `ssh-agent` | Agents use plain `ssh`, `scp` and `git`. Commands are not audited, output is not masked, and other local programs can use the key. |

Personal records extend the existing `kv_bundle` kind. A second vault would duplicate encryption,
recovery and the UI for no gain.

## Design

### Least effort for the owner

- `sealmux paste` stores whatever is on the clipboard and clears it. It recognises provider API keys, TOTP
  URIs, SSH private keys, `NAME=value` or `Label: value` lists and free text, without any network call.
  `--from-stdin` and `--from-file` are alternatives. `sealmux add` is unchanged.
- It picks a name itself and never overwrites: a taken name gets a number (`record_2`). Names and field
  labels are visible to agents, so they are built only from known words (`address`, `phone`, `iban`, …) and
  `UPPER_SNAKE` names. Any other label becomes `field_1`. Nothing from the pasted text leaks into a name.
- `sealmux ssh add <alias>` reads address, user, port and key file from `~/.ssh/config`.
  `sealmux ssh add user@host` takes the key from `--key-file` or the clipboard, or asks for a password.
- Agents tidy up: `smx_organize` gives an automatically named entry a better name and a description. It works
  only on entries that still carry the automatic name, so it cannot break or take over an existing one.
- Agents ask: `smx_request_credential` accepts `ssh` and `record` as provider. `smx_request_access` asks for an
  existing record to be usable on a host or a server. The owner answers with one `sealmux approve <id>`.

### SSH server entry

New credential kind `ssh_server`. Encrypted payload: `host`, `port` (22), `username`, `private_key` and
`passphrase` or `password`, `sudo` (`off`, `passwordless`, `password`), `sudo_password`, `host_key`.

- Agents see the handle, kind and description only. They cannot override the host, and the host is removed from
  command output.
- The host may be an IP address or a private address. The SSRF rules exist because an agent chooses
  an HTTP target. Here only the owner does. **[call]**
- `sudo` defaults to `passwordless` unless the user is `root`, because the owner wants root access and cloud
  images are set up that way. The connection check at enrolment reports if it does not work. **[call]**
- After import, SealMux says that the original key file still exists and that an agent with a shell can
  read it. SealMux does not delete it. **[call]**

### Server identity

- On enrolment SealMux connects and compares the server key with `~/.ssh/known_hosts`. A match is pinned
  without a question. Otherwise the owner confirms the SHA-256 fingerprint once.
- An entry without a pinned identity is refused by agent tools until the owner confirms it with
  `sealmux test <handle>`.
- A different identity later means refusal before any login attempt, with a new `SMX-E####` code. Only
  the owner can accept the new one, again through `sealmux test`.

### Agent tools

`smx_ssh_exec { handle, command, stdin?, secret_env?, as_root?, timeout_secs? }` returns
`{ exit_code, stdout, stderr, truncated, timed_out }`.

- `as_root` defaults to true when the record has `sudo` enabled. Direct `root` logins need no sudo.
- The sudo password must never reach the command's own input, also when the server does not ask for it.
- Writing a file is `cat > path` with `stdin`. Reading is `cat path`. This works for root-owned files,
  which SFTP cannot do, and avoids a second dependency. **[call]**
- Timeout 60 s by default, 600 s at most. Input up to 1 MiB. Output uses the existing size shaping.
  **[call]**
- On timeout SealMux closes the channel and reports that the remote command may still be running.

- `secret_env` maps a variable name to `{{smx:record.field}}`, so a command can use a value the agent never
  sees. The value travels over the encrypted channel's input, not in the command line. The owner must have
  allowed that record on that server.

`smx_list_handles` also returns the description, the field names of records and the servers they may be used on.

All new tools go through `authorize_tool`, so the kill-switch, token scopes and rate limits apply.
`approval_tier = block` refuses. Existing agent tokens with `*` scopes can use the new tools at once.

### Masking and audit

- Output passes through the DLP scrubber. A private key is indexed whole and line by line, so reading
  a copy of it on the server is masked as well.
- `command` and `stdin` pass the outbound scan and are refused if they contain a vault secret.
- The audit entry holds the handle, host, exit code and the scrubbed command, cut at 500 characters.
  `stdin` is recorded by size only. **[call]**

### Personal records

- They use the existing `kv_bundle` kind. All fields are masked in everything an agent receives.
- A new record is usable nowhere. `InjectionPolicy` gains `allowed_servers`, which holds entry IDs so that a
  renamed or recreated entry never inherits a grant; hosts use `allowed_domains`.
- Granting a host to a record also allows its value in the request body for that host, because personal data is
  rarely sent in a header. The approval prompt says so.

### Owner commands and Web UI

- `sealmux ssh exec <handle> -- <command>`, `sealmux ssh put <handle> <local> <remote>` and
  `sealmux ssh get <handle> <remote> <local>`. These cover files too large for a tool call. They obey
  the kill-switch and are audited. `put` and `get` stream, with no size limit. **[call]**
- `sealmux test <handle>` logs in and runs `true`, with sudo when it is enabled.
- The Web UI gains a "Paste anything" box with the same recognition.

## Constraints

- Older SealMux versions fail to list a vault that contains an unknown kind. Going back to 0.2.2 after
  adding an `ssh_server` record breaks listing until the record is removed. The release notes must say so.
- `russh` is built with its `ring` backend, which the workspace already uses, not `aws-lc-rs`. Its
  minimum Rust version (1.89) equals ours.
- RSA keys need the `rsa` crate, which has had a timing advisory (RUSTSEC-2023-0071). Check its state
  for the resolved version and record the result before release.

## Residual risk

An agent with root can damage the server, and can send data from the server to other hosts. SealMux
cannot undo or prevent that. Masking recognises known encodings of vault secrets only; it does not know
secrets that live on the server. A record allowed on a server can be read by an agent that has root there and
transforms the value before printing it. Masking also skips values shorter than 8 characters.
`SECURITY_MODEL.md` and the approval prompt must state this.

## Verification

- Unit tests: payload round trip, old `kv_bundle` payloads, masking, recognition of pasted text, names that leak nothing,
  no overwrite on a taken name.
- Integration tests against an in-process `russh` server: key and password login, wrong, changed and
  missing host identity, sudo password not reaching the command, timeout, masking, kill-switch, token scope.
- One harmless read-only check (`id`, `uname -a`) on the owner's Oracle server, after the owner adds it.

## Left to the builder

Module layout, error codes, wording of prompts, and connection reuse (start with one connection per call).
