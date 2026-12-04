# Ixir Mail Manager

A standalone Mailcow and Cloudflare management console with Turkish and English interfaces. The Go executable embeds HTMX, Tailwind CSS and SQLite. The server runs without Node.js, Go or a separate database service.

[English installation](docs/install.en.md) · [Türkçe kurulum](docs/kurulum.tr.md) · [Third-party software](THIRD_PARTY.md)

## v0.10.0

- Editable mailbox templates in Settings. Selecting a template fills the quota and status for a new mailbox.

- Mailbox and SMTP application passwords accept eight or more characters, subject to the Mailcow password policy. Validation errors identify the field and retain non-secret form values.

- Administrator passwords accept at least eight characters and can be changed in Settings, with current-password verification and session revocation.

- Mailcow host CPU, RAM, mail storage and container status. Domain, mailbox and queue totals, DNS lookups and verified SMTP TLS checks.
- Create and edit Mailcow domains, mailboxes and forwarding aliases. Change mailbox quota, credentials and access state.
- Preview MX, SPF, DKIM and DMARC changes against the active Cloudflare zone. Apply approved changes with a single-use, session-bound preview and a subsequent state check.
- Create SMTP-only Mailcow app passwords and send an individual test message over verified STARTTLS or implicit TLS.
- Read Postfix queue and delivery errors, Rspamd statistics and quarantine metadata. View the local administrator audit history.
- Single administrator, SQLite-backed sessions, encrypted provider credentials, light and dark themes and responsive layouts. Upstream writes default to disabled.

## Development

Use Go **1.27.4** and set `GOTOOLCHAIN=local`. The bundled driver is **modernc.org/sqlite v1.64.0**, using **SQLite 3.54.1**. The API adapters use **Mailcow REST v1** and **Cloudflare REST v4**. Committed assets are built with **Tailwind CSS 4.3.5** and ship **HTMX 4.0.2**. For stylesheet changes, run `make assets` with the Tailwind 4.3.5 standalone CLI.

```sh
make test
go test -race ./...
make release
```

CI builds both Linux packages and the source archive with SHA-256 checksums. Publish the verified artifact set from the successful workflow run as a tagged GitHub Release. See the installation guides for the first-use walkthrough and the deployment boundary.

License: AGPL-3.0-only.
