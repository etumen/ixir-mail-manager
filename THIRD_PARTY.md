# Third-party software and references

Ixir Mail Manager is licensed under AGPL-3.0-only. The integration code is original and targets the published HTTP APIs.

## Technical references

| Reference | License | What informed this project |
| --- | --- | --- |
| [Mailcowctl](https://github.com/elcamino/mailcowctl) | GPL-3.0-or-later | Direct API operations for domains, mailboxes and aliases. GPLv3 section 13 permits combining GPLv3 and AGPLv3 components under its conditions. No source was incorporated. |
| [Terraform Provider for Mailcow](https://github.com/l-with/terraform-provider-mailcow) | MIT | Explicit inputs and reading current provider state before an update. MIT permits reuse with preservation of its notices. No source was incorporated. |
| [MWA](https://github.com/Paul1404/mwa) | MIT | Separate preview and apply steps with a recorded outcome. No source was incorporated. |

API specifications: [Mailcow OpenAPI v1](https://github.com/mailcow/mailcow-dockerized/blob/master/data/web/api/openapi.yaml) and [Cloudflare DNS v4](https://developers.cloudflare.com/api/resources/dns/subresources/records/). The installed Mailcow publishes its own version of the specification at `/api`.

## Distributed dependencies

- Go 1.27.4 standard library, BSD-style license.
- HTMX 4.0.2, 0BSD. The upstream distribution and notice are in `web/static`.
- Tailwind CSS 4.3.5, MIT. The compiled stylesheet and notice are in `web/static`.
- modernc.org/sqlite v1.64.0, BSD-3-Clause, using SQLite 3.54.1, public domain. Go dependencies are recorded in `go.mod` and verified against `go.sum`. License notices for the bundled toolchain and Go modules are included with release archives.

Node.js is used by CI to query the npm advisory database for the pinned browser dependencies. The frontend lockfile does not affect the server build or runtime.
