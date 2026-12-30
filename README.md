# security-txt-auditor

Free, zero-dependency (Python stdlib only) tool from [Errant Solutions](https://errant.solutions).

Audits a domain's `robots.txt` and `security.txt` (RFC 9116) for common misconfigurations:

**robots.txt**
- missing entirely
- present but empty
- references a `Sitemap:` that 404s
- accidentally contains `Disallow: /` (blocks all crawlers site-wide — often a leftover
  staging config)

**security.txt** (checked at `/.well-known/security.txt`, the RFC 9116 location, falling back
to the legacy `/security.txt`)
- missing entirely (WARN: no disclosed vulnerability-reporting contact)
- served as something other than `text/plain`, or without `charset=utf-8`
- missing `Contact:`, or values that aren't `mailto:` / `https:` / `tel:` URIs, plus a note
  when contact is email-only or web-only
- missing `Expires:`, repeated, not an RFC 3339 date-time with a timezone
  (e.g. `2027-01-01T00:00:00Z`), already passed, or more than a year out (RFC 9116
  recommends under a year)
- `Canonical:` missing (informational) or not matching the URL the file was served from
- `Policy:` / `Encryption:` / `Acknowledgments:` / `Hiring:` / `Canonical:` links that are
  `http://` or don't answer 200 (`--no-url-checks` skips fetching them)
- an OpenPGP cleartext signature is detected and the signed part is what gets parsed
  (the signature itself isn't verified); unsigned files get an informational note
- unknown fields, and a file only found at the legacy location (informational)

## Install

```sh
pipx install security-txt-auditor                                                              # from PyPI; puts `security-txt-auditor` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/security-txt-auditor.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/security-txt-auditor.git@v1.4.0  # a pinned release
brew install canutethegreat/errant-tools/security-txt-auditor   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/security-txt-auditor                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.7+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/security-txt-auditor.py && python3 security-txt-auditor.py --help`.
Every [release](https://git.canutethegreat.com/CanuteTheGreat/security-txt-auditor/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```
security-txt-auditor example.com [example2.com ...]
security-txt-auditor --json example.com                # machine-readable
security-txt-auditor --fail-on low example.com         # strictest CI gate
security-txt-auditor --timeout 5 example.com           # give up on a request after 5 s
security-txt-auditor --quiet example.com               # exit code only
```

Python 3.7+. With no arguments it prints the help on stderr and exits 2.

### `--fail-on high|medium|low|never` (default `medium`)

Every finding has a level (ERROR, WARN, INFO, OK) and, in `--json`, a `severity`:

| `--fail-on` | exit 1 when there is | old value, same exit code |
|---|---|---|
| `high` | a WARN that says the disclosure channel is missing or stale: no security.txt, no `Contact:`, no `Expires:`, `Expires` passed | |
| `medium` (default) | any WARN | `warn` |
| `low` | any WARN or INFO | `info` |
| `never` | nothing (always 0 for findings) | `never` |

`warn` and `info` are still accepted and give exactly the exit codes they gave before 1.4.0.
A target that cannot be reached (ERROR) is not a finding level: it gives exit 2 whatever `--fail-on` says.

### `--timeout SECONDS` (default 10)

The time one HTTPS request may take before it counts as unreachable.

Exit codes (the Errant Solutions CLI standard, see [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)):

| Code | Meaning |
|---|---|
| 0 | nothing at or above `--fail-on` (default `medium`; `warn`, `info` and `never` also accepted) |
| 1 | at least one finding at or above `--fail-on` |
| 2 | bad usage; also (legacy, kept so existing scripts keep working) a target couldn't be reached and nothing else failed the gate; then one stderr line says `exit 2 (legacy: unreachable target)` |
| 3 | unexpected runtime error (one `error:` line on stderr) |

The standard code for an unreachable target is 3; legacy codes are removed in the next major version, not before 2027-07-01.

`--json` prints one object with `schema_version` (currently 1), `tool`, `version`, `exit_code`, `fail_on`
and `results`; its JSON Schema is [schema/security-txt-auditor.schema.json](schema/security-txt-auditor.schema.json).
`--quiet` (`-q`) prints nothing on stdout, so the exit code is the whole answer. Errors always go to stderr.

No API keys, no signup, no third-party services involved: it only talks to the
target's own web server. Source is MIT-licensed; read it before you run it against
anything you don't own.

## Pay what you want

If this saved you time: https://errant.solutions (payment link on the site).
