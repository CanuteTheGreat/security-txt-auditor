#!/usr/bin/env python3
"""
security-txt-auditor -- free, zero-dependency tool from Errant Solutions
(https://errant.solutions)

Audits a domain's robots.txt and security.txt (RFC 9116) for common
misconfigurations.

  robots.txt:
    - missing (informational), present but empty, unexpected HTTP status
    - references a Sitemap that doesn't answer 200
    - disallows "/" for every crawler (often a leftover staging rule)

  security.txt (/.well-known/security.txt, falling back to legacy /security.txt):
    - missing entirely (no disclosed vulnerability-reporting contact)
    - served with a Content-Type other than text/plain, or without charset=utf-8
    - Contact: missing, or not a mailto:/https:/tel: URI; email-only/web-only notes
    - Expires: missing, more than once, not RFC 3339 with a timezone, already
      passed, or more than a year out (RFC 9116 recommends less than a year)
    - Canonical: missing (informational) or none of them matches the URL the file
      was actually served from
    - Encryption/Policy/Acknowledgments/Hiring/Canonical https:// URLs that don't
      answer 200, or http:// URLs (must be https)
    - OpenPGP cleartext signature present (reported; the signature itself is not
      verified) or absent (informational); fields are read from the signed part
    - unknown fields (informational)
    - only found at the legacy /security.txt location (informational)

Usage:
    security-txt-auditor [--json] [--quiet] [--fail-on high|medium|low|never] [--timeout SECONDS]
                         example.com [example2.com ...]

Exit codes (docs/CLI-STANDARD.md): 0 = nothing at or above --fail-on (default:
medium), 1 = at least one such finding, 2 = usage error, or (legacy, kept) a
target could not be reached and nothing else failed the gate, 3 = unexpected
runtime error. --json prints one object with schema_version, tool, version and
exit_code; --quiet prints nothing on stdout. No API keys, no third-party
services: plain HTTPS requests to the target's own web server.
"""

__version__ = "1.4.0"

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

UA = "Mozilla/5.0 (compatible; security-txt-auditor/%s; +https://errant.solutions)" % __version__
TIMEOUT = 10
LEVELS = ("ERROR", "WARN", "INFO", "OK")
FAIL_ON_ALIASES = {"warn": "medium", "info": "low"}  # the old --fail-on values: same exit codes as before
KNOWN_FIELDS = {"acknowledgments", "canonical", "contact", "encryption", "expires", "hiring", "policy",
                "preferred-languages", "csaf"}
URL_FIELDS = ("canonical", "encryption", "policy", "acknowledgments", "hiring")


class Response:
    def __init__(self, code, body="", headers=None, url=None, error=None):
        self.code, self.body, self.headers, self.url, self.error = code, body, headers or {}, url, error


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return Response(resp.getcode(), resp.read().decode("utf-8", errors="replace"),
                            {k.lower(): v for k, v in resp.headers.items()}, resp.geturl())
    except urllib.error.HTTPError as e:
        return Response(e.code, "", {k.lower(): v for k, v in (e.headers or {}).items()}, url)
    except Exception as e:
        return Response(None, error=str(getattr(e, "reason", e)))


def severity_of(level, high):
    """high|medium|low for a finding: WARN is medium (high when it says the disclosure channel is missing or
    stale), INFO is low. ERROR (host unreachable) is not a severity: it gives the legacy exit 2, see main()."""
    return {"WARN": "high" if high else "medium", "INFO": "low", "ERROR": "high"}.get(level)


def add(findings, category, level, message, high=False):
    f = {"category": category, "level": level, "message": message}
    sev = severity_of(level, high)
    if sev:
        f["severity"] = sev
    findings.append(f)


def check_robots(domain, findings):
    r = fetch(f"https://{domain}/robots.txt")
    if r.code is None:
        add(findings, "robots.txt", "ERROR", f"could not connect ({r.error})")
        return False
    if r.code == 404:
        add(findings, "robots.txt", "INFO", "not present (not required, but common)")
        return True
    if r.code != 200:
        add(findings, "robots.txt", "WARN", f"unexpected HTTP {r.code}")
        return True
    if not r.body.strip():
        add(findings, "robots.txt", "WARN", "present but empty")
        return True

    # RFC 9309: consecutive User-agent lines open one group; its rules apply to every agent named
    agents, in_rules, disallow_all, sitemaps = set(), False, False, []
    for raw in r.body.splitlines():
        line = raw.split("#", 1)[0].strip()
        low = line.lower()
        if low.startswith("user-agent:"):
            if in_rules:
                agents, in_rules = set(), False
            agents.add(line.split(":", 1)[1].strip())
        elif low.startswith("sitemap:"):
            sitemaps.append(line.split(":", 1)[1].strip())
        elif low.startswith(("disallow:", "allow:")):
            in_rules = True
            if low.startswith("disallow:") and line.split(":", 1)[1].strip() == "/" and ("*" in agents or not agents):
                disallow_all = True

    if disallow_all:
        add(findings, "robots.txt", "WARN", "contains 'Disallow: /' for every crawler - blocks the whole site "
                                            "(verify this is intentional, not a leftover staging rule)")
    else:
        add(findings, "robots.txt", "OK", "present, does not block all crawlers")
    for sm in sitemaps:
        code = fetch(sm).code
        if code == 200:
            add(findings, "robots.txt", "OK", f"referenced sitemap reachable: {sm}")
        else:
            add(findings, "robots.txt", "WARN", f"referenced sitemap returns HTTP {code}: {sm}")
    return True


SIGNED_RE = re.compile(r"-----BEGIN PGP SIGNED MESSAGE-----\r?\n(?:Hash:[^\n]*\r?\n)*\r?\n(.*?)"
                       r"\r?\n-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----", re.S)


def parse_security_txt(body):
    """Returns (fields, signed). Fields map lower-cased names to lists of values."""
    m = SIGNED_RE.search(body)
    signed = bool(m)
    if m:
        # dash-escaped lines (RFC 4880 7.1) start with "- "
        body = "\n".join(l[2:] if l.startswith("- ") else l for l in m.group(1).splitlines())
    fields = {}
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            fields.setdefault(k.strip().lower(), []).append(v.strip())
    return fields, signed


RFC3339_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))")


def parse_expires(raw):
    """RFC 3339 section 5.6 date-time (what RFC 9116 requires), parsed the same on every Python:
    datetime.fromisoformat accepts other ISO 8601 forms on 3.11+ and rejects valid ones before."""
    m = RFC3339_RE.fullmatch(raw.strip())
    if not m:
        raise ValueError("not an RFC 3339 date-time")
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    if m.group(8):
        tz = timezone.utc
    else:
        off = timedelta(hours=int(m.group(10)), minutes=int(m.group(11)))
        if off >= timedelta(hours=24):
            raise ValueError("bad offset")
        tz = timezone(off if m.group(9) == "+" else -off)
    return datetime(y, mo, d, h, mi, min(s, 59), tzinfo=tz) + timedelta(seconds=max(s - 59, 0))


def check_security_txt(domain, findings, check_urls=True):
    preferred = f"https://{domain}/.well-known/security.txt"
    found = None
    for url in (preferred, f"https://{domain}/security.txt"):
        r = fetch(url)
        if r.code == 200 and r.body.strip():
            found = (url, r)
            break
    if not found:
        add(findings, "security.txt", "WARN", "not present at either standard location - no disclosed "
                                              "vulnerability-reporting contact (RFC 9116)", high=True)
        return
    url, r = found
    add(findings, "security.txt", "OK", f"found at {url}")
    if url != preferred:
        add(findings, "security.txt", "INFO", "only found at legacy /security.txt, not the RFC 9116-preferred "
                                              "/.well-known/security.txt - consider adding both (a redirect is fine)")

    ctype = r.headers.get("content-type", "")
    if ctype.split(";")[0].strip().lower() != "text/plain":
        add(findings, "security.txt", "WARN", f"served as '{ctype or '(no Content-Type)'}' - RFC 9116 requires text/plain")
    elif "charset=utf-8" not in ctype.lower().replace(" ", "").replace('"', ""):
        add(findings, "security.txt", "INFO", f"Content-Type '{ctype}' has no charset=utf-8 (RFC 9116 asks for it)")

    fields, signed = parse_security_txt(r.body)
    if signed:
        add(findings, "security.txt", "OK", "OpenPGP cleartext-signed (signature not verified by this tool)")
    else:
        add(findings, "security.txt", "INFO", "not digitally signed (RFC 9116 recommends an OpenPGP cleartext signature)")

    contacts = fields.get("contact")
    if not contacts:
        add(findings, "security.txt", "WARN", "missing required 'Contact:' field", high=True)
    else:
        add(findings, "security.txt", "OK", f"Contact: {', '.join(contacts)}")
        schemes = {c.split(":", 1)[0].lower() for c in contacts if ":" in c}
        bad = [c for c in contacts if c.split(":", 1)[0].lower() not in ("mailto", "https", "tel")]
        if bad:
            add(findings, "security.txt", "WARN",
                f"Contact value(s) not a mailto:/https:/tel: URI as RFC 9116 requires: {', '.join(bad)}")
        if "mailto" in schemes and "https" not in schemes:
            add(findings, "security.txt", "INFO", "Contact is email-only -- consider also listing an https:// reporting page/form")
        elif "https" in schemes and "mailto" not in schemes:
            add(findings, "security.txt", "INFO", "Contact is web-only -- consider also listing a mailto: address")

    expires = fields.get("expires")
    if not expires:
        add(findings, "security.txt", "WARN", "missing required 'Expires:' field", high=True)
    else:
        if len(expires) > 1:
            add(findings, "security.txt", "WARN", f"'Expires:' appears {len(expires)} times (RFC 9116: exactly once)")
        raw = expires[0]
        try:
            exp = parse_expires(raw)
        except ValueError:
            add(findings, "security.txt", "WARN", "Expires field present but not an RFC 3339 date-time with a "
                                                  f"timezone (e.g. 2027-01-01T00:00:00Z): {raw}")
        else:
            now = datetime.now(timezone.utc)
            if exp < now:
                add(findings, "security.txt", "WARN",
                    f"Expires date has PASSED ({raw}) - file looks abandoned to a researcher, refresh it", high=True)
            elif exp > now + timedelta(days=366):
                add(findings, "security.txt", "WARN",
                    f"Expires: {raw} is more than a year out (RFC 9116 recommends under a year to avoid staleness)")
            else:
                add(findings, "security.txt", "OK", f"Expires: {raw} (not yet expired, under a year out)")

    canon = fields.get("canonical", [])
    if not canon:
        add(findings, "security.txt", "INFO", "no 'Canonical:' field (recommended, especially for a signed file)")
    elif url not in canon and (r.url or url) not in canon:
        add(findings, "security.txt", "WARN", f"none of the Canonical URLs ({', '.join(canon)}) is the URL it was served from ({url})")
    else:
        add(findings, "security.txt", "OK", f"Canonical matches {url}")

    for name in URL_FIELDS:
        for value in fields.get(name, []):
            scheme = value.split(":", 1)[0].lower()
            if scheme == "http":
                add(findings, "security.txt", "WARN", f"{name.title()}: {value} uses http:// (RFC 9116 requires https)")
            elif scheme == "https" and check_urls and value not in (url, r.url):
                code = fetch(value).code
                if code != 200:
                    add(findings, "security.txt", "WARN", f"{name.title()}: {value} answers HTTP {code}")
                else:
                    add(findings, "security.txt", "OK", f"{name.title()}: {value} reachable")

    unknown = sorted(k for k in fields if k not in KNOWN_FIELDS)
    if unknown:
        add(findings, "security.txt", "INFO", f"unknown field(s): {', '.join(unknown)}")


def audit(domain, check_urls=True):
    findings = []
    if check_robots(domain, findings):
        check_security_txt(domain, findings, check_urls)
    else:
        add(findings, "security.txt", "ERROR", "skipped: host unreachable")
    return findings


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": True,
    "unreachable_exit": 2,
    "fail_on_aliases": FAIL_ON_ALIASES,
    "legacy_flags": [],
    "no_fail_on": None,
}

EXAMPLES = """\
Examples:
  $ security-txt-auditor example.com
  $ security-txt-auditor --fail-on low example.com example.org
  $ security-txt-auditor --json --timeout 5 example.com > result.json

Failing:
  high    missing security.txt, missing Contact or Expires, Expires passed
  medium  any other WARN finding (the default); old value warn
  low     also INFO findings; old value info
  A target that cannot be reached exits 2 whatever --fail-on says.

Exit codes:
  0  nothing at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage or input error; also (legacy) a target could not be reached
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog="security-txt-auditor",
        description="Audit a domain's robots.txt and security.txt for mistakes.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("domains", nargs="+", metavar="domain",
                     help="domain or URL to audit (scheme and trailing slash are stripped)")
    tgt.add_argument("--no-url-checks", action="store_true",
                     help="don't fetch the Policy/Encryption/Acknowledgments/Hiring/Canonical URLs")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "medium", FAIL_ON_ALIASES, what="a finding")
    net = ap.add_argument_group("Network")
    errant_add_timeout(net, TIMEOUT, what="each HTTPS request")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Entry point. Any unexpected exception is a runtime error (exit 3), never a bare traceback exit 1."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as exc:  # SystemExit (argparse usage errors, exit 2) is not an Exception
        return errant_unexpected("security-txt-auditor", exc)


def _main(argv=None):
    global TIMEOUT
    args = build_parser().parse_args(argv)
    TIMEOUT = args.timeout
    fail_on = errant_fail_on(args.fail_on, FAIL_ON_ALIASES)

    results = []
    for domain in args.domains:
        domain = re.sub(r"^https?://", "", domain.strip()).rstrip("/")
        results.append({"domain": domain, "findings": audit(domain, not args.no_url_checks)})

    failed = any(f["level"] != "ERROR" and errant_severity_reaches(f["severity"], fail_on)
                 for r in results for f in r["findings"] if "severity" in f)
    errored = any(f["level"] == "ERROR" for r in results for f in r["findings"])
    code = 1 if failed else (2 if errored else 0)

    if args.quiet:
        pass
    elif args.json:
        print(json.dumps({"schema_version": 1, "tool": "security-txt-auditor", "version": __version__,
                          "fail_on": args.fail_on, "exit_code": code, "results": results}, indent=2))
    else:
        for r in results:
            print(f"\n=== {r['domain']} ===")
            for f in r["findings"]:
                print(f"  [{f['level']:5s}] {f['category']}: {f['message']}")
        if failed:
            print(f"\nFAIL: findings at or above {args.fail_on.upper()} (exit 1)")
    if code == 2:
        errant_legacy_exit(2, "unreachable target")
    return code


if __name__ == "__main__":
    sys.exit(main())
