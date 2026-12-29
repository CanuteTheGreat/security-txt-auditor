"""docs/CLI-STANDARD.md: --fail-on (new values and the old ones as aliases), --timeout, errors, help.

Real local servers only: the HTTPS fixture of test_security_txt_auditor and a plain TCP socket that accepts
and never answers (for --timeout)."""
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

import contract_support as cs
import test_security_txt_auditor as T

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = T.TOOL
PROG = "security-txt-auditor"


def setUpModule():
    T.setUpModule()


def tearDownModule():
    T.tearDownModule()


def cli(*args, **env):
    e = {"SSL_CERT_FILE": T.CERT}
    e.update(env)
    return cs.run_cli(TOOL, args, env=e)


def routes(**kw):
    T.ROUTES.clear()
    T.ROUTES.update(kw)


GOOD = "/.well-known/security.txt"


def info_only():
    routes(**{GOOD: (200, T.GOOD_SECTXT % T.future())})


def medium_warn():
    # a sitemap that 404s is a WARN, but not about the missing/stale disclosure channel
    routes(**{GOOD: (200, T.GOOD_SECTXT % T.future()), "/robots.txt": (200, "User-agent: *\nDisallow: /a\n"
                                                                      "Sitemap: https://%s/nope.xml\n" % T.HOST)})


def high_warn():
    routes(**{GOOD: (200, T.GOOD_SECTXT % T.past())})


class TestFailOn(unittest.TestCase):
    # scenario -> exit code per --fail-on value; the old values (warn, info, never) give exactly the codes
    # the 1.3.0 tool gave for these three fixtures
    TABLE = (
        (info_only, {"never": 0, "high": 0, "medium": 0, "low": 1, "warn": 0, "info": 1}),
        (medium_warn, {"never": 0, "high": 0, "medium": 1, "low": 1, "warn": 1, "info": 1}),
        (high_warn, {"never": 0, "high": 1, "medium": 1, "low": 1, "warn": 1, "info": 1}),
    )

    def test_every_value_in_every_scenario(self):
        for setup, expect in self.TABLE:
            setup()
            for value, code in sorted(expect.items()):
                rc, out, err = cli("--fail-on", value, T.HOST)
                self.assertEqual(rc, code, (setup.__name__, value, out, err))

    def test_default_is_medium_which_is_the_old_warn(self):
        for setup, expect in self.TABLE:
            setup()
            self.assertEqual(cli(T.HOST)[0], expect["warn"], setup.__name__)
            self.assertEqual(cli(T.HOST)[0], cli("--fail-on", "warn", T.HOST)[0])

    def test_aliases_equal_their_canonical_value(self):
        for setup, expect in self.TABLE:
            setup()
            self.assertEqual(expect["warn"], expect["medium"])
            self.assertEqual(expect["info"], expect["low"])

    def test_findings_carry_a_severity_in_json(self):
        high_warn()
        doc = json.loads(cli("--json", T.HOST)[1])
        sev = {f["message"][:12]: f["severity"] for f in doc["results"][0]["findings"] if "severity" in f}
        self.assertIn("high", sev.values())
        self.assertIn("low", sev.values())
        self.assertEqual(doc["fail_on"], "medium")
        self.assertEqual(json.loads(cli("--json", "--fail-on", "warn", T.HOST)[1])["fail_on"], "warn")

    def test_unreachable_is_2_whatever_fail_on_says(self):
        for value in ("high", "medium", "low", "never", "warn", "info"):
            rc, out, err = cli("--fail-on", value, "localhost:1")
            self.assertEqual(rc, 2, value)

    def test_wrong_value_is_suggested(self):
        rc, out, err = cli("--fail-on", "hgh", T.HOST)
        self.assertEqual(rc, 2)
        self.assertIn("did you mean 'high'", err)
        self.assertIn("%s: error:" % PROG, err)


class TestTimeout(unittest.TestCase):
    def silent_server(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        conns = []
        stop = threading.Event()

        def accept():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conns.append(srv.accept()[0])
                except socket.timeout:
                    pass
                except OSError:
                    return

        t = threading.Thread(target=accept, daemon=True)
        t.start()

        def close():
            stop.set()
            t.join()
            for c in conns:
                c.close()
            srv.close()
        self.addCleanup(close)
        return srv.getsockname()[1]

    def test_timeout_limits_the_request(self):
        port = self.silent_server()
        start = time.time()
        rc, out, err = cli("--timeout", "0.5", "localhost:%d" % port)
        self.assertLess(time.time() - start, 8)  # the default is 10 s per request
        self.assertEqual(rc, 2, err)
        self.assertIn("could not connect", out)
        self.assertIn("exit 2 (legacy: unreachable target)", err)

    def test_timeout_is_in_help_with_its_default(self):
        out = cli("--help")[1]
        self.assertIn("--timeout SECONDS", out)
        self.assertRegex(out, r"\(default\s+10\)")

    def test_timeout_must_be_positive_number(self):
        for bad in ("0", "-1", "soon"):
            rc, out, err = cli("--timeout", bad, T.HOST)
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn("%s: error:" % PROG, err)

    def test_a_normal_timeout_still_audits(self):
        info_only()
        self.assertEqual(cli("--timeout", "5", T.HOST)[0], 0)


class TestStandardBehaviour(unittest.TestCase):
    def test_no_arguments_print_help_on_stderr_and_exit_2(self):
        rc, out, err = cli()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: %s" % PROG, err)
        self.assertIn("Exit codes:", err)

    def test_typo_in_a_flag_is_suggested(self):
        rc, out, err = cli("--timout", "3", T.HOST)
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("unknown option --timout", err)
        self.assertIn("did you mean --timeout", err)

    def test_abbreviations_are_refused(self):
        rc, out, err = cli("--fail", "never", T.HOST)
        self.assertEqual(rc, 2)
        self.assertIn("unknown option --fail", err)

    def test_help_is_at_most_80_columns_even_on_a_wide_terminal(self):
        rc, out, err = cli("--help", COLUMNS="200", NO_COLOR="1")
        self.assertEqual(rc, 0)
        self.assertLessEqual(max(len(l) for l in out.splitlines()), 80)
        for group in ("Target:", "Output:", "Failing:", "Network:", "Examples:", "Exit codes:"):
            self.assertIn(group, out)
        self.assertEqual(sum(1 for l in out.splitlines() if l.startswith("  $ ")), 3)
        self.assertIn("warn (= medium)", out)

    def test_help_names_no_tool_title_or_internal_host(self):
        out = cli("--help")[1]
        self.assertNotIn("forgejo", out.lower())
        self.assertNotIn("canutethegreat", out.lower())

    def test_legacy_line_only_when_the_code_is_the_legacy_2(self):
        rc, out, err = cli("localhost:1")
        self.assertEqual(rc, 2)
        self.assertEqual(err.strip(), "exit 2 (legacy: unreachable target)")
        high_warn()
        rc, out, err = cli(T.HOST)
        self.assertEqual((rc, err), (1, ""))
        info_only()
        self.assertEqual(cli(T.HOST)[2], "")

    def test_unexpected_error_is_one_line_exit_3(self):
        rc, out, err = cli(T.HOST, ERRANT_SELFTEST_CRASH="1")
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertTrue(err.startswith("%s: error: unexpected RuntimeError" % PROG), err)
        self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
