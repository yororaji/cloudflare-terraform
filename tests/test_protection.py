"""Run the checked-in mise tasks in a disposable project with synthetic CLIs."""

import os
from pathlib import Path
import pty
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {"HOME": tmp.name, "PATH": os.environ["PATH"],
                    "MISE_OFFLINE": "true", "MISE_DISABLE_TOOLS": "terraform,node,npm:wrangler",
                    "MISE_AUTO_INSTALL": "false", "MISE_TASK_RUN_AUTO_INSTALL": "false",
                    "MISE_TRUSTED_CONFIG_PATHS": tmp.name, "TF_CLI_ARGS": "-invalid"}
        for rel in (".mise/config.toml", "scripts/protection.py", "protection/infra/main.tf",
                    "protection/src/worker.mjs", "protection/src/github.mjs",
                    "protection/migrations/0001_checks.sql"):
            (self.root / rel).parent.mkdir(exist_ok=True, parents=True)
            shutil.copy(ROOT / rel, self.root / rel)
        (self.root / "openssl").write_text(shutil.which("openssl"))
        subprocess.run(["openssl", "genrsa", "-out", self.root / "key", "2048"],
                       check=True, capture_output=True)
        self.state = self.root / "protection/infra/terraform.tfstate"
        self.config = self.root / ".mise/config.local.toml"
        source = tempfile.TemporaryDirectory()
        self.addCleanup(source.cleanup)
        self.source = Path(source.name) / "config.local.toml"
        self.source.write_text("""
[env]
TF_VAR_onepassword_account = "example.1password.com"
[_.github_apps.other]
vault = "unused"
[_.github_apps.gate]
manifest = "deployment-gate"
repository_id = 1201016915
vault = "test"
[_.github_apps.gate.registration]
app_id = 1
document = "key"
webhook_ref = "op://test/item/webhook_secret"
[_.github_apps.gate.installation]
id = 2
""")
        self.config.write_text(f"""
[env]
_.path = ["./bin"]
[vars]
protection_account = "{'ab' * 16}"
protection_token = "op://test/item/token"
protection_app_config = "{self.source}"
protection_app_profile = "gate"
protection_policy = "op://test/item/policy"
""")
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        # The subprocess PATH contains only doubles, even on a configured Mac.
        for tool in ("python3", "op", "terraform", "openssl", "wrangler"):
            stub = bin_dir / tool
            command = [sys.executable]
            if tool != "python3":
                command += [str(ROOT / "tests/protection_cli.py"), tool]
            stub.write_text(f'#!/bin/sh\nexport PATH={shlex.quote(str(bin_dir))}\n'
                            f'exec {shlex.join(command)} "$@"\n')
            stub.chmod(0o700)

    def task(self, name, scenario="", *, answer=None, ok=True, diagnostics=()):
        (self.root / "scenario").write_text(scenario)
        calls = self.root / "calls"
        calls.write_text("")
        command = ["mise", "run", name if name.startswith("tf") else "protection:" + name]
        if answer is None:
            result = subprocess.run(command, cwd=self.root, env=self.env, input=b"",
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            output = result.stdout.decode()
        else:
            master, slave = pty.openpty()
            try:
                with subprocess.Popen(command, cwd=self.root, env=self.env,
                                      stdin=slave, stdout=slave, stderr=slave) as result:
                    os.write(master, (answer + "\n").encode())
                    result.wait(timeout=30)
                    os.set_blocking(master, False)
                    output = os.read(master, 65536).decode()
            finally:
                os.close(master)
                os.close(slave)
        self.assertEqual(result.returncode == 0, ok, output)
        for hidden in ("private-token", "hidden diagnostic", "sensitive plan", "aB2Z", "PRIVATE KEY",
                       "synthetic-policy-version"):
            self.assertNotIn(hidden, output)
        for diagnostic in diagnostics:
            self.assertIn(diagnostic, output)
        trace = calls.read_text()
        for line in trace.splitlines():
            if line.startswith("terraform plan "):
                self.assertFalse(Path(line.split("-out=")[1]).exists())
        return trace

    def test_flow(self):
        self.assertIn("-lockfile=readonly", self.task("tfinit"))
        self.assertIn("terraform validate", self.task("tfcheck"))
        calls = self.task("plan")
        self.assertNotIn("terraform apply", calls)
        self.assertNotIn("wrangler", calls)
        self.assertEqual([line for line in calls.splitlines() if line.startswith("op ")], [
            "op read --no-newline op://test/item/token", "op document get key --account=example.1password.com --vault test",
            "op read --no-newline --account=example.1password.com op://test/item/webhook_secret", "op read --no-newline op://test/item/policy",
        ])
        self.assertNotIn("terraform apply", self.task("apply", ok=False))
        self.assertNotIn("terraform apply", self.task("apply", answer="no", ok=False))
        self.assertIn("terraform apply", self.task("apply", answer="apply"))
        self.assertNotIn("terraform apply", self.task("apply"))
        self.assertNotIn("terraform init", self.task("tfinit", ok=False))
        calls = self.task("migrate", answer="migrate")
        self.assertIn("d1 migrations apply DB --remote", calls)
        self.assertNotIn("op document", calls)
        self.assertNotIn("terraform plan", calls)
        self.assertNotIn("wrangler", self.task("migrate", "account", answer="migrate", ok=False))

    def test_failed_setup_keeps_safe_diagnostic_and_exit_status(self):
        for task, operation in (("tfinit", "init"), ("tfcheck", "fmt")):
            with self.subTest(task=task):
                self.task(task, "offline failure", ok=False,
                          diagnostics=("synthetic locked provider diagnostic",
                                       f"terraform {operation} failed (exit 17)"))

    def test_secret_bearing_failures_keep_details_not_payload(self):
        self.task("plan", "failed read", ok=False,
                  diagnostics=("op read webhook failed (exit 1)", "1Password CLI session"))
        self.task("plan", "provider failure", ok=False,
                  diagnostics=("terraform plan failed (exit 1)", "Cloudflare API authentication rejected"))
        self.state.touch()
        self.task("migrate", "migration failure", answer="migrate", ok=False,
                  diagnostics=("wrangler d1 failed (exit 42)", "Cloudflare API authentication rejected"))

    def test_redeploy(self):
        self.state.touch()
        for scenario in ("upgrade", "redeploy", "update"):
            with self.subTest(scenario=scenario):
                calls = self.task("apply", scenario, answer="apply")
                self.assertIn("terraform apply", calls)
                self.assertNotIn("wrangler", calls)
        self.assertNotIn("terraform apply", self.task("apply", "redeploy", answer="no", ok=False))

    def test_protect_existing_resources(self):
        self.state.touch()
        for scenario in ("wrong queue", "wrong worker", "partial", "account"):
            with self.subTest(scenario=scenario):
                calls = self.task("apply", scenario, answer="apply", ok=False)
                self.assertNotIn("op ", calls)
                self.assertNotIn("terraform plan", calls)
        for scenario in ("delete", "delete first", "update queue", "update db",
                         "renamed", "changed id", "drift", "existing consumer", "incomplete"):
            with self.subTest(scenario=scenario):
                calls = self.task("apply", scenario, answer="apply", ok=False)
                self.assertNotIn("terraform apply", calls)

    def test_invalid_connection_stops_before_plan(self):
        original = self.source.read_text()
        for old, value in (("app_id = 1", "app_id = 1e2"), ("id = 2", "id = 0"),
                           ("app_id = 1", "app_id = 9007199254740992"),
                           ("id = 2", ""), ("app_id = 1", "app_id = true"),
                           ("1201016915", "3"), ("gate.registration", "other.registration")):
            with self.subTest(value=value):
                self.source.write_text(original.replace(old, value))
                self.assertNotIn("op ", self.task("plan", ok=False))
        self.source.unlink()
        self.assertNotIn("op ", self.task("plan", ok=False))
        self.source.write_text(original)
        with self.config.open("a") as output:
            output.write('protection_app = "1"\n')
        self.assertNotIn("op ", self.task("plan", ok=False))

    def test_invalid_policy_stops_before_plan(self):
        for scenario in ("wrong repo", "enabled", "pilot"):
            with self.subTest(scenario=scenario):
                calls = self.task("apply", scenario, answer="apply", ok=False)
                self.assertNotIn("terraform plan", calls)
                self.assertNotIn("terraform apply", calls)

    def test_stop_before_apply(self):
        for scenario in ("move", "import", "tamper", "empty",
                         "failed read", "conversion", "provider failure"):
            with self.subTest(scenario=scenario):
                calls = self.task("apply", scenario, answer="apply", ok=False)
                self.assertNotIn("terraform apply", calls)
        original = self.config.read_text()
        self.config.write_text(original.replace("ab" * 16, "<account>"))
        self.assertEqual(self.task("plan", ok=False), "")
        self.config.write_text(original.replace("protection_policy =", "missing ="))
        self.assertNotIn("terraform plan", self.task("plan", ok=False))
