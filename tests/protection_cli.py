"""Synthetic subprocesses for the Protection setup tests."""

import json
import os
from pathlib import Path
import sys

home = Path.home()
tool, *args = sys.argv[1:]
scenario = (home / "scenario").read_text()
account = "ab" * 16
name = "templates-deployment-protection"
queue = name + "-checks"
db = name + "-audit"
uuid = "12345678-1234-1234-1234-123456789abc"
token = "private-token-" * 3
webhook = "aB2Z" * 16
state = Path("terraform.tfstate")
with (home / "calls").open("a") as log:
    print(tool, *args, file=log)
if scenario != "offline failure":
    print("hidden diagnostic", file=sys.stderr)
assert "TF_CLI_ARGS" not in os.environ

if tool == "op":
    if args[0] == "document":
        sys.stdout.buffer.write((home / "key").read_bytes())
    elif args[-1].endswith("/token"):
        print("" if scenario == "empty" else token, end="")
    elif args[-1].endswith("/webhook_secret"):
        print(webhook, end="")
        if scenario == "failed read":
            sys.exit(1)
    else:
        policy = {
            "version": "synthetic-policy-version",
            "repository": 1 if scenario == "wrong repo" else 1201016915,
            "probe": {"actor": 3, "workflow": 4, "commit": "a" * 40, "enabled": scenario == "enabled"},
            "pilot": {"enabled": scenario == "pilot"},
        }
        if scenario == "upgrade":
            policy.update(app=21, installation=22)
        print(json.dumps(policy))
elif tool == "openssl":
    if args[0] == "pkcs8" and scenario == "conversion":
        sys.exit(1)
    executable = (home / "openssl").read_text()
    os.execv(executable, [executable, *args])
elif tool == "terraform":
    if args[0] == "plan":
        assert os.environ["CLOUDFLARE_API_TOKEN"] == token
        assert os.environ["TF_VAR_account_id"] == account
        assert os.environ["TF_VAR_app_key"].startswith("-----BEGIN PRIVATE KEY-----")
        assert os.environ["TF_VAR_webhook_secret"] == webhook
        policy = json.loads(os.environ["TF_VAR_policy"])
        assert "app" not in policy and "installation" not in policy
        assert os.environ["TF_VAR_app_id"] == "1"
        assert os.environ["TF_VAR_installation_id"] == "2"
        saved = Path(args[-1].removeprefix("-out="))
        saved.write_text("sensitive plan")
        assert saved.stat().st_mode & 0o077 == 0
        assert saved.parent.stat().st_mode & 0o077 == 0
        print(os.environ["TF_VAR_policy"])
        print(webhook, file=sys.stderr)
        if scenario == "provider failure":
            print("Authentication error", file=sys.stderr)
            sys.exit(1)
    elif args[0] == "show":
        resources = {
            "cloudflare_worker.gate": {"name": name, "id": "worker"},
            "cloudflare_d1_database.audit": {"name": db, "id": uuid},
            "cloudflare_queue.checks": {"queue_name": queue, "id": "queue"},
            "cloudflare_worker_version.gate": {"worker_id": "worker", "id": "version", "deploy": True},
            "cloudflare_queue_consumer.checks": {
                "queue_id": "queue", "id": "consumer", "type": "worker", "script_name": name,
            },
        }
        legacy = scenario in ("upgrade", "existing consumer")
        if scenario == "existing consumer":
            resources["cloudflare_queue.checks"]["consumers_total_count"] = 1
        if scenario == "partial":
            del resources["cloudflare_queue.checks"]
        items = []
        for address, values in resources.items():
            values["account_id"] = "cd" * 16 if scenario == "account" else account
            row = {"address": address, "mode": "managed",
                   "provider_name": "registry.terraform.io/cloudflare/cloudflare"}
            managed = state.exists() and not (legacy and values["id"] in ("consumer", "version"))
            if len(args) == 2:
                if not managed:
                    continue
                if scenario == "wrong queue" and values["id"] == "consumer":
                    values["queue_id"] = "other"
                if scenario == "wrong worker" and values["id"] == "version":
                    values["worker_id"] = "other"
                row["values"] = values
            else:
                actions = ["no-op"] if managed else ["create"]
                row["change"] = {"before": values.copy() if managed else None,
                                 "after": values, "actions": actions}
                if (scenario == "update queue" and values["id"] == "queue") or (
                        scenario == "update db" and values["id"] == uuid):
                    row["change"]["actions"] = ["update"]
                if scenario == "redeploy" and values["id"] == "version":
                    row["change"]["actions"] = ["create", "delete"]
                    values["id"] = "new-version"
                if scenario == "update" and values["id"] in ("worker", "consumer"):
                    row["change"]["actions"] = ["update"]
            items.append(row)
        if len(args) == 2:
            print(json.dumps({"values": {"root_module": {"resources": items}}}))
        else:
            assert Path(args[-1]).read_text() == "sensitive plan"
            if scenario == "tamper":
                Path(args[-1]).write_text("changed")
            if scenario == "move":
                row["previous_address"] = "cloudflare_queue_consumer.old"
            if scenario == "import":
                row["change"]["importing"] = {"id": "other"}
            if scenario == "delete":
                row["change"]["actions"] = ["delete"]
                row["change"]["after"] = None
            if scenario == "delete first":
                items[3]["change"]["actions"] = ["delete", "create"]
            if scenario == "renamed":
                items[0]["change"]["before"]["name"] = "other"
                items[0]["change"]["actions"] = ["update"]
            if scenario == "changed id":
                row["change"]["before"]["id"] = "other"
            if scenario == "drift":
                items[1]["change"]["before"] = None
                items[1]["change"]["actions"] = ["create"]
            print(json.dumps({"complete": scenario != "incomplete", "resource_changes": items,
                              "output_changes": {"wrangler": {"actions": ["delete"]}} if legacy else {}}))
    elif args[0] == "apply":
        assert args[1] == "-input=false" and Path(args[2]).read_text() == "sensitive plan"
        assert "TF_VAR_policy" not in os.environ
        state.touch()
    else:
        assert args[0] in ("init", "validate", "fmt", "test")
        if scenario == "offline failure":
            print("synthetic locked provider diagnostic", file=sys.stderr)
            print("sensitive plan")
            sys.exit(17)
elif tool == "wrangler":
    assert os.environ["CLOUDFLARE_API_TOKEN"] == token
    assert os.environ["WRANGLER_WRITE_LOGS"] == "false"
    assert args == ["d1", "migrations", "apply", "DB", "--remote", "--force", "--config", "wrangler.json"]
    assert Path("migrations/0001_checks.sql").exists()
    if scenario == "migration failure":
        print("Authentication error", file=sys.stderr)
        print(token, file=sys.stderr)
        sys.exit(42)
    assert json.loads(Path("wrangler.json").read_text()) == {
        "account_id": account,
        "d1_databases": [{"binding": "DB", "database_name": db, "database_id": uuid}],
    }
