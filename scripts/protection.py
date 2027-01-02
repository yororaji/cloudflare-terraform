"""Owner-only setup of the templates deployment protection Worker."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "protection"
INFRA = WORKER / "infra"
TARGET_REPOSITORY = 1201016915
NAME = "templates-deployment-protection"
DB = NAME + "-audit"
QUEUE = NAME + "-checks"
VERSION = "cloudflare_worker_version.gate"
CONSUMER = "cloudflare_queue_consumer.checks"
WORKER_ADDRESS = "cloudflare_worker.gate"
QUEUE_ADDRESS = "cloudflare_queue.checks"
DATABASE = "cloudflare_d1_database.audit"
CORE = {
    WORKER_ADDRESS: ("name", NAME),
    DATABASE: ("name", DB),
    QUEUE_ADDRESS: ("queue_name", QUEUE),
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def run(label, *args, data=b"", cwd=INFRA, diagnostic_stderr=False, **env):
    # Never forward TF_CLI_ARGS, other provider credentials or debug settings.
    try:
        result = subprocess.run(
            args, cwd=cwd, input=data, capture_output=True,
            env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
                 "CHECKPOINT_DISABLE": "1", **env},
        )
    except OSError as error:
        raise SystemExit(f"{label} could not start (OS error {error.errno}). Check the tool installation and working directory.") from None
    if result.returncode:
        if diagnostic_stderr:
            # Offline checks and locked-provider initialization receive no secret inputs.
            sys.stderr.buffer.write(result.stderr)
            detail = "Check the Terraform diagnostic above and retry."
        elif args[0] == "op":
            detail = "Check the 1Password CLI session and configured item or reference."
        elif args[0] == "openssl":
            detail = "Check that the configured PEM Document is a valid RSA key."
        elif (b"authentication error" in result.stderr.lower()
              or b"invalid access token" in result.stderr.lower()):
            detail = "Cloudflare API authentication rejected; check the configured token and its permissions."
        elif args[0] == "wrangler":
            detail = "Check the D1 migration and token permissions before retrying."
        else:
            detail = "Check the configured Terraform inputs and Cloudflare access before retrying."
        # Secret-bearing commands can quote credentials, state or plan values in diagnostics.
        raise SystemExit(f"{label} failed (exit {result.returncode}). {detail}")
    return result.stdout


def setting(config, key):
    value = config.get("protection_" + key)
    require(isinstance(value, str) and value.strip() and value == value.strip()
            and not re.search(r"[<>\r\n]|^[-]|placeholder", value, re.I),
            f"Set protection_{key} in .mise/config.local.toml")
    return value


def read_secret(config, key, *, account):
    # Local token and policy references use the CLI default account.
    ref = setting(config, key)
    require(re.fullmatch(r"op://[^/]+/[^/]+/[^/]+(?:/[^/]+)?", ref),
            f"Invalid 1Password reference for {key}")
    flags = ["--account=" + account] if account is not None else []
    return run(f"op read {key}", "op", "read", "--no-newline", *flags, ref)


def confirm(action, account):
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Interactive terminal required")
    answer = input(f"{NAME} / account ending {account[-6:]} — type {action} to continue: ")
    require(answer == action, "Cancelled")


def check_target(row, values, account):
    address = row["address"]
    require(row["provider_name"] == "registry.terraform.io/cloudflare/cloudflare"
            and values["account_id"] == account, "Unexpected provider or account")
    if address in CORE:
        attr, name = CORE[address]
        require(values[attr] == name, "Unexpected resource name")
    elif address == CONSUMER:
        require(values["script_name"] == NAME and values["type"] == "worker",
                "Unexpected Queue consumer")


def read_state(account):
    state = json.loads(run("terraform show", "terraform", "show", "-json"))
    root = state["values"]["root_module"]
    rows = root["resources"]
    current = {row["address"]: row["values"] for row in rows}
    require(not root.get("child_modules") and len(current) == len(rows)
            and CORE.keys() <= current.keys() <= CORE.keys() | {VERSION, CONSUMER},
            "Incomplete or unexpected local state. Review before proceeding")
    for row in rows:
        check_target(row, row["values"], account)
    if VERSION in current:
        require(current[VERSION]["worker_id"] == current[WORKER_ADDRESS]["id"],
                "Unexpected Worker version target")
    if CONSUMER in current:
        require(current[CONSUMER]["queue_id"] == current[QUEUE_ADDRESS]["id"],
                "Unexpected consumer queue")
    return current


def check_plan(plan, account, current):
    require(plan["complete"] is True and not plan.get("action_invocations"),
            "Incomplete plan or unexpected actions")
    rows = plan["resource_changes"]
    expected = CORE.keys() | {VERSION, CONSUMER}
    require(len(rows) == len(expected) and {row["address"] for row in rows} == expected,
            "Unexpected Terraform resources")
    summary = []
    for row in rows:
        address = row["address"]
        change = row["change"]
        actions = change["actions"]
        require("previous_address" not in row and "deposed" not in row and "importing" not in change,
                "Unexpected move, deposed resource or import")
        if address not in current:
            require(actions == ["create"], "Expected creation of a new resource")
        else:
            before = change["before"]
            require(before and before["id"] == current[address]["id"],
                    "Missing resource or changed identity")
            check_target(row, before, account)
            # Removing a resource block also removes prevent_destroy.
            # In 5.30.0 WorkerVersion.Delete is empty. Only the immutable version
            # may be replaced, and the new one must be created first.
            require(actions == ["no-op"]
                    or (address == VERSION and actions == ["create", "delete"])
                    or (address in (WORKER_ADDRESS, CONSUMER) and actions == ["update"]),
                    "Unexpected update, replacement or destruction")
        check_target(row, change["after"], account)
        if address == QUEUE_ADDRESS and current and CONSUMER not in current:
            queue = change["before"]
            require(not queue.get("consumers") and not queue.get("consumers_total_count"),
                    "Existing consumer outside state. Review and import it first")
        if actions != ["no-op"]:
            summary.append(f"{address}: {' then '.join(actions)}")
    # Upgrading from the former Wrangler configuration removes its state output.
    for name, change in plan.get("output_changes", {}).items():
        require(name == "wrangler" and change["actions"] == ["delete"], "Unexpected output")
        summary.append("Remove obsolete Wrangler output from state")
    return summary


def github_id(value):
    require(type(value) is int and 0 < value < 2**53, "Invalid GitHub connection ID")
    return str(value)


def app_connection(config):
    require(not any("protection_" + k in config for k in
                    ("app", "installation", "vault", "document", "webhook")),
            "Move legacy App settings to the registration profile")
    path = Path(setting(config, "app_config"))
    require(path.is_absolute() and path.is_file(), "Expected an absolute App config file")
    # Read data only. Never trust or execute the other checkout's mise tasks.
    with path.open("rb") as source:
        local = tomllib.load(source)
    profile = local["_"]["github_apps"][setting(config, "app_profile")]
    require(profile["manifest"] == "deployment-gate"
            and github_id(profile["repository_id"]) == str(TARGET_REPOSITORY),
            "Unexpected App policy or target repository")
    registration = profile["registration"]
    connection = {
        "protection_op_account": local["env"]["TF_VAR_onepassword_account"],
        "protection_vault": profile["vault"],
        "protection_document": registration["document"],
        "protection_webhook": registration["webhook_ref"],
    }
    for key in ("op_account", "vault", "document", "webhook"):
        setting(connection, key)
    return (connection, github_id(registration["app_id"]),
            github_id(profile["installation"]["id"]))


def preview(account, token, current, secrets, app_id, installation_id, applying):
    with TemporaryDirectory() as tmp:
        saved = Path(tmp) / "checked.tfplan"
        run("terraform plan", "terraform", "plan", "-input=false", f"-out={saved}",
            TF_VAR_account_id=account, CLOUDFLARE_API_TOKEN=token,
            TF_VAR_app_id=app_id, TF_VAR_installation_id=installation_id,
            TF_VAR_app_key=secrets["APP_KEY"], TF_VAR_webhook_secret=secrets["WEBHOOK_SECRET"],
            TF_VAR_policy=secrets["POLICY"])
        digest = hashlib.sha256(saved.read_bytes()).digest()
        plan = json.loads(run("terraform show", "terraform", "show", "-json", saved))
        summary = check_plan(plan, account, current)
        print(f"{NAME} (account ending {account[-6:]})")
        print("Probe enabled:", json.loads(secrets["POLICY"])["probe"]["enabled"])
        print(*summary or ["No changes"], sep="\n")
        if applying and summary:
            confirm("apply", account)
            require(hashlib.sha256(saved.read_bytes()).digest() == digest,
                    "Plan changed since review")
            run("terraform apply", "terraform", "apply", "-input=false", saved,
                CLOUDFLARE_API_TOKEN=token)


def worker_secrets(config, connection, first_version):
    registration_account = connection["protection_op_account"]
    pem = run("op document get", "op", "document", "get", setting(connection, "document"),
              "--account=" + registration_account,
              "--vault", setting(connection, "vault"))
    require(pem.strip(), "Empty App key")
    run("RSA key check", "openssl", "rsa", "-check", "-noout", "-passin", "pass:", data=pem)
    key = run("PKCS#8 conversion", "openssl", "pkcs8", "-topk8", "-nocrypt",
              "-passin", "pass:", data=pem)
    require(key.startswith(b"-----BEGIN PRIVATE KEY-----"), "Invalid PKCS#8")
    run("PKCS#8 key check", "openssl", "rsa", "-check", "-noout", "-passin", "pass:", data=key)
    webhook = read_secret(connection, "webhook", account=registration_account)
    require(re.fullmatch(rb"[A-Za-z0-9]{64}", webhook) and len(set(webhook)) > 1,
            "Expected a random 64-character webhook secret")
    policy = json.loads(read_secret(config, "policy", account=None))
    probe = policy["probe"]
    ids = [probe["actor"], probe["workflow"]]
    require(all(type(i) is int and 0 < i < 2**53 for i in ids)
            and policy["repository"] == TARGET_REPOSITORY
            and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", policy["version"])
            and re.fullmatch("[0-9a-f]{40}", probe["commit"]) and probe["commit"].strip("0")
            and type(probe["enabled"]) is bool and not (first_version and probe["enabled"])
            and policy["pilot"]["enabled"] is False,
            "Check App and templates policy. Disable pilot and start with probe disabled")
    # Never forward connection IDs left in an older 1Password item.
    policy.pop("app", None)
    policy.pop("installation", None)
    return {"APP_KEY": key, "WEBHOOK_SECRET": webhook, "POLICY": json.dumps(policy).encode()}


def migrate(account, token, current):
    require(current, "Local state required")
    db = current[DATABASE]["id"]
    require(re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", db)
            and db.replace("-", "").strip("0"), "Invalid D1 ID")
    confirm("migrate", account)
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "wrangler.json").write_text(json.dumps({
            "account_id": account,
            "d1_databases": [{"binding": "DB", "database_name": DB, "database_id": db}],
        }))
        shutil.copytree(WORKER / "migrations", folder / "migrations")
        run("wrangler d1", "wrangler", "d1", "migrations", "apply", "DB", "--remote",
            "--force", "--config", "wrangler.json", cwd=folder, CLOUDFLARE_ACCOUNT_ID=account,
            CLOUDFLARE_API_TOKEN=token, WRANGLER_WRITE_LOGS="false", WRANGLER_SEND_METRICS="false")


def main(action):
    os.umask(0o077)
    files = [p.name for p in INFRA.iterdir() if p.name.endswith((".tf", ".tf.json"))]
    require(not (INFRA / ".terraform/environment").exists()
            and not (INFRA / "terraform.tfstate.d").exists()
            and not (INFRA / ".terraform/terraform.tfstate").exists()
            and not list(INFRA.glob("*.tfvars*"))
            and files == ["main.tf"],
            "Unexpected workspace, backend, variables or Terraform files")
    state = INFRA / "terraform.tfstate"
    existing = state.exists()
    if action == "init":
        require(not list(INFRA.glob("*tfstate*")), "Existing state or backup. Stop and review")
        run("terraform init", "terraform", "init", "-backend=false", "-input=false", "-lockfile=readonly",
            diagnostic_stderr=True)
        return
    if action == "check":
        for args in (("fmt", "-check"), ("validate",), ("test", "-filter=bindings.tftest.hcl")):
            run("terraform " + args[0], "terraform", *args, diagnostic_stderr=True)
        return

    require(action in {"plan", "apply", "migrate"},
            "Unknown task")
    local = ROOT / ".mise/config.local.toml"
    require(local.is_file(), "Create .mise/config.local.toml from the example")
    config = tomllib.loads(local.read_text())["vars"]
    account = setting(config, "account")
    require(re.fullmatch("[a-f0-9]{32}", account) and len(set(account)) > 1,
            "Invalid Cloudflare account ID")
    require(existing or not list(INFRA.glob("*tfstate*")), "Missing state with backup present")
    current = read_state(account) if existing else {}
    if action != "migrate":
        connection, app_id, installation_id = app_connection(config)
    token = read_secret(config, "token", account=None)
    require(re.fullmatch(rb"[a-zA-Z0-9_-]{32,}", token) and len(set(token)) > 1,
            "Invalid Cloudflare token")
    if action == "migrate":
        migrate(account, token, current)
    else:
        secrets = worker_secrets(config, connection, first_version=VERSION not in current)
        preview(account, token, current, secrets, app_id, installation_id, applying=action == "apply")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
        print("Done")
    except (OSError, ValueError, TypeError, KeyError, IndexError, EOFError, KeyboardInterrupt):
        sys.exit("Stopped. Check tools, local configuration, state and input formats.")
