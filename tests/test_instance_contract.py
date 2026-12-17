"""Behavioral checks for the runner build and shipped agent profiles.

Dispatcher and runner validate the profile fail-closed at runtime, so this
suite only covers what is otherwise invisible or unenforced: real loading
against the pinned framework, build-hook execution, file well-formedness,
and the model-declaration coupling (an undeclared model launches without
reasoning configuration instead of failing).
"""

import json
import os
import re
import subprocess
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
FRAMEWORK_ROOT = REPO_ROOT / "dev-bot"


def _framework_config():
    import sys

    framework = str(FRAMEWORK_ROOT)
    if framework not in sys.path:
        sys.path.insert(0, framework)
    from bot.config import (
        InstanceConfig,
        load_config,
        load_mcp_servers,
        resolve_active_envs,
        resolve_cycle_model,
        resolve_workflow_dir,
        validate_instance_config,
        validate_manifest,
    )

    return (
        InstanceConfig,
        load_config,
        load_mcp_servers,
        resolve_active_envs,
        resolve_cycle_model,
        resolve_workflow_dir,
        validate_instance_config,
        validate_manifest,
    )


def test_each_profile_loads_and_validates_against_pinned_framework(monkeypatch):
    (
        InstanceConfig,
        load_config,
        load_mcp_servers,
        resolve_active_envs,
        resolve_cycle_model,
        resolve_workflow_dir,
        validate_instance_config,
        validate_manifest,
    ) = _framework_config()

    profiles = sorted((REPO_ROOT / "instance").glob("*/agent/instance.yaml"))
    assert profiles, "at least one deployable instance profile must exist"

    monkeypatch.setenv("BOT_LABEL", "test-cve-label")
    monkeypatch.setenv("BOT_INSTANCE_ID", "test-cve-instance")
    monkeypatch.setenv("BOT_JIRA_EMAIL", "bot@example.invalid")
    monkeypatch.setenv("JIRA_MCP_URL", "http://jira-mcp.invalid/mcp")

    for config_path in profiles:
        agent_dir = config_path.parent
        config = InstanceConfig.from_yaml(config_path)

        validate_instance_config(FRAMEWORK_ROOT, config, agent_dir)
        workflow_dir = resolve_workflow_dir(FRAMEWORK_ROOT, config.workflow, agent_dir)
        assert workflow_dir.is_dir(), f"{config_path}: workflow directory does not exist"

        available_envs = {path.name for path in (FRAMEWORK_ROOT / "presets/envs").iterdir() if path.is_dir()}
        assert set(resolve_active_envs(FRAMEWORK_ROOT, config)) <= available_envs

        # Consumed leniently at runtime: absence degrades silently instead of failing.
        assert (agent_dir / "project-repos.json").is_file(), config_path
        mcp_config = json.loads((agent_dir / "mcp.json").read_text())
        assert "mcp-atlassian" in mcp_config.get("mcpServers", {}), config_path
        if config.runtime == "opencode":
            assert (agent_dir / "AGENTS.md").is_file(), f"{config_path}: OpenCode needs AGENTS.md"

        mcp_servers = load_mcp_servers(FRAMEWORK_ROOT)
        validate_manifest(FRAMEWORK_ROOT, config.workflow, mcp_servers, agent_dir)
        runtime_config = load_config(FRAMEWORK_ROOT)
        assert resolve_cycle_model(FRAMEWORK_ROOT, config, runtime_config, agent_dir)


def test_selected_models_are_declared_in_deployment_config():
    agent_dir = REPO_ROOT / "instance/cve-config/agent"
    config = yaml.safe_load((agent_dir / "instance.yaml").read_text())

    deployment = json.loads((REPO_ROOT / "instance/cve-config/opencode-deployment.json").read_text())
    provider = deployment["providers"][0]
    models = provider["models"]

    def assert_declared(model_id):
        assert model_id in models, f"{model_id} missing from deployment provider models"
        assert models[model_id]["capabilities"]["reasoning"]["supported"] is True, model_id

    assert_declared(config["model"])

    agent_paths = sorted((agent_dir / ".opencode/agents").glob("*.md"))
    assert agent_paths, "expected native subagent definitions"
    for path in agent_paths:
        lines = path.read_text().splitlines()
        assert lines[0] == "---", f"{path.name}: missing frontmatter"
        end = lines.index("---", 1)
        frontmatter = yaml.safe_load("\n".join(lines[1:end]))
        model = frontmatter["model"]
        assert model.split("/", 1)[0] == provider["id"], f"{path.name}: unknown provider in {model}"
        assert_declared(model.split("/", 1)[1])


def test_root_setup_runs_profile_hooks_from_selected_build_context(tmp_path):
    profile_hook = tmp_path / "instance/demo/setup.sh"
    profile_hook.parent.mkdir(parents=True)
    profile_hook.write_text('printf "profile-hook-ran\\n" > "$APP_DIR/hook-result"\n')

    env = os.environ.copy()
    env["APP_DIR"] = str(tmp_path)
    result = subprocess.run(
        ["bash", str(REPO_ROOT / "setup.sh")],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    assert (tmp_path / "hook-result").read_text() == "profile-hook-ran\n"
    assert "Runner image setup complete" in result.stdout


def test_konflux_pipeline_runs_enable_hermetic_source_image_builds():
    templates = sorted((REPO_ROOT / ".tekton").glob("stolos-bot-instance-public-*.yaml"))
    assert len(templates) == 2

    for path in templates:
        pipeline_run = yaml.safe_load(path.read_text())
        params = {item["name"]: item["value"] for item in pipeline_run["spec"]["params"]}
        assert params["hermetic"] == "true", path
        assert params["build-source-image"] == "true", path

        prefetch = json.loads(params["prefetch-input"])
        pip = [item for item in prefetch if item["type"] == "pip"]
        assert len(pip) == 3, path
        pip_by_path = {item["path"]: item for item in pip}
        expected_pip = {
            "dev-bot": {
                "type": "pip",
                "path": "dev-bot",
                "requirements_files": ["requirements.txt", "requirements-tools.txt"],
                "requirements_build_files": ["requirements-build.txt", "requirements-build-source.txt"],
            },
            "dev-bot/presets/envs/python": {
                "type": "pip",
                "path": "dev-bot/presets/envs/python",
                "requirements_files": ["requirements-python-tools.txt"],
                "requirements_build_files": ["requirements-build.txt"],
            },
            "instance/cve-config": {
                "type": "pip",
                "path": "instance/cve-config",
                "requirements_files": ["requirements-cve-tools.txt"],
                "requirements_build_files": ["requirements-cve-tools-build.txt"],
            },
        }
        if path.name.endswith("-pull-request.yaml"):
            scanner = expected_pip["instance/cve-config"]
            scanner["requirements_files"].append("requirements-lightwell-probe.txt")
            scanner["binary"] = {"packages": "uv", "arch": "x86_64,aarch64"}
        assert pip_by_path == expected_pip, path
        gomod = {item["path"] for item in prefetch if item["type"] == "gomod"}
        assert gomod == {
            "dev-bot/proxy/executor",
            "dev-bot/presets/envs/go/golangci-lint",
            "dev-bot/presets/envs/container-scan/grype",
            "instance/cve-config/govulncheck",
        }, path
        assert {item["type"] for item in prefetch} >= {"gomod", "pip", "npm", "generic", "rpm"}

        source_task = next(
            item for item in pipeline_run["spec"]["pipelineSpec"]["tasks"] if item["name"] == "build-source-image"
        )
        source_task_name = next(item["value"] for item in source_task["taskRef"]["params"] if item["name"] == "name")
        assert source_task_name == "source-build-oci-ta", path


CVE_DIR = REPO_ROOT / "instance/cve-config"


def test_cve_scanner_pins_and_source_prefetch_are_consistent():
    # pip-audit lockfile: exact pins, every package hash-verified.
    lock = (CVE_DIR / "requirements-cve-tools.txt").read_text().replace("\\\n", " ")
    pins = {}
    for line in lock.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, version, hashes = re.match(r"([A-Za-z0-9._-]+)==(\S+)\s+(.*)", line).groups()
            assert "--hash=sha256:" in hashes, f"{name} is not hash-pinned"
            pins[name] = version
    assert pins["pip-audit"] == "2.10.1"
    assert "pip-audit==2.10.1" in (CVE_DIR / "requirements-cve-tools.in").read_text()
    assert pins["cachecontrol"] == "0.14.3"
    assert pins["filelock"] == "4.3.0"
    assert pins["platformdirs"] == "4.9.4"

    # Every build dependency is pinned and hashed as well; this closure is
    # fetched as sdists by Hermeto so pip can build wheels without an index.
    build_lock_text = (CVE_DIR / "requirements-cve-tools-build.txt").read_text()
    assert "autogenerated by pybuild-deps with Python 3.12" in build_lock_text
    build_lock = build_lock_text.replace("\\\n", " ")
    build_pins = {}
    for line in build_lock.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, version, hashes = re.match(r"([A-Za-z0-9._-]+)==(\S+)\s+(.*)", line).groups()
            assert "--hash=sha256:" in hashes, f"build dependency {name} is not hash-pinned"
            build_pins[name] = version
    assert build_pins
    assert not {"maturin", "uv-build", "python-sbom-backend", "puccinialin"} & set(build_pins)

    # govulncheck module pin: exact version, no toolchain download, and the
    # image's goenv default Go must satisfy the module's go directive.
    go_mod = (CVE_DIR / "govulncheck/go.mod").read_text()
    assert "golang.org/x/vuln v1.1.4" in go_mod
    assert "toolchain" not in go_mod, "a toolchain directive would force a download in hermetic builds"
    go_directive = re.search(r"^go (\S+)", go_mod, re.M).group(1)
    image_go = re.search(r'ARG GOVERSIONS="(\S+)', (FRAMEWORK_ROOT / "Dockerfile.runner").read_text()).group(1)
    assert tuple(map(int, go_directive.split("."))) <= tuple(map(int, image_go.split(".")))
    assert "golang.org/x/vuln v1.1.4 h1:" in (CVE_DIR / "govulncheck/go.sum").read_text()
    assert '_ "golang.org/x/vuln/cmd/govulncheck"' in (CVE_DIR / "govulncheck/tools.go").read_text()

def test_cve_profile_hook_installs_scanners_from_pinned_sources():
    hook = (CVE_DIR / "setup.sh").read_text()
    assert '[ -f /cachi2/cachi2.env ]; then . /cachi2/cachi2.env; fi' in hook
    assert '--require-hashes --no-deps -r "$script_dir/requirements-cve-tools.txt"' in hook
    assert 'GOTOOLCHAIN=local go build -C "$script_dir/govulncheck"' in hook
    assert "govulncheck -version" in hook and "pip-audit --version" in hook


def test_yaml_json_and_shell_files_are_well_formed():
    for path in (REPO_ROOT / "deploy").glob("*.yaml"):
        yaml.safe_load(path.read_text())
    for path in (REPO_ROOT / "instance").rglob("*.yaml"):
        yaml.safe_load(path.read_text())
    for path in (REPO_ROOT / "instance").rglob("*.json"):
        json.loads(path.read_text())

    for path in [REPO_ROOT / "setup.sh", *REPO_ROOT.glob("instance/*/setup.sh")]:
        subprocess.run(["bash", "-n", str(path)], check=True)
