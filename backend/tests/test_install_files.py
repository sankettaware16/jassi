"""Static checks for the one-click install: scripts parse, compose validates, env keys line up."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _env_example() -> dict[str, str]:
    out = {}
    for line in (ROOT / ".env.example").read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


@pytest.mark.parametrize("script", ["install.sh", "uninstall.sh"])
def test_scripts_parse_and_are_strict(script: str) -> None:
    path = ROOT / script
    assert path.stat().st_mode & 0o111, f"{script} must be executable"
    assert "set -euo pipefail" in path.read_text()
    subprocess.run(["bash", "-n", str(path)], check=True)


def test_env_example_has_no_secrets_and_required_keys() -> None:
    env = _env_example()
    for key in ("APP_SECRET", "POSTGRES_PASSWORD", "JASSI_PORT", "APP_BASE_URL", "COOKIE_SECURE"):
        assert key in env
    assert env["APP_SECRET"] == "" and env["POSTGRES_PASSWORD"] == ""


def test_compose_variables_documented_in_env_example() -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    used = set(re.findall(r"\$\{([A-Z_][A-Z0-9_]*)", compose))
    missing = used - set(_env_example()) - {"COMPOSE_PROFILES"}
    assert not missing, f"compose variables missing from .env.example: {sorted(missing)}"


def test_dockerignore_excludes_secrets() -> None:
    lines = (ROOT / ".dockerignore").read_text().splitlines()
    assert ".env" in lines and "key.txt" in lines


def test_dockerfile_has_backend_target_and_runtime() -> None:
    text = (ROOT / "deploy" / "Dockerfile").read_text()
    assert re.search(r"^FROM .* AS backend$", text, re.M)
    assert re.search(r"^FROM backend AS runtime$", text, re.M)
    assert "USER jassi" in text and "/api/health" in text


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not installed")
@pytest.mark.parametrize("profile", [None, "elk"])
def test_compose_config_valid(tmp_path: Path, profile: str | None) -> None:
    env = tmp_path / "test.env"
    text = (ROOT / ".env.example").read_text()
    text = text.replace("APP_SECRET=\n", "APP_SECRET=x\n").replace("POSTGRES_PASSWORD=\n", "POSTGRES_PASSWORD=y\n")
    env.write_text(text)
    cmd = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", str(env)]
    if profile:
        cmd += ["--profile", profile]
    r = subprocess.run(cmd + ["config", "--format", "json"], capture_output=True, text=True)
    if r.returncode != 0 and "unknown flag" in r.stderr:
        pytest.skip("docker compose v2 not available")
    assert r.returncode == 0, r.stderr
    services = json.loads(r.stdout)["services"]
    assert {"db", "app", "worker"} <= set(services)
    assert services["app"]["image"] == services["worker"]["image"] == "jassi-ti:latest"
    assert services["app"]["environment"]["DATABASE_URL"].endswith("@db:5432/jassi")
    if profile == "elk":
        assert {"elasticsearch", "kibana"} <= set(services)
