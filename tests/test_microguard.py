import pytest
from pathlib import Path
from typer.testing import CliRunner
from src.microguard.cli import app
from src.microguard.core.scanner import discover_microservices, scan_repository, _detect_language
from src.microguard.core.engine import MicroGuardEngine
from src.microguard.ml.features import build_feature_pipeline

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parents[1]

def test_cli_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "MicroGuard CLI" in result.stdout

def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "MicroGuard" in result.stdout

def test_language_detection():
    assert _detect_language(Path("Dockerfile")) == "dockerfile"
    assert _detect_language(Path("app.controller.ts")) == "typescript"
    assert _detect_language(Path("index.js")) == "typescript"
    assert _detect_language(Path("Service.java")) == "java"
    assert _detect_language(Path("application.yml")) == "yaml"
    assert _detect_language(Path("readme.txt")) == "unknown"

def test_feature_pipeline():
    pipe = build_feature_pipeline()
    snippets = [
        "SELECT * FROM users WHERE id = '" + "admin" + "'",
        "@UseGuards(JwtAuthGuard)\n@Get('users')\nasync getUsers() { return []; }"
    ]
    matrix = pipe.fit_transform(snippets)
    assert matrix.shape[0] == 2
    assert matrix.shape[1] >= 14

def test_engine_inference():
    engine = MicroGuardEngine(REPO_ROOT)
    services, count, units = scan_repository(REPO_ROOT / "tests" / "fixtures" / "secure-chat-proyecto-DJF")
    assert len(services) >= 1
    assert count > 0
    findings = engine.analyze(units, ["owasp2025", "api2023"], threshold=0.85)
    assert isinstance(findings, list)
