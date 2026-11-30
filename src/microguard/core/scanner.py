import os
import re
from pathlib import Path
from dataclasses import dataclass
from typing import List, Dict

SERVICE_MARKERS = {"package.json", "pom.xml", "build.gradle", "requirements.txt", "Dockerfile"}
SUPPORTED_EXTENSIONS = {".ts", ".js", ".java", ".yml", ".yaml"}
IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__", ".idea", ".vscode", "postman", "test", "tests", "__tests__", "e2e", "coverage"}


@dataclass
class CodeUnit:
    service_name: str
    file_path: str
    line_number: int
    language: str
    snippet: str


def discover_microservices(root_dir: Path) -> Dict[str, Path]:
    """Identifica los microservicios a partir de sus descriptores de proyecto."""
    services: Dict[str, Path] = {}
    for current_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        current_path = Path(current_root)
        if any(marker in files for marker in SERVICE_MARKERS):
            rel = current_path.relative_to(root_dir)
            svc_name = root_dir.name if str(rel) == "." else rel.parts[0]
            if svc_name not in services:
                services[svc_name] = root_dir / svc_name if str(rel) != "." else root_dir
    if not services:
        services[root_dir.name] = root_dir
    return services


def _detect_language(file_path: Path) -> str:
    if file_path.name == "Dockerfile" or file_path.name.startswith("Dockerfile."):
        return "dockerfile"
    ext = file_path.suffix.lower()
    if ext in {".ts", ".js"}:
        return "typescript"
    if ext == ".java":
        return "java"
    if ext in {".yml", ".yaml"}:
        return "yaml"
    return "unknown"


def _extract_code_blocks(content: str, language: str) -> List[tuple[int, str]]:
    """Divide el archivo en bloques lógicos (funciones/endpoints o secciones config) con su línea inicial."""
    lines = content.splitlines()
    if not lines:
        return []

    if language in {"dockerfile", "yaml"}:
        return [(1, "\n".join(lines[:120]))]

    blocks: List[tuple[int, str]] = []
    # Detectar inicios de endpoints, métodos o clases en TS/Java
    pattern = re.compile(
        r"^\s*(@(Get|Post|Put|Patch|Delete|GetMapping|PostMapping|PutMapping|DeleteMapping|ExceptionHandler|Service|RestController|Controller)\b|"
        r"(public|private|protected|async)\s+[\w<>\[\],\s]+\s*\()"
    )

    indices = [idx for idx, line in enumerate(lines) if pattern.search(line)]
    if not indices:
        # Si no hay decoradores/métodos explícitos, analizar en ventanas de 25 líneas
        for start in range(0, len(lines), 25):
            chunk = "\n".join(lines[start:start + 25]).strip()
            if len(chunk) >= 30:
                blocks.append((start + 1, chunk))
        return blocks

    for idx in indices:
        line_text = lines[idx].strip()
        # Evitar capturar firmas aisladas de métodos privados o imports
        if line_text.startswith("private ") and "@" not in lines[max(0, idx - 2)]:
            continue
        start = max(0, idx - 2)
        end = min(len(lines), idx + 16)
        chunk = "\n".join(lines[start:end]).strip()
        if len(chunk) >= 35 and not chunk.startswith("import "):
            blocks.append((start + 1, chunk))

    return blocks


def scan_repository(root_dir: Path) -> tuple[List[str], int, List[CodeUnit]]:
    """Escanea el repositorio completo y retorna servicios, total de archivos y unidades extraídas."""
    services = discover_microservices(root_dir)
    units: List[CodeUnit] = []
    analyzed_files = 0

    for current_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for fname in files:
            fpath = Path(current_root) / fname
            if any(fname.endswith(suffix) for suffix in (".spec.ts", ".test.ts", ".spec.js", ".test.js")) or "vitest.config" in fname:
                continue
            lang = _detect_language(fpath)
            if lang == "unknown":
                continue

            analyzed_files += 1
            rel_path = fpath.relative_to(root_dir)
            svc_name = rel_path.parts[0] if len(rel_path.parts) > 1 and rel_path.parts[0] in services else root_dir.name

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            for line_num, snippet in _extract_code_blocks(content, lang):
                units.append(CodeUnit(
                    service_name=svc_name,
                    file_path=str(rel_path).replace("\\", "/"),
                    line_number=line_num,
                    language=lang,
                    snippet=snippet
                ))

    return sorted(services.keys()), analyzed_files, units