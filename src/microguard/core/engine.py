import json
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
import joblib
from jinja2 import Template
from src.microguard.core.scanner import CodeUnit

NON_EVALUATED_CATEGORIES = {
    "owasp2025": {
        "A03:2025": "No evaluada (requiere análisis SCA de dependencias en tiempo de construcción)",
        "A06:2025": "No evaluada (requiere revisión arquitectónica de diseño)",
        "A08:2025": "No evaluada (requiere verificación de firmas/integridad CI/CD)",
        "A09:2025": "No evaluada (requiere auditoría dinámica de telemetría y SIEM)"
    },
    "api2023": {
        "API3:2023": "No evaluada en el alcance actual del dataset",
        "API4:2023": "No evaluada (requiere pruebas dinámicas de rate-limiting y carga)",
        "API6:2023": "No evaluada (requiere modelado semántico de flujos de negocio)",
        "API9:2023": "No evaluada (requiere contraste dinámico contra especificación OpenAPI)",
        "API10:2023": "No evaluada (requiere monitoreo de integraciones externas)"
    }
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Reporte de Seguridad MicroGuard - {{ project }}</title>
<style>
  body { font-family: 'Segoe UI', Arial, sans-serif; margin: 24px; background: #f4f6f9; color: #1f2937; }
  .header { background: #1e293b; color: #fff; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
  .cards { display: flex; gap: 16px; margin-bottom: 20px; }
  .card { background: #fff; padding: 16px; border-radius: 8px; flex: 1; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
  .card h3 { margin: 0; font-size: 13px; color: #64748b; text-transform: uppercase; }
  .card p { margin: 8px 0 0; font-size: 26px; font-weight: bold; }
  table { width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
  th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e2e8f0; font-size: 13px; vertical-align: top; }
  th { background: #334155; color: #fff; }
  .badge { padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; color: #fff; }
  .Crítica { background: #dc2626; } .Alta { background: #ea580c; } .Media { background: #d97706; } .Baja { background: #2563eb; }
  pre { background: #0f172a; color: #e2e8f0; padding: 8px; border-radius: 4px; overflow-x: auto; font-size: 11px; max-width: 360px; }
</style>
</head>
<body>
  <div class="header">
    <h1>MICROGUARD SECURITY SCAN</h1>
    <p>Proyecto: <strong>{{ project }}</strong> | Fecha: {{ timestamp }} | Estándares: {{ standards | join(', ') }}</p>
  </div>
  <div class="cards">
    <div class="card"><h3>Microservicios</h3><p>{{ services | length }}</p></div>
    <div class="card"><h3>Archivos Analizados</h3><p>{{ files_count }}</p></div>
    <div class="card"><h3>Hallazgos Potenciales</h3><p>{{ findings | length }}</p></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Servicio / Archivo</th><th>Estándares OWASP / CWE</th><th>Problema y Evidencia</th><th>Confianza / Severidad</th><th>Recomendación</th>
      </tr>
    </thead>
    <tbody>
      {% for f in findings %}
      <tr>
        <td><strong>{{ f.id }}</strong><br><small>{{ f.status }}</small></td>
        <td><strong>{{ f.service }}</strong><br>{{ f.file }}<br>Línea: {{ f.line }}</td>
        <td>
          {% if f.owasp_2025 != 'NONE' %}<div><strong>Web:</strong> {{ f.owasp_2025 }}</div>{% endif %}
          {% if f.owasp_api_2023 != 'NONE' %}<div><strong>API:</strong> {{ f.owasp_api_2023 }}</div>{% endif %}
          <div><strong>CWE:</strong> {{ f.cwe_id }}</div>
        </td>
        <td><strong>{{ f.problem }}</strong><pre>{{ f.evidence }}</pre></td>
        <td>Confianza ML: <strong>{{ f.confidence }}</strong><br><br><span class="badge {{ f.severity }}">{{ f.severity }}</span><br><small>{{ f.severity_justification }}</small></td>
        <td>{{ f.remediation }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</body>
</html>
"""


class MicroGuardEngine:
    def __init__(self, base_dir: Path):
        self.bin_model = joblib.load(base_dir / "models" / "binary_classifier.joblib")
        self.multi_model = joblib.load(base_dir / "models" / "multilabel_classifier.joblib")
        self.mlb = joblib.load(base_dir / "models" / "label_binarizer.joblib")
        with open(base_dir / "mappings" / "cwe_owasp_map.json", "r", encoding="utf-8") as f:
            self.cwe_map = json.load(f)

    def _resolve_cwe_details(self, owasp_web: str, owasp_api: str, snippet: str) -> Dict[str, str]:
        s_lower = snippet.lower()
        # Desambiguar CWE cuando varias debilidades comparten categoría OWASP
        if owasp_api == "API2:2023" or owasp_web == "A07:2025":
            if any(k in s_lower for k in ("password", "secret", "signing_key", "api_key")):
                cwe_key = "CWE-798"
            else:
                cwe_key = "CWE-306"
            info = self.cwe_map[cwe_key]
            return {"cwe_id": cwe_key, "problem": info["name"], "severity": info["severity"], "remediation": info["remediation"]}

        if owasp_api == "API5:2023":
            info = self.cwe_map["CWE-285"]
            return {"cwe_id": "CWE-285", "problem": info["name"], "severity": info["severity"], "remediation": info["remediation"]}

        if owasp_api == "API1:2023" or owasp_web == "A01:2025":
            info = self.cwe_map["CWE-639"]
            return {"cwe_id": "CWE-639", "problem": info["name"], "severity": info["severity"], "remediation": info["remediation"]}

        for cwe_id, info in self.cwe_map.items():
            if (owasp_web != "NONE" and info["owasp_2025"] == owasp_web) or (
                owasp_api != "NONE" and info["owasp_api_2023"] == owasp_api
            ):
                return {"cwe_id": cwe_id, "problem": info["name"], "severity": info["severity"], "remediation": info["remediation"]}

        return {
            "cwe_id": "CWE-284",
            "problem": "Control de acceso o configuración insuficiente",
            "severity": "Media",
            "remediation": "Verificar guards de autenticación, autorización por rol y validación de parámetros."
        }

    def analyze(self, units: List[CodeUnit], standards: List[str], threshold: float = 0.80) -> List[Dict[str, Any]]:
        if not units:
            return []

        snippets = [u.snippet for u in units]
        probs_bin = self.bin_model.predict_proba(snippets)[:, 1]
        probs_multi = self.multi_model.predict_proba(snippets)

        findings = []
        for idx, unit in enumerate(units):
            conf = float(probs_bin[idx])
            if conf < threshold:
                continue

            label_scores = dict(zip(self.mlb.classes_, probs_multi[idx]))
            web_candidates = {k: v for k, v in label_scores.items() if k.endswith(":2025") and v >= 0.30}
            api_candidates = {k: v for k, v in label_scores.items() if k.startswith("API") and v >= 0.30}

            owasp_web = max(web_candidates, key=web_candidates.get) if ("owasp2025" in standards and web_candidates) else "NONE"
            owasp_api = max(api_candidates, key=api_candidates.get) if ("api2023" in standards and api_candidates) else "NONE"

            # Si ninguna categoría supera 0.30, descartar falso positivo
            if owasp_web == "NONE" and owasp_api == "NONE":
                continue

            status = "Requiere verificación"
            details = self._resolve_cwe_details(owasp_web, owasp_api, unit.snippet)

            findings.append({
                "id": f"HALLAZGO-{len(findings) + 1:03d}",
                "service": unit.service_name,
                "file": unit.file_path,
                "line": unit.line_number,
                "problem": details["problem"],
                "evidence": unit.snippet[:280],
                "owasp_2025": owasp_web,
                "owasp_api_2023": owasp_api,
                "cwe_id": details["cwe_id"],
                "confidence": round(conf, 2),
                "severity": details["severity"],
                "severity_justification": f"Severidad {details['severity']} determinada por impacto técnico de {details['cwe_id']} (desacoplada de la confianza estadística).",
                "remediation": details["remediation"],
                "status": status
            })

        return findings


def export_reports(
    project_name: str,
    services: List[str],
    files_count: int,
    findings: List[Dict[str, Any]],
    standards: List[str],
    formats: List[str],
    output_dir: Path
) -> List[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report_payload = {
        "tool": "MicroGuard CLI v1.0",
        "project": project_name,
        "timestamp": timestamp,
        "standards_evaluated": standards,
        "non_evaluated_categories": NON_EVALUATED_CATEGORIES,
        "summary": {
            "microservices_count": len(services),
            "microservices": services,
            "files_analyzed": files_count,
            "potential_findings": len(findings)
        },
        "findings": findings
    }

    if "json" in formats:
        json_path = output_dir / "analisis.json"
        json_path.write_text(json.dumps(report_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        generated.append(json_path)

    if "html" in formats:
        html_path = output_dir / "analisis.html"
        rendered = Template(HTML_TEMPLATE).render(
            project=project_name,
            timestamp=timestamp,
            standards=standards,
            services=services,
            files_count=files_count,
            findings=findings
        )
        html_path.write_text(rendered, encoding="utf-8")
        generated.append(html_path)

    return generated