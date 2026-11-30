# MicroGuard CLI — Clasificación de Vulnerabilidades en Microservicios mediante Minería de Datos

Herramienta de análisis estático inteligente (SAST) desarrollada bajo la metodología **SEMMA** (*Sample, Explore, Modify, Model, Assess*) para identificar patrones de vulnerabilidades en arquitecturas de microservicios y clasificarlos según **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**

## Instalación y Ejecución

```bash
# 1. Crear y activar entorno virtual
python -m venv .venv
.venv\Scripts\activate

# 2. Instalar dependencias y paquete CLI en modo editable
pip install pandas numpy scikit-learn joblib typer rich pyyaml jinja2 matplotlib seaborn nbformat
pip install -e . --no-build-isolation

# 3. Ejecutar escaneo desde el directorio raíz del proyecto objetivo
cd tests/fixtures/secure-chat-proyecto-DJF
microguard scan --standards owasp2025,api2023 --format json,html --output ..\..\..\reports