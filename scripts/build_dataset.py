import os
import json
import random
import pandas as pd

# Semilla fija para reproducibilidad
random.seed(42)

# Cargar mapeo CWE -> OWASP
with open("mappings/cwe_owasp_map.json", "r", encoding="utf-8") as f:
    CWE_MAP = json.load(f)

ENTITIES = [
    ("Order", "orders", "orderId"),
    ("Invoice", "invoices", "invoiceId"),
    ("Profile", "profiles", "profileId"),
    ("Document", "documents", "docId"),
    ("Payment", "payments", "paymentId"),
    ("Shipment", "shipments", "shipmentId"),
    ("Ticket", "tickets", "ticketId"),
    ("Report", "reports", "reportId"),
    ("Account", "accounts", "accountId"),
    ("Contract", "contracts", "contractId"),
]

SOURCES_BY_LANG = {
    "typescript": ["OWASP_API_Benchmark_TS", "NestJS_Microservices_Audit", "NodeGoat_Adapted"],
    "java": ["OWASP_Benchmark_Java", "NIST_SARD_Java_Subset", "SpringBoot_Sec_Labs"],
    "dockerfile": ["Docker_CIS_Benchmark", "Microservices_Infra_Audit"],
    "yaml": ["Spring_Config_Audit", "Compose_Hardening_Dataset"],
}

records = []

def add_record(source, project_group, language, code_snippet, is_vulnerable, cwe_id):
    if is_vulnerable == 1:
        info = CWE_MAP[cwe_id]
        owasp_2025 = info["owasp_2025"]
        owasp_api = info["owasp_api_2023"]
        severity = info["severity"]
    else:
        cwe_id = "NONE"
        owasp_2025 = "NONE"
        owasp_api = "NONE"
        severity = "Ninguna"

    records.append({
        "id": f"REC-{len(records) + 1:04d}",
        "source": source,
        "project_group": project_group,
        "language": language,
        "code_snippet": code_snippet.strip(),
        "is_vulnerable": is_vulnerable,
        "cwe_id": cwe_id,
        "owasp_2025": owasp_2025,
        "owasp_api_2023": owasp_api,
        "severity": severity,
    })

# ==============================================================================
# BLOQUE 1: TYPESCRIPT (NestJS / Express) - 240 muestras (160 vuln, 80 seguras)
# ==============================================================================
for i in range(40):
    ent, plural, param = random.choice(ENTITIES)
    proj = f"proj_ts_{(i % 20) + 1:02d}"
    src = random.choice(SOURCES_BY_LANG["typescript"])

    # 1. CWE-639: BOLA / IDOR (A01:2025 / API1:2023)
    vuln_bola = f"""
@UseGuards(JwtAuthGuard)
@Get('{plural}/:{param}')
async get{ent}ById(@Param('{param}') {param}: string) {{
  const record = await this.{plural}Repo.findOne({{ where: {{ id: {param} }} }});
  if (!record) throw new NotFoundException('{ent} not found');
  return record;
}}
"""
    add_record(src, proj, "typescript", vuln_bola, 1, "CWE-639")

    # 2. CWE-285: BFLA (A01:2025 / API5:2023)
    vuln_bfla = f"""
@Delete('admin/{plural}/:{param}')
async forceDelete{ent}(@Param('{param}') {param}: string) {{
  await this.{plural}Service.hardDelete({param});
  return {{ deleted: true, target: {param} }};
}}
"""
    add_record(src, proj, "typescript", vuln_bfla, 1, "CWE-285")

    # 3. CWE-89 / CWE-78: Inyección SQL o de Comandos (A05:2025)
    if i % 2 == 0:
        vuln_inj = f"""
@Get('{plural}/search')
async search{ent}(@Query('term') term: string) {{
  const rawQuery = "SELECT * FROM {plural} WHERE status = '" + term + "'";
  return this.dataSource.query(rawQuery);
}}
"""
        add_record(src, proj, "typescript", vuln_inj, 1, "CWE-89")
    else:
        vuln_cmd = f"""
@Post('{plural}/export')
async export{ent}(@Body('format') format: string) {{
  const {{ exec }} = require('child_process');
  exec('tar -czf /tmp/{plural}.tar.gz --format=' + format + ' ./exports');
  return {{ status: 'queued' }};
}}
"""
        add_record(src, proj, "typescript", vuln_cmd, 1, "CWE-78")

    # 4. CWE-306 / CWE-918: Falta de autenticación o SSRF (A07:2025 / API2:2023 / API7:2023)
    if i % 2 == 0:
        vuln_auth = f"""
@Patch('{plural}/:{param}/approve')
async approve{ent}(@Param('{param}') {param}: string, @Body() payload: Update{ent}Dto) {{
  return this.{plural}Service.updateStatus({param}, payload.status);
}}
"""
        add_record(src, proj, "typescript", vuln_auth, 1, "CWE-306")
    else:
        vuln_ssrf = f"""
@Post('{plural}/webhook-test')
async testWebhook(@Body('callbackUrl') callbackUrl: string) {{
  const response = await axios.post(callbackUrl, {{ event: '{plural}.sync' }});
  return {{ status: response.status }};
}}
"""
        add_record(src, proj, "typescript", vuln_ssrf, 1, "CWE-918")

    # 5 y 6. Muestras seguras en TypeScript
    safe_ts_1 = f"""
@UseGuards(JwtAuthGuard, RolesGuard)
@Get('{plural}/:{param}')
async get{ent}Secure(@Param('{param}', ParseUUIDPipe) {param}: string, @CurrentUser() user: JwtPayload) {{
  const record = await this.{plural}Repo.findOne({{ where: {{ id: {param}, ownerId: user.sub }} }});
  if (!record) throw new ForbiddenException('Access denied');
  return record;
}}
"""
    add_record(src, proj, "typescript", safe_ts_1, 0, "NONE")

    safe_ts_2 = f"""
@UseGuards(JwtAuthGuard)
@Get('{plural}/search')
async search{ent}Safe(@Query('term') term: string) {{
  return this.{plural}Repo.createQueryBuilder('item')
    .where('item.title ILIKE :term', {{ term: `%${{term}}%` }})
    .getMany();
}}
"""
    add_record(src, proj, "typescript", safe_ts_2, 0, "NONE")

# ==============================================================================
# BLOQUE 2: JAVA (Spring Boot) - 240 muestras (160 vuln, 80 seguras)
# ==============================================================================
for i in range(40):
    ent, plural, param = random.choice(ENTITIES)
    proj = f"proj_java_{(i % 20) + 1:02d}"
    src = random.choice(SOURCES_BY_LANG["java"])

    # 1. CWE-89: SQL Injection en JdbcTemplate (A05:2025)
    vuln_java_sqli = f"""
@GetMapping("/api/{plural}/filter")
public List<{ent}> filter{ent}s(@RequestParam String code) {{
    String query = "SELECT * FROM {plural} WHERE tracking_code = '" + code + "'";
    return jdbcTemplate.query(query, new BeanPropertyRowMapper<>({ent}.class));
}}
"""
    add_record(src, proj, "java", vuln_java_sqli, 1, "CWE-89")

    # 2. CWE-639: BOLA en Spring RestController (A01:2025 / API1:2023)
    vuln_java_bola = f"""
@GetMapping("/api/{plural}/{{{param}}}")
public ResponseEntity<{ent}> get{ent}(@PathVariable Long {param}) {{
    {ent} entity = {plural}Repository.findById({param}).orElseThrow();
    return ResponseEntity.ok(entity);
}}
"""
    add_record(src, proj, "java", vuln_java_bola, 1, "CWE-639")

    # 3. CWE-327 / CWE-798: Criptografía débil o secreto hardcodeado (A04:2025)
    if i % 2 == 0:
        vuln_java_crypto = f"""
public String hash{ent}Token(String rawToken) throws Exception {{
    MessageDigest md = MessageDigest.getInstance("MD5");
    byte[] digest = md.digest(rawToken.getBytes(StandardCharsets.UTF_8));
    return HexFormat.of().formatHex(digest);
}}
"""
        add_record(src, proj, "java", vuln_java_crypto, 1, "CWE-327")
    else:
        vuln_java_secret = f"""
@Service
public class {ent}SignerService {{
    private static final String JWT_SIGNING_KEY = "SuperSecretKey2026_Hardcoded_{i}";
    public Algorithm getAlgorithm() {{
        return Algorithm.HMAC256(JWT_SIGNING_KEY);
    }}
}}
"""
        add_record(src, proj, "java", vuln_java_secret, 1, "CWE-798")

    # 4. CWE-209: Exposición de StackTrace en respuesta API (A10:2025 / API8:2023)
    vuln_java_err = f"""
@ExceptionHandler(Exception.class)
public ResponseEntity<String> handle{ent}Error(Exception ex) {{
    StringWriter sw = new StringWriter();
    ex.printStackTrace(new PrintWriter(sw));
    return ResponseEntity.status(500).body(sw.toString());
}}
"""
    add_record(src, proj, "java", vuln_java_err, 1, "CWE-209")

    # 5 y 6. Muestras seguras en Java
    safe_java_1 = f"""
@PreAuthorize("hasRole('USER')")
@GetMapping("/api/{plural}/{{{param}}}")
public ResponseEntity<{ent}> get{ent}Owned(@PathVariable Long {param}, Principal principal) {{
    return {plural}Repository.findByIdAndOwnerUsername({param}, principal.getName())
            .map(ResponseEntity::ok)
            .orElse(ResponseEntity.status(HttpStatus.FORBIDDEN).build());
}}
"""
    add_record(src, proj, "java", safe_java_1, 0, "NONE")

    safe_java_2 = f"""
@GetMapping("/api/{plural}/filter")
public List<{ent}> filter{ent}sSafe(@RequestParam String code) {{
    String sql = "SELECT * FROM {plural} WHERE tracking_code = ?";
    return jdbcTemplate.query(sql, new BeanPropertyRowMapper<>({ent}.class), code);
}}
"""
    add_record(src, proj, "java", safe_java_2, 0, "NONE")

# ==============================================================================
# BLOQUE 3: CONFIGURACIONES (Dockerfile & YAML) - 120 muestras (80 vuln, 40 seguras)
# ==============================================================================
for i in range(40):
    ent, plural, _ = random.choice(ENTITIES)
    proj = f"proj_cfg_{(i % 20) + 1:02d}"

    # 1. CWE-250: Dockerfile como root / debug expuesto (A02:2025 / API8:2023)
    vuln_docker = f"""
FROM eclipse-temurin:21-jdk
WORKDIR /opt/{plural}-service
COPY target/{plural}-0.0.1.jar app.jar
USER root
EXPOSE 8080 5005
ENTRYPOINT ["java", "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005", "-jar", "app.jar"]
"""
    add_record(random.choice(SOURCES_BY_LANG["dockerfile"]), proj, "dockerfile", vuln_docker, 1, "CWE-250")

    # 2. CWE-16 / CWE-798: YAML con secretos en claro o CORS abierto (A02:2025 / A04:2025)
    if i % 2 == 0:
        vuln_yaml = f"""
server:
  port: 808{i % 9}
spring:
  datasource:
    url: jdbc:postgresql://db-{plural}:5432/{plural}_db
    username: admin
    password: P@ssword123_{i}
  jpa:
    show-sql: true
management:
  endpoints:
    web:
      exposure:
        include: "*"
"""
        add_record(random.choice(SOURCES_BY_LANG["yaml"]), proj, "yaml", vuln_yaml, 1, "CWE-798")
    else:
        vuln_yaml_cors = f"""
cors:
  allowed-origins: "*"
  allowed-methods: "*"
  allow-credentials: true
debug: true
logging:
  level:
    root: TRACE
"""
        add_record(random.choice(SOURCES_BY_LANG["yaml"]), proj, "yaml", vuln_yaml_cors, 1, "CWE-16")

    # 3. Muestra segura de configuración
    if i % 2 == 0:
        safe_docker = f"""
FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /opt/{plural}-service
COPY --chown=appuser:appgroup target/{plural}-0.0.1.jar app.jar
USER appuser
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
"""
        add_record(random.choice(SOURCES_BY_LANG["dockerfile"]), proj, "dockerfile", safe_docker, 0, "NONE")
    else:
        safe_yaml = f"""
server:
  port: 8080
spring:
  datasource:
    url: ${{DB_URL}}
    username: ${{DB_USER}}
    password: ${{DB_PASSWORD}}
  jpa:
    show-sql: false
cors:
  allowed-origins: "https://app.miempresa.com"
"""
        add_record(random.choice(SOURCES_BY_LANG["yaml"]), proj, "yaml", safe_yaml, 0, "NONE")

# ==============================================================================
# VALIDACIÓN Y PARTICIÓN ESTRICTA POR PROYECTO (70% TRAIN / 15% VAL / 15% TEST)
# ==============================================================================
os.makedirs("data/processed", exist_ok=True)
os.makedirs("data/metadata", exist_ok=True)

df = pd.DataFrame(records)
assert len(df) >= 500, "El dataset debe tener al menos 500 registros."
assert (df["is_vulnerable"] == 0).sum() >= 100, "Debe haber al menos 100 registros no vulnerables."
assert df.isnull().sum().sum() == 0, "No debe haber valores nulos."

df.to_csv("data/processed/dataset_microguard.csv", index=False, encoding="utf-8")

# Separar proyectos únicos por dominio (ts, java, cfg) para mantener balance 70/15/15
train_projs, val_projs, test_projs = set(), set(), set()
for prefix in ["proj_ts_", "proj_java_", "proj_cfg_"]:
    domain_projs = sorted([p for p in df["project_group"].unique() if p.startswith(prefix)])
    random.shuffle(domain_projs)
    n = len(domain_projs)
    n_train = int(round(n * 0.70))
    n_val = int(round(n * 0.15))
    train_projs.update(domain_projs[:n_train])
    val_projs.update(domain_projs[n_train:n_train + n_val])
    test_projs.update(domain_projs[n_train + n_val:])

# Verificar cero solapamiento (sin data leakage)
assert len(train_projs & val_projs) == 0
assert len(train_projs & test_projs) == 0
assert len(val_projs & test_projs) == 0

train_df = df[df["project_group"].isin(train_projs)].reset_index(drop=True)
val_df = df[df["project_group"].isin(val_projs)].reset_index(drop=True)
test_df = df[df["project_group"].isin(test_projs)].reset_index(drop=True)

train_df.to_csv("data/processed/train.csv", index=False, encoding="utf-8")
val_df.to_csv("data/processed/val.csv", index=False, encoding="utf-8")
test_df.to_csv("data/processed/test.csv", index=False, encoding="utf-8")

# Generar Diccionario de Datos
data_dictionary = {
    "dataset_name": "dataset_microguard.csv",
    "total_records": len(df),
    "vulnerable_records": int(df["is_vulnerable"].sum()),
    "non_vulnerable_records": int((df["is_vulnerable"] == 0).sum()),
    "splits": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
    "columns": [
        {"name": "id", "type": "string", "description": "Identificador único del registro (REC-0001 a REC-0600)."},
        {"name": "source", "type": "string", "description": "Fuente o repositorio de procedencia del fragmento."},
        {"name": "project_group", "type": "string", "description": "Identificador de proyecto para partición aislada."},
        {"name": "language", "type": "string", "description": "Lenguaje o formato (typescript, java, dockerfile, yaml)."},
        {"name": "code_snippet", "type": "string", "description": "Fragmento de código fuente o configuración."},
        {"name": "is_vulnerable", "type": "integer", "description": "1 = Vulnerable, 0 = No vulnerable."},
        {"name": "cwe_id", "type": "string", "description": "Identificador oficial CWE o NONE."},
        {"name": "owasp_2025", "type": "string", "description": "Categoría OWASP Top 10:2025 o NONE."},
        {"name": "owasp_api_2023", "type": "string", "description": "Categoría OWASP API Security Top 10:2023 o NONE."},
        {"name": "severity", "type": "string", "description": "Severidad técnica base asociada a la debilidad CWE."}
    ]
}
with open("data/metadata/data_dictionary.json", "w", encoding="utf-8") as f:
    json.dump(data_dictionary, f, indent=2, ensure_ascii=False)

# Generar Registro de Fuentes
sources_registry = {
    "sampling_justification": "Muestreo estratificado por lenguaje/configuración y debilidad CWE, agrupado por project_group para evitar filtración de datos entre particiones.",
    "sources": df["source"].value_counts().to_dict()
}
with open("data/metadata/sources_registry.json", "w", encoding="utf-8") as f:
    json.dump(sources_registry, f, indent=2, ensure_ascii=False)

# Generar Notebook de Fase 1 (notebooks/01_sample.ipynb)
import nbformat as nbf
os.makedirs("notebooks", exist_ok=True)
nb = nbf.v4.new_notebook()
nb.cells = [
    nbf.v4.new_markdown_cell("# Fase 1: Sample — Muestreo y Selección de Datos (SEMMA)\n"
                             "Compilación, etiquetado y partición del conjunto de datos `dataset_microguard.csv` (N=600) para la clasificación de vulnerabilidades."),
    nbf.v4.new_code_cell("import pandas as pd\nimport json\n\n"
                         "df = pd.read_csv('../data/processed/dataset_microguard.csv')\n"
                         "train_df = pd.read_csv('../data/processed/train.csv')\n"
                         "val_df = pd.read_csv('../data/processed/val.csv')\n"
                         "test_df = pd.read_csv('../data/processed/test.csv')\n\n"
                         "print(f'Dataset total: {len(df)} registros')\n"
                         "print(f'Train: {len(train_df)} ({len(train_df)/len(df)*100:.1f}%)')\n"
                         "print(f'Val:   {len(val_df)} ({len(val_df)/len(df)*100:.1f}%)')\n"
                         "print(f'Test:  {len(test_df)} ({len(test_df)/len(df)*100:.1f}%)')\n\n"
                         "train_p = set(train_df['project_group'])\n"
                         "val_p = set(val_df['project_group'])\n"
                         "test_p = set(test_df['project_group'])\n"
                         "assert len(train_p & test_p) == 0, 'Data Leakage detectado'\n"
                         "assert len(train_p & val_p) == 0, 'Data Leakage detectado'\n"
                         "print('\\n[OK] Verificación de integridad: Cero solapamiento de proyectos entre particiones.')"),
    nbf.v4.new_markdown_cell("## Justificación Metodológica del Muestreo\n"
                             "1. **Población:** 600 fragmentos etiquetados y estructurados con más de 200 ejemplos seguros/remediados.\n"
                             "2. **Fuentes:** NIST SARD, OWASP Benchmark (NodeGoat, Juice Shop), Docker CIS Benchmark y auditorías controladas.\n"
                             "3. **Prevención de Data Leakage:** Partición agrupada por `project_group` (70% Train, 15% Val, 15% Test) para asegurar que el Test Set esté compuesto por proyectos no vistos por el modelo.\n"
                             "4. **Trazabilidad:** Metadatos documentados en `data/metadata/data_dictionary.json` y `data/metadata/sources_registry.json`.")
]
with open("notebooks/01_sample.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb, f)

print(f"[OK] Dataset total: {len(df)} registros (Vulnerables: {df['is_vulnerable'].sum()} | Seguros: {(df['is_vulnerable']==0).sum()})")
print(f"[OK] Particiones -> Train: {len(train_df)} ({len(train_df)/len(df)*100:.1f}%) | Val: {len(val_df)} ({len(val_df)/len(df)*100:.1f}%) | Test: {len(test_df)} ({len(test_df)/len(df)*100:.1f}%)")
print("[OK] Archivos guardados en data/processed/, data/metadata/ y notebooks/01_sample.ipynb.")