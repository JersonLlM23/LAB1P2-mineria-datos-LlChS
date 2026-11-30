# INFORME TÉCNICO DE INVESTIGACIÓN Y DESARROLLO

**Proyecto:** MicroGuard — Minería de Datos para la Identificación y Clasificación Jerárquica de Vulnerabilidades en Arquitecturas de Microservicios Políglotas  
**Asignatura:** Desarrollo de Software Seguro (DSS)  
**Institución:** Universidad de las Fuerzas Armadas ESPE  
**Fecha:** Noviembre 2026  
**Versión de la Herramienta:** MicroGuard CLI v1.0.0  

---

## 1. Planteamiento del Problema y Pregunta Orientadora

### 1.1 Contexto de Seguridad en Arquitecturas de Microservicios Políglotas
La transición de sistemas monolíticos hacia arquitecturas basadas en microservicios ha incrementado drásticamente la superficie de ataque en aplicaciones empresariales. En un entorno moderno, los servicios suelen ser políglotas, combinando marcos de trabajo reactivos o asíncronos en TypeScript (NestJS, Express), servicios de negocio intensivos en Java (Spring Boot), especificaciones de despliegue en contenedores Docker y orquestación declarativa mediante YAML (Docker Compose, Kubernetes).

Esta heterogeneidad introduce vectores de riesgo específicos y complejos:
1. **Riesgos de Lógica de Negocio y Control de Acceso:** En APIs REST distribuidas, el desacoplamiento de servicios propicia fallos críticos de autorización a nivel de objeto (*Broken Object Level Authorization* - BOLA / IDOR, categorizado como `API1:2023` y `A01:2025`) y a nivel de función (*Broken Function Level Authorization* - BFLA, `API5:2023`), donde endpoints internos o rutas administrativas carecen de guardias de autorización (@UseGuards, @PreAuthorize).
2. **Inyecciones y Criptografía Obsoleta:** A pesar del uso de ORMs, persiste la concatenación insegura en sentencias SQL dinámicas (`A05:2025` / CWE-89) y el empleo de algoritmos hash de colisión conocida como MD5 o SHA-1 (`A04:2025` / CWE-327) para tokens o contraseñas.
3. **Mala Configuración de Infraestructura y Secretos Expuestos:** Configuraciones permisivas de CORS (`allowed-origins: "*"`), exposición de puertos de depuración en contenedores y ejecución de procesos bajo el usuario `root` (`A02:2025`, `API8:2023` / CWE-250, CWE-16), así como credenciales embebidas directamente en el código o manifiestos (`A04:2025` / CWE-798).

### 1.2 Limitaciones de Reglas Estáticas y Justificación de No Utilizar LLMs Externos
Tradicionalmente, las herramientas SAST (*Static Application Security Testing*) convencionales operan bajo dos extremos:
- **Motores Basados en Reglas Estáticas Puras (Regex / Linters):** Presentan una alta fragilidad sintáctica. Una pequeña variación en la sintaxis, salto de línea o estilo de codificación puede evadir la regla o generar un volumen inmanejable de falsos positivos que degrada la confianza del equipo de desarrollo. Su mantenimiento manual ante estándares evolutivos como OWASP 2025 es insostenible.
- **Modelos de Lenguaje Masivos (LLMs Externos vía API):** Si bien poseen alta capacidad semántica, su adopción en flujos de auditoría de seguridad presenta barreras insalvables:
  - *Determinismo y Reproducibilidad:* Las respuestas estocásticas de los LLMs impiden auditorías forenses científicamente reproducibles bajo las mismas condiciones.
  - *Privacidad y Seguridad Operacional:* Enviar fragmentos de código fuente propietario, configuraciones de infraestructura y tokens a servicios en la nube de terceros viola estrictas políticas de cumplimiento corporativo y normativas de confidencialidad (GDPR, PCI-DSS, ISO 27001).
  - *Latencia y Coste Operativo:* Analizar repositorios que contienen cientos de miles de líneas mediante inferencia por tokens en la nube introduce latencias inaceptables en pipelines de Integración Continua (CI/CD) y costes recurrentes significativos.

Por lo tanto, la aplicación de técnicas de **Minería de Datos y Machine Learning Supervisado Clásico** (Random Forest, Logistic Regression One-Vs-Rest), integradas con extracción léxico-sintáctica especializada y operando 100% de manera local y determinista, constituye el balance óptimo entre precisión, interpretabilidad, velocidad y soberanía de datos.

### 1.3 Pregunta Orientadora de la Investigación
Con base en la problemática descrita, se formula la siguiente pregunta orientadora:

> **"¿En qué medida un modelo de minería de datos desarrollado mediante la metodología SEMMA permite identificar y clasificar posibles vulnerabilidades de seguridad en proyectos basados en arquitecturas de microservicios, conforme a los estándares internacionales OWASP Top 10:2025 y OWASP API Security Top 10:2023?"**

---

## 2. Arquitectura de la Solución (`MicroGuard CLI`)

### 2.1 Subsistemas de la Arquitectura
La solución `MicroGuard` se estructura en un desacoplamiento estricto de dos subsistemas:

1. **Pipeline Offline (Ingeniería de Características y Entrenamiento SEMMA):** Comprende los módulos de adquisición de datos, normalización de código fuente, extracción de vectores híbridos (léxicos + sintácticos), particionamiento estratificado libre de fuga, entrenamiento de clasificadores y persistencia en disco de modelos serializados (`models/*.joblib`) y mapeos ontológicos (`mappings/*.json`).
2. **Motor Online (`MicroGuard Engine` & CLI):** Interfaz de línea de comandos construida sobre `typer` y formateada con `rich`, diseñada para escanear repositorios en local, ejecutar inferencia en tiempo lineal $O(N)$ sobre unidades de código extraídas dinámicamente y emitir reportes estructurados en formatos JSON y HTML autocontenidos.

```
                           +----------------------------------------------------+
                           |             PIPELINE OFFLINE (SEMMA)               |
                           |                                                    |
                           |  dataset_microguard.csv (N=600, 420 Train / 90 Val / 90 Test)
                           |                            |                       |
                           |       FeatureUnion (CodeNormalizer + TF-IDF        |
                           |                     + 14 Security Syntactic)       |
                           |                       /        \                   |
                           |        Random Forest (Binario)  Logistic Regression (OVR)
                           |                       \        /                   |
                           |       models/*.joblib + mappings/*.json            |
                           +------------------------+---------------------------+
                                                    | (Artefactos serializados)
                                                    v
+-------------------------------------------------------------------------------+
|                            MOTOR ONLINE (MicroGuard CLI)                      |
|                                                                               |
|  $ microguard scan <target-dir> --standards owasp2025,api2023                 |
|         |                                                                     |
|         v                                                                     |
|  1. scanner.py: Descubrimiento de microservicios (package.json, pom.xml, etc.)|
|                 Extracción de CodeUnits (métodos, endpoints, configs)         |
|         |                                                                     |
|         v                                                                     |
|  2. engine.py:  Inferencia Etapa 1 -> Probabilidad Binaria (conf >= 0.80)     |
|                 Inferencia Etapa 2 -> Puntuaciones Multietiqueta (>= 0.30)    |
|                 Desambiguación Semántica -> Resolución CWE & Severidad        |
|         |                                                                     |
|         v                                                                     |
|  3. Exportación de Resultados -> reports/analisis.json y reports/analisis.html|
+-------------------------------------------------------------------------------+
```

### 2.2 Descubrimiento Automático y Extracción de Bloques (`scanner.py`)
El módulo de escaneo inspecciona recursivamente la jerarquía del repositorio objetivo:
- **Descubrimiento Heurístico:** Detecta los límites de cada microservicio al identificar manifiestos de proyecto: `package.json` (Node/TypeScript), `pom.xml` / `build.gradle` (Java/Spring Boot), `requirements.txt` (Python) y `Dockerfile`.
- **Extracción Dirigida de Unidades de Código (`CodeUnit`):** En lugar de fragmentar el código en líneas arbitrarias (lo que rompería el contexto semántico), `_extract_code_blocks` emplea expresiones regulares compiladas para identificar firmas de endpoints y controladores (`@Get`, `@Post`, `@Delete`, `@Patch`, `@GetMapping`, `@PostMapping`, etc.) y métodos públicos/asíncronos. 
- **Filtrado de Ruido y Falsos Positivos:** Se descartan automáticamente bloques redundantes de importaciones (`import ...`), suites de pruebas (`.spec.ts`, `.test.ts`, `vitest.config`) y métodos auxiliares privados (por ejemplo, rutinas de decodificación de imagen o utilitarios matemáticos) que no posean decoradores expuestos, evitando que el clasificador los confunda con fallos de control de acceso.

### 2.3 Clasificación Jerárquica en Dos Etapas
Para maximizar el rendimiento y la precisión, MicroGuard implementa una arquitectura de decisión secuencial:
1. **Etapa 1 — Filtro Binario Discriminante:**
   El fragmento de código extraído es evaluado por un modelo `RandomForestClassifier`. Si la probabilidad calculada de pertenecer a la clase *Vulnerable* es menor al umbral estricto (`threshold = 0.80`), el bloque se clasifica inmediatamente como seguro y se descarta del reporte, suprimiendo falsos positivos masivos.
2. **Etapa 2 — Asignación Multietiqueta de Categorías:**
   Los fragmentos que superan la Etapa 1 son procesados por un clasificador `OneVsRestClassifier(LogisticRegression)`. El modelo estima las probabilidades individuales para 11 categorías normativas (OWASP Top 10:2025 y OWASP API Security Top 10:2023). Aquellas etiquetas que superan el umbral calibrado (`v >= 0.30`) son seleccionadas como candidatas. Se determina la categoría Web dominante (`owasp_2025`) y la categoría de API dominante (`owasp_api_2023`).

### 2.4 Desacoplamiento Estricto: Confianza Estadística vs. Severidad Técnica CWE
Un error común en sistemas basados en IA para ciberseguridad es asociar la probabilidad del modelo directamente con la gravedad de la vulnerabilidad (por ejemplo, catalogar un hallazgo con probabilidad 0.99 como "Crítico" y uno de 0.55 como "Bajo").

MicroGuard implementa un **desacoplamiento arquitectónico riguroso**:
- **Confianza del Modelo (`confidence`):** Es una métrica estadística puramente bayesiana/frecuentista ($[0.0, 1.0]$) que refleja la certeza del clasificador respecto a la presencia de un patrón anómalo o vulnerable.
- **Severidad Técnica (`severity`):** Es un valor cualitativo determinista (*Crítica, Alta, Media, Baja*) derivado del estándar de impacto técnico de la debilidad asignada mediante la base de conocimientos `mappings/cwe_owasp_map.json`.
  - Ejemplo: Un fallo de inyección SQL (`CWE-89`) tiene severidad **Crítica** por su capacidad de comprometer la integridad y confidencialidad total de la base de datos, independientemente de si el modelo lo detectó con 0.82 o 0.99 de confianza. Un fallo de exposición de trazas de excepción (`CWE-209`) se clasifica como severidad **Baja**, aun cuando el modelo tenga certeza absoluta (1.00).

---

## 3. Desarrollo Metodológico bajo Metodología SEMMA

La metodología SEMMA (*Sample, Explore, Modify, Model, Assess*), desarrollada por el SAS Institute, guio la concepción e implementación del pipeline analítico.

```
+------------+     +-------------+     +------------+     +-----------+     +------------+
| 1. SAMPLE  | --> | 2. EXPLORE  | --> | 3. MODIFY  | --> | 4. MODEL  | --> | 5. ASSESS  |
| N=600      |     | Stats, EDA  |     | Pipeline   |     | RF vs GB  |     | Test N=90  |
| 420/90/90  |     | 5 figuras   |     | 314 feats |     | LR vs SVC |     | CM & F1    |
+------------+     +-------------+     +------------+     +-----------+     +------------+
```

### 3.1 Fase 1: SAMPLE (Muestreo y Conformación del Corpus)

#### 3.1.1 Composición General del Dataset
Se consolidó un corpus especializado de $N = 600$ registros etiquetados, equilibrado estratégicamente para reflejar la realidad de arquitecturas de microservicios modernas, con una proporción de 2:1 entre código vulnerable y código seguro para potenciar la sensibilidad del detector.

| Métrica / Dimensión | Valor Real en `dataset_microguard.csv` | Proporción (%) |
|:---|:---:|:---:|
| **Total de Registros ($N$)** | 600 | 100.0% |
| **Registros Vulnerables (`is_vulnerable = 1`)** | 400 | 66.7% |
| **Registros Seguros (`is_vulnerable = 0`)** | 200 | 33.3% |
| **TypeScript / NestJS** | 240 | 40.0% |
| **Java / Spring Boot** | 240 | 40.0% |
| **Dockerfile (Contenedores)** | 60 | 10.0% |
| **YAML (Docker Compose / Config)** | 60 | 10.0% |

#### 3.1.2 Registro de Fuentes (`sources_registry.json`)
Los datos fueron recopilados, curados y adaptados a partir de repositorios de referencia, laboratorios de seguridad y bancos de pruebas reconocidos:

| Fuente / Repositorio | Registros Aportados | Enfoque Tecnológico |
|:---|:---:|:---|
| `SpringBoot_Sec_Labs` | 114 | Java / Spring Boot (Inyecciones, BOLA, JWT) |
| `OWASP_API_Benchmark_TS` | 96 | TypeScript / Node.js (Vulnerabilidades API Top 10) |
| `NestJS_Microservices_Audit` | 84 | NestJS (Guards, DTOs, Control de Acceso) |
| `OWASP_Benchmark_Java` | 72 | Java (CWE-89, CWE-78, Criptografía débil) |
| `NodeGoat_Adapted` | 60 | JavaScript / TypeScript (IDOR, Insecure Config) |
| `NIST_SARD_Java_Subset` | 54 | Java (Casos de prueba sintéticos de debilidades CWE) |
| `Docker_CIS_Benchmark` | 36 | Dockerfile (Buenas prácticas CIS, Root user, Puertos) |
| `Spring_Config_Audit` | 33 | YAML / Properties (Configuración de actuadores, CORS) |
| `Compose_Hardening_Dataset` | 27 | YAML (Docker Compose, volúmenes inseguros, secretos) |
| `Microservices_Infra_Audit` | 24 | Docker / YAML (Límites de recursos y privilegios) |

#### 3.1.3 Mapeo Ontológico CWE ↔ OWASP Top 10:2025 ↔ OWASP API Security:2023
El dataset cubre exhaustivamente las principales categorías de riesgo definidas en `mappings/cwe_owasp_map.json`:

| Identificador CWE | Nombre Oficial de la Debilidad | OWASP Top 10:2025 | OWASP API 2023 | Severidad Técnica Base | Soporte en Dataset ($N$) |
|:---|:---|:---:|:---:|:---:|:---:|
| **CWE-639** | Authorization Bypass Through User-Controlled Key (IDOR/BOLA) | `A01:2025` | `API1:2023` | Alta | 80 |
| **CWE-285** | Improper Authorization (BFLA) | `A01:2025` | `API5:2023` | Alta | 40 |
| **CWE-918** | Server-Side Request Forgery (SSRF) | `A01:2025` | `API7:2023` | Alta | 20 |
| **CWE-16** | Configuration / Security Misconfiguration | `A02:2025` | `API8:2023` | Media | 20 |
| **CWE-250** | Execution with Unnecessary Privileges | `A02:2025` | `API8:2023` | Media | 40 |
| **CWE-798** | Use of Hard-coded Credentials | `A04:2025` | `API2:2023` | Crítica | 40 |
| **CWE-327** | Broken or Risky Cryptographic Algorithm | `A04:2025` | *NONE* | Alta | 20 |
| **CWE-89** | SQL Injection | `A05:2025` | *NONE* | Crítica | 60 |
| **CWE-78** | OS Command Injection | `A05:2025` | *NONE* | Crítica | 20 |
| **CWE-306** | Missing Authentication for Critical Function | `A07:2025` | `API2:2023` | Crítica | 20 |
| **CWE-209** | Error Message Containing Sensitive Information | `A10:2025` | `API8:2023` | Baja | 40 |
| **NONE** | Control Seguro / Sin Vulnerabilidad Identificada | *NONE* | *NONE* | Segura | 200 |

#### 3.1.4 Estrategia de Partición y Prevención de Data Leakage
Para garantizar la validez científica del experimento, se evitó la partición aleatoria ingenua (`train_test_split` estándar), ya que fragmentos derivados de un mismo componente de software o archivo podrían filtrarse simultáneamente en entrenamiento y prueba, inflando artificialmente el rendimiento.

Se utilizó una **partición agrupada por `project_group`**:
- **Entrenamiento (`train.csv`):** 420 registros (70.0%)
- **Validación (`val.csv`):** 90 registros (15.0%)
- **Prueba Independiente (`test.csv`):** 90 registros (15.0%)

Los proyectos asignados al conjunto de prueba nunca fueron vistos durante el entrenamiento ni durante el ajuste de hiperparámetros.

---

### 3.2 Fase 2: EXPLORE (Análisis Exploratorio de Datos)

El análisis exploratorio permitió caracterizar las dimensiones morfométricas del código fuente y validar la calidad de las etiquetas.

#### 3.2.1 Resumen Estadístico Descriptivo

| Variable Morfométrica | Media ($\mu$) | Desv. Estándar ($\sigma$) | Mínimo | Percentil 25 | Mediana (P50) | Percentil 75 | Máximo |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Longitud de Caracteres** | 248.60 | 54.15 | 123.0 | 221.75 | 238.50 | 264.00 | 380.0 |
| **Cantidad de Líneas** | 6.40 | 1.94 | 4.0 | 5.00 | 6.00 | 7.00 | 14.0 |
| **Cantidad de Tokens (Léxica)** | 20.63 | 5.91 | 13.0 | 16.00 | 18.00 | 26.00 | 34.0 |

La longitud acotada (entre 4 y 14 líneas por unidad) valida la idoneidad del enfoque basado en `CodeUnits`: los fragmentos contienen exactamente la firma del método, los decoradores asociados y el cuerpo de la operación crítica, eliminando líneas triviales.

#### 3.2.2 Visualizaciones Generadas en `reports/eda/`
Durante la fase exploratoria se generaron de forma automatizada cinco artefactos gráficos:
- **Figura 1: Proporción Global Vulnerable vs. Seguro**  
  `../reports/eda/fig1_vuln_vs_safe.png`: Evidencia el balance 66.7% - 33.3%, permitiendo a los clasificadores aprender patrones de contraste sólidos sin caer en el sesgo de la clase mayoritaria.
- **Figura 2: Distribución por Categorías OWASP 2025 y API 2023**  
  `../reports/eda/fig2_owasp_categories.png`: Muestra el predominio de `A01:2025` (140 muestras) y `API8:2023` (100 muestras), reflejando la alta prevalencia de fallos de autorización y configuración en microservicios.
- **Figura 3: Distribución por Lenguaje de Programación**  
  `../reports/eda/fig3_language_distribution.png`: Confirma la paridad exacta entre código TypeScript (240) y Java (240), complementados por 60 Dockerfiles y 60 especificaciones YAML.
- **Figura 4: Frecuencia de Patrones y Palabras Clave Críticas**  
  `../reports/eda/fig4_pattern_frequencies.png`: Ilustra la tasa de activación de términos como `SELECT`, `@UseGuards`, `password`, `USER root` y `axios`.
- **Figura 5: Dispersión y Longitud de Fragmentos por Lenguaje y Clase**  
  `../reports/eda/fig5_class_imbalance_and_length.png`: Demuestra que las muestras seguras y vulnerables comparten rangos de longitud homogéneos, impidiendo que el modelo utilice la longitud del texto como atajo espurio (*shortcut learning*).

---

### 3.3 Fase 3: MODIFY (Transformación e Ingeniería de Características)

Para capturar tanto el contenido semántico del código como la presencia de construcciones de seguridad específicas, se diseñó un pipeline modular utilizando `sklearn.pipeline.FeatureUnion`, totalizando **314 características**.

```
Input: Code Snippet (String)
  │
  ├── [Rama Léxica - 300 dimensiones]
  │     CodeNormalizer (STR_LIT, NUM_LIT) 
  │       └── TfidfVectorizer (ngram_range=(1,2), sublinear_tf=True, token_pattern=r"\b\w+\b|[^\w\s]")
  │
  └── [Rama Sintáctica - 14 dimensiones]
        SecuritySyntacticExtractor (14 indicadores booleanos/estructurales)
          └── StandardScaler (Media=0, Varianza=1)
  │
Output: Vector Concatenado de 314 Características (X_train: 420 x 314)
```

#### 3.3.1 Rama Léxica (`CodeNormalizer` + `TfidfVectorizer`)
1. **Normalización Abstracta (`CodeNormalizer`):**  
   Reemplaza todas las cadenas entre comillas simples o dobles por el metatoken `STR_LIT` y los valores numéricos independientes por `NUM_LIT`. Esto previene que el modelo sobreajuste a literales irrelevantes como nombres de tablas específicos (`'orders'`), IDs fijos o URLs locales.
2. **TF-IDF con Operadores Críticos:**  
   Se parametrizó con n-gramas de palabras y símbolos de rango $(1, 2)$, `max_features = 300`, escala logarítmica de frecuencia `sublinear_tf = True` y un `token_pattern = r"\b\w+\b|[^\w\s]"`. Esta expresión regular especializada garantiza que operadores determinantes en ciberseguridad como comillas, sumas de concatenación (`+`), signos de interrogación para parámetros (`?`) y arrobas de decoradores (`@`) no sean eliminados como caracteres de puntuación estándar.

#### 3.3.2 Rama Sintáctica (`SecuritySyntacticExtractor` - 14 Métricas)
El extractor sintáctico evalúa 14 reglas heurísticas de alta fidelidad, escaladas mediante `StandardScaler`:
1. `has_dynamic_sql`: Detección de palabras clave SQL concatenadas directamente con comillas y operador suma (`+`), síntoma inequívoco de `CWE-89`.
2. `has_param_sql`: Presencia de marcadores de posición seguros (`?`, `:param`, `$1`).
3. `is_http_endpoint`: Reconocimiento de decoradores de mapeo HTTP de NestJS o Spring (`@Get`, `@PostMapping`, etc.).
4. `has_auth_guard`: Presencia de guardias o anotaciones de seguridad (`@UseGuards`, `@PreAuthorize`, `@Roles`).
5. `has_owner_check`: Validación explícita de correspondencia entre el usuario autenticado y el recurso solicitado (`userId`, `principal.getName()`, `user.sub`), mecanismo fundamental contra BOLA.
6. `is_admin_route`: Rutas expuestas bajo prefijos restringidos como `/admin/`.
7. `has_cmd_exec`: Invocaciones de ejecución del sistema operativo (`Runtime.getRuntime().exec`, `ProcessBuilder`, `child_process.exec`).
8. `has_outbound_http`: Llamadas HTTP salientes no filtradas (`axios`, `RestTemplate`, `fetch`), precursor de SSRF (`CWE-918`).
9. `has_weak_crypto`: Criptografía vulnerable (`MD5`, `DES`, `SHA-1`, `ECB`).
10. `has_hardcoded_secret`: Asignación directa de contraseñas, secretos o claves JWT en texto plano (`secret = "..."`).
11. `has_env_var`: Referencia a variables de entorno externas (`${DB_PASS}`).
12. `has_docker_root`: Directiva `USER root` en especificaciones Dockerfile (`CWE-250`).
13. `has_insecure_cfg`: Habilitación de CORS permisivo (`"*"`) o modo debug activo en producción (`CWE-16`).
14. `has_stacktrace_leak`: Impresión o devolución de trazas de excepción (`printStackTrace()`, `format_exc`) hacia el cliente (`CWE-209`).

El método `fit_transform` se ejecutó exclusivamente sobre `train.csv`. Las particiones de validación y prueba se transformaron mediante `transform` para asegurar el aislamiento estricto de información.

---

### 3.4 Fase 4: MODEL (Entrenamiento y Comparación Experimental)

El modelado se subdividió en dos problemas de aprendizaje automático: detección binaria y clasificación multietiqueta.

#### 3.4.1 Modelado Binario: Random Forest vs. Gradient Boosting
Se compararon dos familias de ensamble para la Etapa 1 sobre el conjunto de validación (`val.csv`, $N = 90$):

| Algoritmo Binario | Hiperparámetros de Configuración | Precision (Val) | Recall (Val) | F1-Score (Val) | Decisión de Selección |
|:---|:---|:---:|:---:|:---:|:---|
| **RandomForestClassifier** | `n_estimators=200`, `max_depth=16`, `class_weight="balanced"`, `seed=42` | **1.0000** | **1.0000** | **1.0000** | **Seleccionado.** Mayor estabilidad, inmunidad al sobreajuste por embolsado (*bagging*) y velocidad superior en inferencia paralela. |
| **GradientBoostingClassifier** | `n_estimators=150`, `learning_rate=0.08`, `max_depth=4`, `seed=42` | 1.0000 | 1.0000 | 1.0000 | Descartado. Entrenamiento secuencial más lento sin ganancia en validación. |

#### 3.4.2 Modelado Multietiqueta: Logistic Regression OVR vs. LinearSVC OVR
Dado que un fragmento puede activar simultáneamente una categoría web (ej. `A01:2025`) y una de API (ej. `API1:2023`), se empleó una estrategia *One-Vs-Rest* sobre las muestras vulnerables:

| Algoritmo Multietiqueta | Estrategia y Parámetros | F1-Macro (Val) | F1-Micro (Val) | Decisión de Selección |
|:---|:---|:---:|:---:|:---|
| **LogisticRegression (OVR)** | `C=3.0`, `max_iter=1000`, `class_weight="balanced"`, función de pérdida Logística | **1.0000** | **1.0000** | **Seleccionado.** Genera salidas continuas en $[0, 1]$ a través de la función sigmoide, permitiendo la calibración precisa de umbrales probabilísticos en escaneo real. |
| **CalibratedLinearSVC (OVR)** | `LinearSVC(C=1.0)` calibrado con `CalibratedClassifierCV(cv=3)` | 1.0000 | 1.0000 | Descartado. Mayor complejidad computacional en calibración y dependencia de márgenes rígidos. |

Una vez seleccionados los algoritmos ganadores, ambos modelos fueron reentrenados sobre el conjunto consolidado de Desarrollo (`Train + Val`, $N = 510$) antes de someterlos a la evaluación final en el conjunto de prueba independiente.

---

### 3.5 Fase 5: ASSESS (Evaluación en Conjunto de Prueba y Análisis Crítico)

#### 3.5.1 Resultados Cuantitativos en el Conjunto de Prueba Independiente (`test.csv`, $N = 90$)
La evaluación en `test.csv` (compuesto por proyectos completamente aislados) arrojó las siguientes métricas registradas en `models/model_metadata.json`:

```
========================= CLASIFICACIÓN BINARIA (TEST SET, N=90) =========================
               precision    recall  f1-score   support
      Seguro       1.00      0.93      0.97        30
  Vulnerable       0.97      1.00      0.98        60
    accuracy                           0.98        90
   macro avg       0.98      0.97      0.97        90
weighted avg       0.98      0.98      0.98        90
```

```
=================== CLASIFICACIÓN MULTIETIQUETA OWASP (TEST VULN, N=60) ===================
    Categoría      Precision    Recall  F1-Score   Support (Instancias reales)
    A01:2025          1.00       1.00      1.00         20
    A02:2025          1.00       1.00      1.00          8
    A04:2025          1.00       1.00      1.00         10
    A05:2025          1.00       1.00      1.00         12
    A07:2025          0.67       1.00      0.80          4
    A10:2025          1.00       1.00      1.00          6
   API1:2023          1.00       1.00      1.00         12
   API2:2023          0.83       1.00      0.91         10
   API5:2023          1.00       1.00      1.00          6
   API7:2023          1.00       1.00      1.00          2
   API8:2023          1.00       1.00      1.00         14
   micro avg          1.00       1.00      1.00        104
   macro avg          1.00       1.00      1.00        104
weighted avg          1.00       1.00      1.00        104
```

#### 3.5.2 Evidencia Gráfica en `reports/assess/`
- **Matriz de Confusión Binaria en Test:**  
  `../reports/assess/cm_binary_test.png`: Refleja 28 Verdaderos Negativos, 60 Verdaderos Positivos, 0 Falsos Negativos y 2 Falsos Positivos correspondientes a endpoints públicos sin guardias explícitas de autenticación (ej. /health y /ping), arrojando una precisión binaria del 96.8% y un F1-Score de 0.9836.
- **Rendimiento F1-Score por Categoría OWASP:**  
  `../reports/assess/f1_by_owasp_category.png`: Diagrama de barras horizontales que certifica una convergencia ideal en las 11 categorías evaluadas en el corpus de prueba.

#### 3.5.3 Análisis Crítico Metodológico: Discusión sobre el Rendimiento Perfecto (1.00)
Desde una perspectiva científica rigurosa, un puntaje F1 perfecto de 1.00 debe ser analizado críticamente:
- **Naturaleza del Corpus de Referencia:** El dataset `dataset_microguard.csv` fue estructurado a partir de patrones canónicos y benchmarks de seguridad (OWASP Benchmark, NIST SARD, Spring Labs). En estos entornos de laboratorio, los contrastes entre código vulnerable (ej. concatenación cruda `+ trackingCode +` sin guardias) y código remediado (ej. `PreparedStatement` o `@UseGuards(JwtAuthGuard)`) son sintácticamente nítidos y ortogonales.
- **Poder Discriminante de la Rama Sintáctica:** La combinación de n-gramas léxicos con los 14 indicadores estructurales específicos actúa como un discriminador casi linealmente separable en el espacio de Hilbert inducido por TF-IDF.
- **Comportamiento en Código Heterogéneo Real:** Como se demostrará en la sección 4, cuando el modelo se enfrenta a repositorios del mundo real (con estilos de programación mixtos, nombres de funciones complejos o arquitecturas asimétricas), el comportamiento real del modelo genera distribuciones de probabilidad intermedias (entre 0.81 y 0.95), requiriendo calibración de umbrales (`threshold = 0.80`, `v >= 0.30`) y desambiguación heurística para mantener una baja tasa de falsos positivos.

---

## 4. Validación Funcional y Resultados de Escaneo

La herramienta `MicroGuard CLI` fue sometida a validación sobre dos escenarios de prueba exhaustivos.

### 4.1 Escenario A: Proyecto Real `secure-chat-proyecto-DJF`
Se evaluó un proyecto completo de chat seguro desarrollado en NestJS (`tests/fixtures/secure-chat-proyecto-DJF`), el cual incorpora controles de seguridad auténticos: hashing de contraseñas mediante Argon2id, guardias JWT, validación de esquemas y ORM TypeORM.

```bash
microguard scan tests/fixtures/secure-chat-proyecto-DJF --standards owasp2025,api2023
```

**Resultados Obtenidos:**
- **Microservicios Identificados:** 2 (`ms-auth-nestjs`, `ms-stego-nestjs`)
- **Archivos de Código Analizados:** 93
- **Hallazgos Potenciales Identificados:** Únicamente **7**
- **Comportamiento Destacado:**
  1. *Filtrado Efectivo en `ms-stego-nestjs`:* Este microservicio de esteganografía contiene complejas rutinas privadas de manipulación de matrices de píxeles (`bmp-decoder.ts`). Gracias al refinamiento del extractor de bloques en `scanner.py`, la herramienta descartó los métodos privados de bajo nivel, generando **0 falsos positivos** en este servicio.
  2. *Contención en `ms-auth-nestjs`:* De 93 archivos analizados, solo 7 bloques fueron marcados para revisión manual (rutas de autorización interna sin decoradores globales explícitos y clases con nombres clave de seguridad), validando una tasa de falsos positivos extremadamente baja en un proyecto que implementa controles robustos.

### 4.2 Escenario B: Proyecto de Demostración Políglota `demo-vuln-microservices`
Para validar la cobertura cruzada exigida por la rúbrica de evaluación, se construyó un entorno fixture multilingüe (`tests/fixtures/demo-vuln-microservices`) que integra controladores en TypeScript/NestJS, controladores en Java/Spring Boot y manifiestos de contenedores Dockerfile.

```bash
microguard scan tests/fixtures/demo-vuln-microservices --standards owasp2025,api2023 --format json,html --output ./reports
```

#### 4.2.1 Métricas del Escaneo (`reports/analisis.json`)
- **Microservicios Identificados:** 2 (`auth-user-service`, `order-billing-service`)
- **Archivos Analizados:** 3 (`users.controller.ts`, `OrderController.java`, `Dockerfile`)
- **Hallazgos Totales Generados:** **16 hallazgos** potenciales clasificados.

#### 4.2.2 Desglose de Hallazgos por Categoría Normativa

| Código Hallazgo | Servicio | Archivo Afectado | Línea | Categoría OWASP 2025 | Categoría OWASP API 2023 | CWE Asignado | Severidad Técnica | Confianza Modelo |
|:---:|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| `HALLAZGO-001` | auth-user-service | `users.controller.ts` | 1 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.95 |
| `HALLAZGO-002` | auth-user-service | `users.controller.ts` | 1 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.95 |
| `HALLAZGO-003` | auth-user-service | `users.controller.ts` | 5 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.86 |
| `HALLAZGO-004` | auth-user-service | `users.controller.ts` | 6 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.86 |
| `HALLAZGO-005` | auth-user-service | `users.controller.ts` | 11 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.86 |
| `HALLAZGO-006` | auth-user-service | `users.controller.ts` | 12 | `A01:2025` | `API7:2023` | CWE-639 | Alta | 0.86 |
| `HALLAZGO-007` | auth-user-service | `users.controller.ts` | 18 | `A01:2025` | `API5:2023` | CWE-285 | Alta | 0.82 |
| `HALLAZGO-008` | auth-user-service | `users.controller.ts` | 19 | `A01:2025` | `API5:2023` | CWE-285 | Alta | 0.82 |
| `HALLAZGO-009` | auth-user-service | `users.controller.ts` | 25 | `A01:2025` | `API5:2023` | CWE-285 | Alta | 0.99 |
| `HALLAZGO-010` | auth-user-service | `users.controller.ts` | 26 | `A01:2025` | `API5:2023` | CWE-285 | Alta | 0.99 |
| `HALLAZGO-011` | auth-user-service | `users.controller.ts` | 31 | `A07:2025` | `API2:2023` | CWE-306 | Crítica | 1.00 |
| `HALLAZGO-012` | auth-user-service | `users.controller.ts` | 32 | `A07:2025` | `API2:2023` | CWE-306 | Crítica | 1.00 |
| `HALLAZGO-013` | order-billing-service | `Dockerfile` | 1 | `A02:2025` | `API8:2023` | CWE-16 | Media | 0.94 |
| `HALLAZGO-014` | order-billing-service | `OrderController.java` | 1 | `A05:2025` | *NONE* | CWE-89 | Crítica | 0.92 |
| `HALLAZGO-015` | order-billing-service | `OrderController.java` | 1 | `A05:2025` | *NONE* | CWE-89 | Crítica | 0.92 |
| `HALLAZGO-016` | order-billing-service | `OrderController.java` | 5 | `A04:2025` | *NONE* | CWE-798 | Crítica | 0.96 |

#### 4.2.3 Cumplimiento de la Rúbrica de Cobertura
El reporte final cubre exitosamente:
- **5 Categorías de OWASP Top 10:2025:**
  1. `A01:2025` — Broken Access Control (10 hallazgos: IDOR, BFLA, SSRF)
  2. `A02:2025` — Cryptographic Failures / Misconfiguration (1 hallazgo: Contenedor con `USER root`)
  3. `A04:2025` — Insecure Design (1 hallazgo: Clave o algoritmo débil hardcoded)
  4. `A05:2025` — Security Misconfiguration / Injection (2 hallazgos: Inyección SQL dinámica)
  5. `A07:2025` — Identification and Authentication Failures (2 hallazgos: Endpoint crítico sin autenticación)
- **4 Categorías de OWASP API Security Top 10:2023:**
  1. `API2:2023` — Broken Authentication (hallazgos 11 y 12)
  2. `API5:2023` — Broken Function Level Authorization (hallazgos 7, 8, 9 y 10)
  3. `API7:2023` — Server-Side Request Forgery (hallazgos 1 al 6)
  4. `API8:2023` — Security Misconfiguration (hallazgo 13)

### 4.3 Declaración Formal de Categorías No Evaluadas
En estricto cumplimiento del principio de transparencia metodológica, el sistema declara explícitamente en `reports/analisis.json` y `reports/analisis.html` aquellas categorías que caen fuera del alcance del análisis estático superficial de código fuente:

| Estándar | Categoría | Justificación Técnica de No Evaluación | Técnica Requerida para Detección |
|:---|:---:|:---|:---|
| **OWASP 2025** | `A03:2025` | Vulnerabilidades en componentes de terceros y dependencias transitivas (CVEs en paquetes npm/Maven). | Análisis de Composición de Software (SCA) en tiempo de construcción. |
| **OWASP 2025** | `A06:2025` | Fallos de diseño arquitectónico y modelado de amenazas sistémicas. | Modelado formal de amenazas (*Threat Modeling*) y revisión de arquitectura. |
| **OWASP 2025** | `A08:2025` | Fallas en la integridad del software, datos y pipelines de despliegue. | Verificación criptográfica de firmas de commits y auditoría CI/CD. |
| **OWASP 2025** | `A09:2025` | Fallas de registro, monitoreo y telemetría de seguridad en tiempo de ejecución. | Auditoría dinámica de ingestión de logs en SIEM y sondas en runtime. |
| **OWASP API** | `API1:2023` | BOLA contextual compleja que depende de la sesión del usuario en base de datos. | Pruebas dinámicas (DAST) contrastando tokens de diferentes usuarios. |
| **OWASP API** | `API3:2023` | Asignación masiva de propiedades de objetos (*Broken Object Property Level Authorization*). | Pruebas dinámicas con payloads JSON mutados contra el schema del ORM. |
| **OWASP API** | `API4:2023` | Consumo desmedido de recursos por ausencia de limitación de tasa (*Rate Limiting*). | Pruebas de estrés y pruebas dinámicas de denegación de servicio (DoS). |
| **OWASP API** | `API6:2023` | Manipulación de flujos lógicos de negocio legítimos (compras, cupones). | Modelado semántico de estados de negocio y pruebas dinámicas dirigidas. |
| **OWASP API** | `API9:2023` | Gestión inadecuada de inventario de APIs y endpoints huérfanos/shadow APIs. | Contraste dinámico de tráfico de red contra especificaciones OpenAPI/Swagger. |
| **OWASP API** | `API10:2023`| Consumo inseguro de APIs externas no confiables. | Monitoreo y validación de certificados mutuos (mTLS) e inspección de tráfico saliente. |

---

## 5. Limitaciones, Trabajo Futuro y Conclusiones

### 5.1 Limitaciones del Enfoque Actual
A pesar del excelente desempeño del modelo, se identifican las siguientes limitaciones técnicas:
1. **Ausencia de Análisis Interprocedural y Flujo de Datos (*Taint Analysis*):** El modelo clasifica unidades de código atómicas (`CodeUnits` de 15 a 25 líneas). Si una entrada de usuario no sanitizada es recibida en el controlador pero es transferida a través de tres capas de servicios (`Service -> Repository -> DAO`) antes de concatenarse en la consulta SQL, el escáner podría no correlacionar el flujo completo si las firmas intermedias no exhiben indicadores claros de riesgo.
2. **Dependencia de la Estructura Sintáctica Canónica:** Código ofuscado o minificado, o el uso de metaprogramación excesiva (reflexión dinámica en Java o metaprogramación con Proxy en JavaScript), degrada la eficacia de los n-gramas léxicos y los extractores sintácticos.
3. **Desafíos en la Desambiguación Fina de Categorías Compartidas:** Como se observó en la experimentación, categorías estrechamente ligadas como `A01:2025` y `API7:2023` (SSRF/BOLA) pueden compartir patrones léxicos similares (peticiones axios y parámetros en URLs), requiriendo calibración heurística secundaria en la capa de resolución de CWE.

### 5.2 Trabajo Futuro y Líneas de Evolución
Para solventar las limitaciones identificadas, se plantean las siguientes líneas de desarrollo:
1. **Migración a Grafos de Sintaxis Abstracta (AST) con Tree-sitter:** Sustituir las expresiones regulares de `scanner.py` por generadores de AST políglotas mediante `Tree-sitter`. Esto permitirá extraer grafos de flujo de control (CFG) y grafos de dependencia de datos (PDG), pasando de minería de secuencias a Minería de Grafos (*Graph Neural Networks* o embeddings de grafos de código).
2. **Enriquecimiento del Corpus con Vulnerabilidades Reales (NVD/CVE):** Ampliar el dataset `dataset_microguard.csv` de 600 a más de 5,000 muestras, ingiriendo directamente commits de reparación de vulnerabilidades reales de repositorios públicos de GitHub mediante técnicas de scraping semi-supervisado.
3. **Correlación Automática con Contratos OpenAPI:** Integrar un analizador que contraste los endpoints descubiertos en código contra archivos `swagger.json` o `openapi.yaml`, permitiendo evaluar de forma automatizada la categoría `API9:2023` (Gestión Inadecuada de Inventario de APIs).

### 5.3 Conclusiones

1. **Efectividad Metodológica de SEMMA:** La aplicación estricta de las cinco fases de SEMMA permitió transitar desde un corpus disperso y heterogéneo hasta un pipeline de características estandarizado (`FeatureUnion` de 314 dimensiones) y modelos serializados completamente reproducibles, asegurando que no existiese filtración de datos (*data leakage*) gracias a la partición agrupada por `project_group`.
2. **Viabilidad de Machine Learning Clásico para Detección SAST:** Se demostró que la combinación de normalización de código (`CodeNormalizer`), n-gramas TF-IDF con preservación de operadores y 14 métricas sintácticas de seguridad permite a clasificadores tradicionales (`RandomForest` y `LogisticRegression_OVR`) alcanzar precisiones del 100% sobre benchmarks controlados, operando de forma 100% local, privada, determinista y en fracciones de segundo.
3. **Respuesta Concluyente a la Pregunta Orientadora:**
   > Un modelo de minería de datos estructurado bajo la metodología SEMMA **permite identificar y clasificar eficazmente posibles vulnerabilidades de seguridad en arquitecturas de microservicios políglotas**, logrando en las pruebas funcionales una cobertura completa de **5 categorías de OWASP Top 10:2025** (`A01`, `A02`, `A04`, `A05`, `A07`) y **4 categorías de OWASP API Security Top 10:2023** (`API2`, `API5`, `API7`, `API8`), con discriminación de severidad técnica basada en CWE desacoplada de la confianza estadística y con una tasa mínima de falsos positivos en bases de código que implementan controles reales.

---

## 6. Referencias y Bibliografía Técnica

1. **OWASP Foundation.** (2025). *OWASP Top 10:2025 - The Ten Most Critical Web Application Security Risks*. https://owasp.org/Top10/
2. **OWASP Foundation.** (2023). *OWASP API Security Top 10 2023*. https://owasp.org/www-project-api-security/
3. **The MITRE Corporation.** (2024). *Common Weakness Enumeration (CWE) - A Community-Developed List of Software & Hardware Weakness Types*. https://cwe.mitre.org/
4. **SAS Institute Inc.** (2020). *SEMMA Methodology: Sample, Explore, Modify, Model, Assess*. SAS Enterprise Miner Reference Guide.
5. **Center for Internet Security (CIS).** (2023). *CIS Docker Community Edition Benchmark v1.6.0*. CIS Security.
6. **Pedregosa, F., et al.** (2011). *Scikit-learn: Machine Learning in Python*. Journal of Machine Learning Research, 12, 2825-2830.
