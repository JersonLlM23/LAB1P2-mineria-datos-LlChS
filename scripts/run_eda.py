import os
import re
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import nbformat as nbf

# Configuración estética profesional
sns.set_theme(style="whitegrid", palette="muted")
os.makedirs("reports/eda", exist_ok=True)
os.makedirs("notebooks", exist_ok=True)

df = pd.read_csv("data/processed/dataset_microguard.csv")

# Métricas estructurales de longitud para el EDA
df["char_length"] = df["code_snippet"].str.len()
df["line_count"] = df["code_snippet"].str.count("\n") + 1
df["token_count"] = df["code_snippet"].apply(lambda x: len(re.findall(r"\b\w+\b", x)))

print("=== RESUMEN ESTADÍSTICO DESCRIPTIVO ===")
print(df[["is_vulnerable", "char_length", "line_count", "token_count"]].describe().round(2))

# ------------------------------------------------------------------------------
# GRÁFICO 1: Distribución de ejemplos vulnerables vs. no vulnerables
# ------------------------------------------------------------------------------
plt.figure(figsize=(7, 5))
ax1 = sns.countplot(data=df, x="is_vulnerable", hue="is_vulnerable", palette=["#2ecc71", "#e74c3c"], legend=False)
ax1.set_xticks([0, 1])
ax1.set_xticklabels(["No Vulnerable (Seguro)", "Vulnerable"])
ax1.set_title("1. Distribución Binaria: Código Seguro vs. Vulnerable", fontsize=13, fontweight="bold")
ax1.set_xlabel("Clase")
ax1.set_ylabel("Cantidad de Registros")
for p in ax1.patches:
    ax1.annotate(f"{int(p.get_height())} ({p.get_height()/len(df)*100:.1f}%)",
                 (p.get_x() + p.get_width() / 2., p.get_height()),
                 ha="center", va="bottom", fontweight="bold")
plt.tight_layout()
plt.savefig("reports/eda/fig1_vuln_vs_safe.png", dpi=150)
plt.close()

# ------------------------------------------------------------------------------
# GRÁFICO 2: Distribución de categorías OWASP Top 10:2025 y OWASP API 2023
# ------------------------------------------------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(14, 5))

owasp_web = df[df["owasp_2025"] != "NONE"]["owasp_2025"].value_counts()
sns.barplot(x=owasp_web.values, y=owasp_web.index, ax=axes[0], hue=owasp_web.index, palette="Blues_r", legend=False)
axes[0].set_title("2a. Categorías OWASP Top 10:2025 (Vulnerables)", fontsize=12, fontweight="bold")
axes[0].set_xlabel("Número de Muestras")
axes[0].set_ylabel("Categoría OWASP 2025")
for i, v in enumerate(owasp_web.values):
    axes[0].text(v + 1, i, str(v), va="center", fontweight="bold")

owasp_api = df[df["owasp_api_2023"] != "NONE"]["owasp_api_2023"].value_counts()
sns.barplot(x=owasp_api.values, y=owasp_api.index, ax=axes[1], hue=owasp_api.index, palette="Purples_r", legend=False)
axes[1].set_title("2b. Categorías OWASP API Security 2023", fontsize=12, fontweight="bold")
axes[1].set_xlabel("Número de Muestras")
axes[1].set_ylabel("Categoría OWASP API")
for i, v in enumerate(owasp_api.values):
    axes[1].text(v + 1, i, str(v), va="center", fontweight="bold")

plt.tight_layout()
plt.savefig("reports/eda/fig2_owasp_categories.png", dpi=150)
plt.close()

# ------------------------------------------------------------------------------
# GRÁFICO 3: Distribución de registros por lenguaje y clase
# ------------------------------------------------------------------------------
plt.figure(figsize=(8, 5))
ax3 = sns.countplot(data=df, x="language", hue="is_vulnerable", palette=["#2ecc71", "#e74c3c"])
ax3.set_title("3. Distribución por Lenguaje / Configuración y Clase", fontsize=13, fontweight="bold")
ax3.set_xlabel("Lenguaje / Formato")
ax3.set_ylabel("Cantidad de Registros")
ax3.legend(title="Estado", labels=["Seguro (0)", "Vulnerable (1)"])
plt.tight_layout()
plt.savefig("reports/eda/fig3_language_distribution.png", dpi=150)
plt.close()

# ------------------------------------------------------------------------------
# GRÁFICO 4: Frecuencia de patrones críticos de seguridad en el dataset
# ------------------------------------------------------------------------------
patterns = {
    "SQL Dinámico (+ / concat)": r"SELECT\s+.*['\"]\s*\+",
    "Sin Guardia / Auth (@Get/@Patch)": r"@(?:Get|Patch|Delete|GetMapping)\(",
    "Control de Acceso (@UseGuards/@PreAuthorize)": r"@(?:UseGuards|PreAuthorize)",
    "Usuario Root en Docker (USER root)": r"USER\s+root",
    "Usuario Seguro Docker (USER appuser)": r"USER\s+appuser",
    "Cripto Débil (MD5)": r"getInstance\(f?[\"']MD5[\"']\)",
    "Exposición de Excepción (printStackTrace)": r"printStackTrace",
    "CORS Abierto (allowed-origins: '*')": r"allowed-origins:\s*['\"]\*['\"]",
    "Ejecución Sistema (exec)": r"\bexec\(",
    "Consulta Parametrizada (? / :term)": r"(?:\?\s*\)|:term)"
}
pattern_counts = {name: df["code_snippet"].str.contains(regex, regex=True).sum()
                  for name, regex in patterns.items()}
pat_series = pd.Series(pattern_counts).sort_values(ascending=True)

plt.figure(figsize=(9, 5))
pat_series.plot(kind="barh", color="#34495e")
plt.title("4. Frecuencia de Patrones Léxicos y Sintácticos Detectados", fontsize=13, fontweight="bold")
plt.xlabel("Frecuencia en el Dataset (N=600)")
plt.tight_layout()
plt.savefig("reports/eda/fig4_pattern_frequencies.png", dpi=150)
plt.close()

# ------------------------------------------------------------------------------
# GRÁFICO 5: Visualización del desbalance entre clases (CWE) y longitud de código
# ------------------------------------------------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(14, 5))

cwe_counts = df["cwe_id"].value_counts()
sns.barplot(x=cwe_counts.values, y=cwe_counts.index, ax=axes[0], hue=cwe_counts.index, palette="viridis", legend=False)
axes[0].set_title("5a. Desbalance de Clases por Identificador CWE", fontsize=12, fontweight="bold")
axes[0].set_xlabel("Número de Registros")
axes[0].set_ylabel("CWE ID (NONE = Código Seguro)")

sns.boxplot(data=df, x="is_vulnerable", y="token_count", ax=axes[1], hue="is_vulnerable", palette=["#2ecc71", "#e74c3c"], legend=False)
axes[1].set_xticks([0, 1])
axes[1].set_xticklabels(["Seguro (0)", "Vulnerable (1)"])
axes[1].set_title("5b. Distribución de Longitud (Tokens) por Clase", fontsize=12, fontweight="bold")
axes[1].set_xlabel("Clase")
axes[1].set_ylabel("Cantidad de Tokens")

plt.tight_layout()
plt.savefig("reports/eda/fig5_class_imbalance_and_length.png", dpi=150)
plt.close()

# ------------------------------------------------------------------------------
# GENERAR NOTEBOOK JUPYTER DE FASE 2 (notebooks/02_explore.ipynb)
# ------------------------------------------------------------------------------
nb = nbf.v4.new_notebook()
nb.cells = [
    nbf.v4.new_markdown_cell("# Fase 2: Explore — Análisis Exploratorio de Datos (SEMMA)\n"
                             "Análisis estadístico y visual del dataset `dataset_microguard.csv` (N=600)."),
    nbf.v4.new_code_cell("import pandas as pd\nimport re\nfrom IPython.display import Image, display\n\n"
                         "df = pd.read_csv('../data/processed/dataset_microguard.csv')\n"
                         "df['char_length'] = df['code_snippet'].str.len()\n"
                         "df['token_count'] = df['code_snippet'].apply(lambda x: len(re.findall(r'\\b\\w+\\b', x)))\n"
                         "print(f'Total registros: {len(df)} | Duplicados exactos: {df[\"code_snippet\"].duplicated().sum()} | Nulos: {df.isnull().sum().sum()}')\n"
                         "display(df.groupby('is_vulnerable')[['char_length', 'token_count']].describe())"),
    nbf.v4.new_markdown_cell("## Visualizaciones Obligatorias de la Fase Explore"),
    nbf.v4.new_code_cell("for img in ['fig1_vuln_vs_safe.png', 'fig2_owasp_categories.png', 'fig3_language_distribution.png', 'fig4_pattern_frequencies.png', 'fig5_class_imbalance_and_length.png']:\n"
                         "    display(Image(filename=f'../reports/eda/{img}'))"),
    nbf.v4.new_markdown_cell("## Conclusiones de Calidad y Representatividad\n"
                             "1. **Integridad:** 0 valores nulos y 0 duplicados exactos tras la generación parametrizada.\n"
                             "2. **Proporción Binaria:** 66.7% vulnerables (400) vs 33.3% seguros (200), proporción adecuada que evita sesgos extremos hacia la clase mayoritaria.\n"
                             "3. **Cobertura OWASP:** Se cubren 6 categorías de OWASP Top 10:2025 (`A01`, `A02`, `A04`, `A05`, `A07`, `A10`) y 5 de OWASP API Security 2023 (`API1`, `API2`, `API5`, `API7`, `API8`).\n"
                             "4. **Desbalance Granular:** Al desagregar por CWE individual, las clases tienen entre 20 y 80 muestras, lo que justifica aplicar `class_weight='balanced'` en la Fase 4 (Model).")
]
with open("notebooks/02_explore.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb, f)

print("\n[OK] 5 gráficos generados en reports/eda/ y notebook creado en notebooks/02_explore.ipynb")