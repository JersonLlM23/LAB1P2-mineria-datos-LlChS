import pandas as pd
import nbformat as nbf
from src.microguard.ml.features import build_feature_pipeline

train_df = pd.read_csv("data/processed/train.csv")
val_df = pd.read_csv("data/processed/val.csv")
test_df = pd.read_csv("data/processed/test.csv")

pipeline = build_feature_pipeline()
X_train = pipeline.fit_transform(train_df["code_snippet"])
X_val = pipeline.transform(val_df["code_snippet"])
X_test = pipeline.transform(test_df["code_snippet"])

print(f"[OK] Matriz de características Train: {X_train.shape}")
print(f"[OK] Matriz de características Val:   {X_val.shape}")
print(f"[OK] Matriz de características Test:  {X_test.shape}")

# Generar notebook de Fase 3 (notebooks/03_modify.ipynb)
nb = nbf.v4.new_notebook()
nb.cells = [
    nbf.v4.new_markdown_cell("# Fase 3: Modify — Preparación y Transformación de Datos (SEMMA)\n"
                             "Construcción del pipeline reproducible (`FeatureUnion`) que combina normalización léxica + TF-IDF (n-gramas 1,2) con 14 métricas sintácticas de seguridad."),
    nbf.v4.new_code_cell("import sys\nsys.path.append('..')\nimport pandas as pd\nfrom src.microguard.ml.features import build_feature_pipeline\n\n"
                         "train_df = pd.read_csv('../data/processed/train.csv')\n"
                         "val_df = pd.read_csv('../data/processed/val.csv')\n"
                         "test_df = pd.read_csv('../data/processed/test.csv')\n\n"
                         "fe_pipeline = build_feature_pipeline()\n"
                         "X_train = fe_pipeline.fit_transform(train_df['code_snippet'])\n"
                         "X_val = fe_pipeline.transform(val_df['code_snippet'])\n"
                         "X_test = fe_pipeline.transform(test_df['code_snippet'])\n\n"
                         "print('Shape Train:', X_train.shape)\n"
                         "print('Shape Val:  ', X_val.shape)\n"
                         "print('Shape Test: ', X_test.shape)"),
    nbf.v4.new_markdown_cell("## Justificación de Transformaciones\n"
                             "1. **CodeNormalizer:** Abstrae literales de cadenas (`STR_LIT`) y números (`NUM_LIT`) para evitar sobreajuste a nombres de tablas o valores fijos.\n"
                             "2. **TF-IDF con operadores:** Captura tanto palabras clave del lenguaje (`@UseGuards`, `SELECT`, `USER`) como operadores críticos (`+`, `?`, `*`).\n"
                             "3. **Extracción Sintáctica:** Incorpora 14 indicadores estructurales de seguridad estandarizados con `StandardScaler`.\n"
                             "4. **Independencia de Particiones:** `fit_transform` se ejecuta exclusivamente sobre `train.csv` para prevenir fuga de datos hacia validación y prueba.")
]
with open("notebooks/03_modify.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb, f)

print("[OK] Notebook creado en notebooks/03_modify.ipynb")