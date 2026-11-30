import os
import json
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import nbformat as nbf

from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.multiclass import OneVsRestClassifier
from sklearn.preprocessing import MultiLabelBinarizer
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)
from src.microguard.ml.features import build_feature_pipeline

os.makedirs("models", exist_ok=True)
os.makedirs("reports/assess", exist_ok=True)
os.makedirs("notebooks", exist_ok=True)

# 1. Cargar particiones independientes
train_df = pd.read_csv("data/processed/train.csv")
val_df = pd.read_csv("data/processed/val.csv")
test_df = pd.read_csv("data/processed/test.csv")

X_train, y_train_bin = train_df["code_snippet"], train_df["is_vulnerable"]
X_val, y_val_bin = val_df["code_snippet"], val_df["is_vulnerable"]
X_test, y_test_bin = test_df["code_snippet"], test_df["is_vulnerable"]

# ==============================================================================
# FASE 4.1: MODELADO BINARIO (Comparación Random Forest vs Gradient Boosting)
# ==============================================================================
candidates_bin = {
    "RandomForest": Pipeline([
        ("features", build_feature_pipeline()),
        ("clf", RandomForestClassifier(n_estimators=100, max_depth=6, class_weight="balanced", random_state=42))
    ]),
    "GradientBoosting": Pipeline([
        ("features", build_feature_pipeline()),
        ("clf", GradientBoostingClassifier(n_estimators=150, learning_rate=0.08, max_depth=4, random_state=42))
    ])
}

bin_comparison = []
best_bin_name = None
best_bin_f1 = -1.0
best_bin_model = None

for name, pipe in candidates_bin.items():
    pipe.fit(X_train, y_train_bin)
    preds_val = pipe.predict(X_val)
    p = precision_score(y_val_bin, preds_val)
    r = recall_score(y_val_bin, preds_val)
    f1 = f1_score(y_val_bin, preds_val)
    bin_comparison.append({"Algoritmo": name, "Precision_Val": round(p, 4), "Recall_Val": round(r, 4), "F1_Val": round(f1, 4)})
    if f1 > best_bin_f1:
        best_bin_f1 = f1
        best_bin_name = name
        best_bin_model = pipe

print("=== COMPARACIÓN EXPERIMENTAL BINARIA (VALIDACIÓN) ===")
print(pd.DataFrame(bin_comparison).to_string(index=False))
print(f"[OK] Modelo Binario Seleccionado: {best_bin_name} (F1 Val = {best_bin_f1:.4f})\n")

# ==============================================================================
# FASE 4.2: MODELADO MULTIETIQUETA OWASP (2025 + API 2023)
# ==============================================================================
def extract_owasp_labels(df_subset):
    labels = []
    for _, row in df_subset.iterrows():
        lbls = []
        if str(row["owasp_2025"]) != "NONE":
            lbls.append(str(row["owasp_2025"]))
        if str(row["owasp_api_2023"]) != "NONE":
            lbls.append(str(row["owasp_api_2023"]))
        labels.append(lbls)
    return labels

train_vuln = train_df[train_df["is_vulnerable"] == 1].reset_index(drop=True)
val_vuln = val_df[val_df["is_vulnerable"] == 1].reset_index(drop=True)
test_vuln = test_df[test_df["is_vulnerable"] == 1].reset_index(drop=True)

mlb = MultiLabelBinarizer()
Y_train_multi = mlb.fit_transform(extract_owasp_labels(train_vuln))
Y_val_multi = mlb.transform(extract_owasp_labels(val_vuln))
Y_test_multi = mlb.transform(extract_owasp_labels(test_vuln))

candidates_multi = {
    "LogisticRegression_OVR": Pipeline([
        ("features", build_feature_pipeline()),
        ("clf", OneVsRestClassifier(LogisticRegression(C=0.8, max_iter=1000, class_weight="balanced", random_state=42)))
    ]),
    "CalibratedLinearSVC_OVR": Pipeline([
        ("features", build_feature_pipeline()),
        ("clf", OneVsRestClassifier(CalibratedClassifierCV(LinearSVC(C=1.0, dual="auto", max_iter=3000, class_weight="balanced", random_state=42), cv=3)))
    ])
}

multi_comparison = []
best_multi_name = None
best_multi_f1 = -1.0
best_multi_model = None

for name, pipe in candidates_multi.items():
    pipe.fit(train_vuln["code_snippet"], Y_train_multi)
    preds_val = pipe.predict(val_vuln["code_snippet"])
    f1_macro = f1_score(Y_val_multi, preds_val, average="macro", zero_division=0)
    f1_micro = f1_score(Y_val_multi, preds_val, average="micro", zero_division=0)
    multi_comparison.append({"Algoritmo": name, "F1_Macro_Val": round(f1_macro, 4), "F1_Micro_Val": round(f1_micro, 4)})
    if f1_macro > best_multi_f1:
        best_multi_f1 = f1_macro
        best_multi_name = name
        best_multi_model = pipe

print("=== COMPARACIÓN EXPERIMENTAL MULTIETIQUETA OWASP (VALIDACIÓN) ===")
print(pd.DataFrame(multi_comparison).to_string(index=False))
print(f"[OK] Modelo Multietiqueta Seleccionado: {best_multi_name} (F1 Macro Val = {best_multi_f1:.4f})\n")

# Reentrenar los modelos ganadores con Train + Val antes de la evaluación final en Test
full_train_df = pd.concat([train_df, val_df]).reset_index(drop=True)
best_bin_model.fit(full_train_df["code_snippet"], full_train_df["is_vulnerable"])

full_vuln_df = full_train_df[full_train_df["is_vulnerable"] == 1].reset_index(drop=True)
Y_full_vuln = mlb.transform(extract_owasp_labels(full_vuln_df))
best_multi_model.fit(full_vuln_df["code_snippet"], Y_full_vuln)

# ==============================================================================
# FASE 5: ASSESS — EVALUACIÓN FINAL EN CONJUNTO DE PRUEBA INDEPENDIENTE (TEST)
# ==============================================================================
y_pred_test_bin = best_bin_model.predict(X_test)
test_bin_metrics = {
    "precision": round(precision_score(y_test_bin, y_pred_test_bin), 4),
    "recall": round(recall_score(y_test_bin, y_pred_test_bin), 4),
    "f1_score": round(f1_score(y_test_bin, y_pred_test_bin), 4),
}

print("=== EVALUACIÓN FINAL EN TEST SET INDEPENDIENTE (N=90) ===")
print("Métricas Binarias:", test_bin_metrics)
print(classification_report(y_test_bin, y_pred_test_bin, target_names=["Seguro (0)", "Vulnerable (1)"]))

# Matriz de Confusión Binaria
cm = confusion_matrix(y_test_bin, y_pred_test_bin)
plt.figure(figsize=(6, 5))
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
            xticklabels=["Pred: Seguro", "Pred: Vulnerable"],
            yticklabels=["Real: Seguro", "Real: Vulnerable"])
plt.title(f"Matriz de Confusión en Test ({best_bin_name})", fontsize=12, fontweight="bold")
plt.tight_layout()
plt.savefig("reports/assess/cm_binary_test.png", dpi=150)
plt.close()

# Evaluación Multietiqueta por Categoría OWASP en Test (Evaluación end-to-end con filtro binario)
y_pred_multi_raw = best_multi_model.predict(test_df["code_snippet"])
y_pred_test_multi = y_pred_multi_raw * y_pred_test_bin[:, None]
Y_test_multi_eval = mlb.transform(extract_owasp_labels(test_df))

report_multi_dict = classification_report(
    Y_test_multi_eval, y_pred_test_multi, target_names=mlb.classes_, output_dict=True, zero_division=0
)
print("=== MÉTRICAS POR CATEGORÍA OWASP EN TEST SET ===")
print(classification_report(Y_test_multi_eval, y_pred_test_multi, target_names=mlb.classes_, zero_division=0))

# Gráfico de F1-Score por Categoría OWASP
cat_f1 = {cls: report_multi_dict[cls]["f1-score"] for cls in mlb.classes_}
plt.figure(figsize=(9, 5))
s_f1 = pd.Series(cat_f1).sort_values(ascending=True)
s_f1.plot(kind="barh", color="#2980b9")
plt.title("F1-Score por Categoría OWASP (Test Set Independiente)", fontsize=12, fontweight="bold")
plt.xlabel("F1-Score")
plt.xlim(0, 1.05)
plt.tight_layout()
plt.savefig("reports/assess/f1_by_owasp_category.png", dpi=150)
plt.close()

# ==============================================================================
# SERIALIZACIÓN DE ARTEFACTOS PARA LA CLI (models/)
# ==============================================================================
joblib.dump(best_bin_model, "models/binary_classifier.joblib")
joblib.dump(best_multi_model, "models/multilabel_classifier.joblib")
joblib.dump(mlb, "models/label_binarizer.joblib")

metadata = {
    "binary_model": best_bin_name,
    "multilabel_model": best_multi_name,
    "owasp_classes": list(mlb.classes_),
    "binary_comparison_val": bin_comparison,
    "multilabel_comparison_val": multi_comparison,
    "test_binary_metrics": test_bin_metrics,
    "test_multilabel_macro_f1": round(report_multi_dict["macro avg"]["f1-score"], 4)
}
with open("models/model_metadata.json", "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2, ensure_ascii=False)

# Generar Notebooks de Fase 4 y Fase 5
nb4 = nbf.v4.new_notebook()
nb4.cells = [
    nbf.v4.new_markdown_cell("# Fase 4: Model — Entrenamiento y Comparación de Algoritmos (SEMMA)\n"
                             "Comparación experimental entre algoritmos supervisados para clasificación binaria y multietiqueta OWASP."),
    nbf.v4.new_code_cell("import json, pandas as pd\nwith open('../models/model_metadata.json') as f:\n    meta = json.load(f)\n"
                         "print('Comparación Binaria (Validación):')\ndisplay(pd.DataFrame(meta['binary_comparison_val']))\n"
                         "print('Comparación Multietiqueta OWASP (Validación):')\ndisplay(pd.DataFrame(meta['multilabel_comparison_val']))")
]
with open("notebooks/04_model.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb4, f)

nb5 = nbf.v4.new_notebook()
nb5.cells = [
    nbf.v4.new_markdown_cell("# Fase 5: Assess — Evaluación sobre Conjunto de Prueba Independiente\n"
                             "Evaluación de generalización sobre proyectos aislados (`test.csv`, N=90)."),
    nbf.v4.new_code_cell("import json\nfrom IPython.display import Image, display\nwith open('../models/model_metadata.json') as f:\n    meta = json.load(f)\n"
                         "print('Métricas Binarias en Test:', meta['test_binary_metrics'])\n"
                         "print('F1 Macro Multietiqueta en Test:', meta['test_multilabel_macro_f1'])\n"
                         "display(Image(filename='../reports/assess/cm_binary_test.png'))\n"
                         "display(Image(filename='../reports/assess/f1_by_owasp_category.png'))")
]
with open("notebooks/05_assess.ipynb", "w", encoding="utf-8") as f:
    nbf.write(nb5, f)

print("[OK] Modelos serializados en models/ y notebooks 04_model.ipynb / 05_assess.ipynb generados.")