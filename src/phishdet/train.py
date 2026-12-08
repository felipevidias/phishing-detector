"""Treino, comparação de modelos e avaliação (RF10, RF15, RF16, RF17; CT-M04..M15)."""
import argparse
import json
import platform
from datetime import date
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import calibration_curve
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedGroupKFold, cross_validate
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .features import HOST_FEATURES, extract_features

TARGETS = {"recall_phishing": 0.90, "precision_phishing": 0.85, "f1_macro": 0.88,
           "accuracy": 0.90, "cv_f1_std_max": 0.03, "temporal_recall_drop_max": 0.10}


def feature_matrix(df: pd.DataFrame, names) -> pd.DataFrame:
    return pd.DataFrame([extract_features(u) for u in df["url"]])[list(names)]


def candidates(seed):
    for C in (0.1, 1.0, 10.0):
        yield "LogisticRegression", {"C": C}, make_pipeline(
            StandardScaler(), LogisticRegression(C=C, max_iter=2000, random_state=seed))
    for depth in (12, None):
        yield "RandomForest", {"max_depth": depth}, RandomForestClassifier(
            n_estimators=200, max_depth=depth, min_samples_leaf=2, n_jobs=-1, random_state=seed)


def metrics(y, pred, proba=None) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    m = {"accuracy": accuracy_score(y, pred), "precision_phishing": precision_score(y, pred, zero_division=0),
         "recall_phishing": recall_score(y, pred, zero_division=0),
         "f1_phishing": f1_score(y, pred, zero_division=0), "f1_macro": f1_score(y, pred, average="macro"),
         "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
         "fpr": fp / max(fp + tn, 1), "fnr": fn / max(fn + tp, 1)}
    if proba is not None:
        m["brier"] = brier_score_loss(y, proba)
    return {k: (float(v) if isinstance(v, (np.floating, float)) else v) for k, v in m.items()}


def importances(model, names) -> pd.DataFrame:
    est = model[-1] if hasattr(model, "steps") else model
    vals = np.abs(est.coef_[0]) if hasattr(est, "coef_") else est.feature_importances_
    return pd.DataFrame({"feature": list(names), "importance": vals / vals.sum()}).sort_values("importance", ascending=False)


def subgroup_report(df, y, pred, X) -> dict:
    """CT-M12: taxas de erro em grupos de URLs atípicas (dentro do conjunto de teste)."""
    groups = {"dominio_com_3+_hifens": X["host_hyphens"] >= 3, "3+_subdominios": X["n_subdomains"] >= 3,
              "dominio_longo_30+": X["host_length"] >= 30, "tld_suspeito": X["suspicious_tld"] == 1,
              "url_longa_100+": df["url"].str.len() >= 100}
    out = {}
    for name, mask in groups.items():
        mask = mask.to_numpy()
        n = int(mask.sum())
        if n == 0:
            out[name] = {"n": 0}; continue
        yy, pp = y[mask], pred[mask]
        out[name] = {"n": n, "fpr": float(((pp == 1) & (yy == 0)).sum() / max((yy == 0).sum(), 1)),
                     "fnr": float(((pp == 0) & (yy == 1)).sum() / max((yy == 1).sum(), 1))}
    return out


def train(processed_dir="data/processed", model_path="models/model.joblib", reports_dir="reports",
          seed=42, feature_names=HOST_FEATURES) -> dict:
    pdir, rdir = Path(processed_dir), Path(reports_dir)
    rdir.mkdir(parents=True, exist_ok=True); Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    tr, va, te = (pd.read_csv(pdir / f"{n}.csv") for n in ("train", "val", "test"))
    Xtr, Xva, Xte = (feature_matrix(d, feature_names) for d in (tr, va, te))
    ytr, yva, yte = tr["label"].to_numpy(), va["label"].to_numpy(), te["label"].to_numpy()

    # Comparação com os mesmos folds e a mesma semente (RF16, CT-M07, CT-M08)
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = list(cv.split(Xtr, ytr, tr["group"]))
    scoring = {"recall": "recall", "precision": "precision", "f1_macro": "f1_macro", "accuracy": "accuracy"}
    table, best = [], {}
    for name, params, est in candidates(seed):
        s = cross_validate(est, Xtr, ytr, cv=folds, scoring=scoring)
        row = {"algoritmo": name, "parametros": str(params),
               **{f"{k}_media": float(s[f"test_{k}"].mean()) for k in scoring},
               "f1_macro_desvio": float(s["test_f1_macro"].std())}
        table.append(row)
        if name not in best or row["f1_macro_media"] > best[name][0]["f1_macro_media"]:
            best[name] = (row, est)
    pd.DataFrame(table).to_csv(rdir / "cv_comparison.csv", index=False)
    lr_row, rf_row = best["LogisticRegression"][0], best["RandomForest"][0]
    # Critério: RF só prevalece se ganhar >= 1 p.p. de recall (preferência por simplicidade/explicabilidade)
    chosen = "RandomForest" if rf_row["recall_media"] - lr_row["recall_media"] >= 0.01 else "LogisticRegression"
    row, model = best[chosen]
    model.fit(Xtr, ytr)
    # Predição em uma thread: com n_jobs=-1 a Random Forest soma as árvores em paralelo e as
    # probabilidades variam ~1e-16 entre chamadas, quebrando CT-M14/CT-I16 (comparação exata).
    if "n_jobs" in model.get_params():
        model.set_params(n_jobs=1)

    dummy = DummyClassifier(strategy="stratified", random_state=seed).fit(Xtr, ytr)
    idx = list(model.classes_).index(1)
    p_te = model.predict_proba(Xte)[:, idx]
    pred_te = (p_te >= 0.5).astype(int)
    res = {"seed": seed, "modelo_escolhido": chosen, "parametros": row["parametros"],
           "criterio_escolha": "RF somente se recall CV superar a Regressão Logística em >= 0,01",
           "cv": row, "cv_comparacao": table,
           "validacao": metrics(yva, model.predict(Xva), model.predict_proba(Xva)[:, idx]),
           "teste": metrics(yte, pred_te, p_te),
           "baseline_dummy_teste": metrics(yte, dummy.predict(Xte)),
           "subgrupos_atipicos": subgroup_report(te, yte, pred_te, Xte),
           "classes_treino": {"phishing": float(ytr.mean()), "n": int(len(ytr))}}
    t = res["teste"]
    # Temporal (CT-M10)
    tp = pdir / "temporal.csv"
    if tp.exists() and len(pd.read_csv(tp)):
        tdf = pd.read_csv(tp)
        rec = float(model.predict(feature_matrix(tdf, feature_names)).mean())
        res["temporal"] = {"n": int(len(tdf)), "recall": rec, "queda_pp": t["recall_phishing"] - rec}
    res["metas"] = {
        "recall_phishing": t["recall_phishing"] >= TARGETS["recall_phishing"],
        "precision_phishing": t["precision_phishing"] >= TARGETS["precision_phishing"],
        "f1_macro": t["f1_macro"] >= TARGETS["f1_macro"], "accuracy": t["accuracy"] >= TARGETS["accuracy"],
        "cv_f1_std": row["f1_macro_desvio"] <= TARGETS["cv_f1_std_max"],
        "supera_baseline": t["f1_macro"] > res["baseline_dummy_teste"]["f1_macro"],
        "temporal_queda": (res["temporal"]["queda_pp"] <= TARGETS["temporal_recall_drop_max"]) if "temporal" in res else None}
    res["ambiente"] = {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
                       "data": date.today().isoformat()}

    # Artefatos: importâncias (CT-M11), calibração (CT-M13), erros (CT-M04/M12), matriz de confusão
    imp = importances(model, feature_names); imp.to_csv(rdir / "feature_importance.csv", index=False)
    res["top_features"] = imp.head(5).to_dict("records")
    res["feature_dominante"] = bool(imp["importance"].iloc[0] > 0.5)
    frac, mean_p = calibration_curve(yte, p_te, n_bins=10)
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.8))
    ax[0].plot([0, 1], [0, 1], "--", c="gray"); ax[0].plot(mean_p, frac, "o-")
    ax[0].set(title="Curva de calibração (teste)", xlabel="Probabilidade prevista", ylabel="Fração de phishing")
    cm = np.array([[t["confusion_matrix"]["tn"], t["confusion_matrix"]["fp"]], [t["confusion_matrix"]["fn"], t["confusion_matrix"]["tp"]]])
    ax[1].imshow(cm, cmap="Blues"); ax[1].set(title="Matriz de confusão (teste)", xticks=[0, 1], yticks=[0, 1],
        xticklabels=["legítima", "phishing"], yticklabels=["legítima", "phishing"], xlabel="Previsto", ylabel="Real")
    for (i, j), v in np.ndenumerate(cm):
        ax[1].text(j, i, int(v), ha="center", va="center", color="black" if v < cm.max() / 2 else "white")
    fig.tight_layout(); fig.savefig(rdir / "avaliacao.png", dpi=150); plt.close(fig)
    err = te.assign(p_phishing=p_te, previsto=pred_te)
    err = err[err["label"] != err["previsto"]]
    pd.concat([err[err["label"] == 1].head(50), err[err["label"] == 0].head(50)]).to_csv(rdir / "erros_amostra.csv", index=False)

    baseline = {n: float(np.median(Xtr[ytr == 0][n])) for n in feature_names}
    joblib.dump({"model": model, "feature_names": list(feature_names), "baseline": baseline,
                 "meta": {"modelo": chosen, "seed": seed, **res["ambiente"]}}, model_path, compress=3)
    (rdir / "metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Treina, compara e avalia os modelos.")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    r = train(seed=a.seed)
    print(json.dumps({k: r[k] for k in ("modelo_escolhido", "teste", "metas")}, indent=2, ensure_ascii=False))
