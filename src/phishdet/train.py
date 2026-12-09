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
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier, VotingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedGroupKFold, cross_validate
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .features import HOST_FEATURES, TEXT_FEATURE, extract_features, host_text

TARGETS = {"recall_phishing": 0.90, "precision_phishing": 0.85, "f1_macro": 0.88,
           "accuracy": 0.90, "cv_f1_std_max": 0.03, "temporal_recall_drop_max": 0.10}


def feature_matrix(df: pd.DataFrame, names) -> pd.DataFrame:
    return pd.DataFrame([extract_features(u) for u in df["url"]])[list(names)]


def model_frame(df: pd.DataFrame, names) -> pd.DataFrame:
    """Entrada dos modelos: características numéricas + texto do host (n-gramas). Mesma montagem em classify."""
    X = feature_matrix(df, names)
    X[TEXT_FEATURE] = [host_text(u) for u in df["url"]]
    return X


def _tfidf():
    return TfidfVectorizer(analyzer="char", ngram_range=(2, 4), min_df=2, sublinear_tf=True, dtype=np.float32)


# Família -> ordem de simplicidade (desempate) e se é a referência original (LR x RF).
FAMILIAS = {"LogisticRegression": 0, "RandomForest": 3, "TfidfLR": 1, "TfidfHostLR": 2,
            "HistGradientBoosting": 4, "VotacaoTfidfHGB": 5}
REFERENCIA = ("LogisticRegression", "RandomForest")


def candidates(seed, names=HOST_FEATURES):
    names = list(names)
    num = lambda: ColumnTransformer([("num", "passthrough", names)])
    num_sc = lambda: ColumnTransformer([("num", StandardScaler(), names)])
    txt = lambda: ColumnTransformer([("txt", _tfidf(), TEXT_FEATURE)])
    both = lambda: ColumnTransformer([("txt", _tfidf(), TEXT_FEATURE), ("num", StandardScaler(), names)])
    for C in (0.1, 1.0, 10.0):
        yield "LogisticRegression", {"C": C}, make_pipeline(num_sc(), LogisticRegression(C=C, max_iter=2000, random_state=seed))
    for depth in (12, None):
        yield "RandomForest", {"max_depth": depth}, make_pipeline(num(), RandomForestClassifier(
            n_estimators=200, max_depth=depth, min_samples_leaf=2, n_jobs=-1, random_state=seed))
    for C in (1.0, 10.0):
        yield "TfidfLR", {"C": C}, make_pipeline(txt(), LogisticRegression(C=C, max_iter=3000, random_state=seed))
    for lr in (0.05, 0.1):
        yield "HistGradientBoosting", {"learning_rate": lr}, make_pipeline(num(), HistGradientBoostingClassifier(
            learning_rate=lr, max_iter=300, random_state=seed))
    for C in (1.0, 10.0):
        yield "TfidfHostLR", {"C": C}, make_pipeline(both(), LogisticRegression(C=C, max_iter=3000, random_state=seed))
    yield "VotacaoTfidfHGB", {}, VotingClassifier([
        ("txt", make_pipeline(txt(), LogisticRegression(C=1.0, max_iter=3000, random_state=seed))),
        ("hgb", make_pipeline(num(), HistGradientBoostingClassifier(learning_rate=0.1, max_iter=300, random_state=seed)))],
        voting="soft")


def choose(best: dict) -> tuple:
    """Critério de escolha, decidido só pela validação cruzada.
    1) Referência (critério original): RF só prevalece sobre a LR se ganhar >= 0,01 de recall.
    2) Outra família substitui a referência só se recall >= ref + 0,01 E precisão >= ref - 0,01;
       entre as que passarem, vence o maior recall (desempate até 0,005: a mais simples)."""
    lr, rf = best["LogisticRegression"][0], best["RandomForest"][0]
    ref = "RandomForest" if rf["recall_media"] - lr["recall_media"] >= 0.01 else "LogisticRegression"
    r = best[ref][0]
    ok = [f for f, (row, _) in best.items() if f not in REFERENCIA
          and row["recall_media"] >= r["recall_media"] + 0.01 and row["precision_media"] >= r["precision_media"] - 0.01]
    if not ok:
        return ref, ref
    top = max(best[f][0]["recall_media"] for f in ok)
    return min((f for f in ok if best[f][0]["recall_media"] >= top - 0.005), key=FAMILIAS.get), ref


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


def importances(model, names, X=None, y=None, seed=0) -> pd.DataFrame:
    """|coeficientes| (LR), importâncias (RF) ou importância por permutação (demais). Para n-gramas, o nome
    é 'ngrama:<trecho>'. Retorna as 200 mais importantes, normalizadas sobre o total."""
    est = model[-1] if hasattr(model, "steps") else model
    if hasattr(est, "coef_") or hasattr(est, "feature_importances_"):
        vals = np.abs(est.coef_[0]) if hasattr(est, "coef_") else est.feature_importances_
        cols = model[0].get_feature_names_out() if hasattr(model, "steps") and hasattr(model[0], "get_feature_names_out") else list(names)
        cols = [c.replace("txt__", "ngrama:").replace("num__", "") for c in cols]
    else:
        pi = permutation_importance(model, X, y, n_repeats=5, random_state=seed, scoring="f1_macro")
        cols, vals = list(X.columns), np.clip(pi.importances_mean, 0, None)
    df = pd.DataFrame({"feature": cols, "importance": vals / max(vals.sum(), 1e-12)})
    return df.sort_values("importance", ascending=False, kind="stable").head(200).reset_index(drop=True)


def _single_thread(model):
    """Predição em uma thread: em paralelo, a Random Forest soma as árvores em ordem variável e as
    probabilidades mudam ~1e-16 entre chamadas, quebrando CT-M14/CT-I16 (comparação exata)."""
    model.set_params(**{k: 1 for k in model.get_params() if k == "n_jobs" or k.endswith("__n_jobs")})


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
    Xtr, Xva, Xte = (model_frame(d, feature_names) for d in (tr, va, te))
    ytr, yva, yte = tr["label"].to_numpy(), va["label"].to_numpy(), te["label"].to_numpy()

    # Comparação com os mesmos folds e a mesma semente (RF16, CT-M07, CT-M08)
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = list(cv.split(Xtr, ytr, tr["group"]))
    scoring = {"recall": "recall", "precision": "precision", "f1_macro": "f1_macro", "accuracy": "accuracy"}
    table, best = [], {}
    for name, params, est in candidates(seed, feature_names):
        s = cross_validate(est, Xtr, ytr, cv=folds, scoring=scoring)
        row = {"algoritmo": name, "parametros": str(params),
               **{f"{k}_media": float(s[f"test_{k}"].mean()) for k in scoring},
               "f1_macro_desvio": float(s["test_f1_macro"].std())}
        table.append(row)
        if name not in best or row["f1_macro_media"] > best[name][0]["f1_macro_media"]:
            best[name] = (row, est)
    pd.DataFrame(table).to_csv(rdir / "cv_comparison.csv", index=False)
    chosen, referencia = choose(best)
    row, model = best[chosen]
    model.fit(Xtr, ytr)
    _single_thread(model)

    dummy = DummyClassifier(strategy="stratified", random_state=seed).fit(Xtr[list(feature_names)], ytr)
    idx = list(model.classes_).index(1)
    p_te = model.predict_proba(Xte)[:, idx]
    pred_te = (p_te >= 0.5).astype(int)
    res = {"seed": seed, "modelo_escolhido": chosen, "parametros": row["parametros"],
           "referencia_lr_x_rf": referencia,
           "criterio_escolha": ("Referência: RF só prevalece sobre a LR com recall CV >= +0,01. Outra família substitui a "
                                "referência só com recall CV >= ref + 0,01 e precisão CV >= ref - 0,01; vence o maior recall."),
           "cv": row, "cv_comparacao": table,
           "validacao": metrics(yva, model.predict(Xva), model.predict_proba(Xva)[:, idx]),
           "teste": metrics(yte, pred_te, p_te),
           "baseline_dummy_teste": metrics(yte, dummy.predict(Xte[list(feature_names)])),
           "subgrupos_atipicos": subgroup_report(te, yte, pred_te, Xte),
           "classes_treino": {"phishing": float(ytr.mean()), "n": int(len(ytr))}}
    t = res["teste"]
    # Temporal (CT-M10)
    tp = pdir / "temporal.csv"
    if tp.exists() and len(pd.read_csv(tp)):
        tdf = pd.read_csv(tp)
        rec = float(model.predict(model_frame(tdf, feature_names)).mean())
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
    imp = importances(model, feature_names, Xva, yva, seed); imp.to_csv(rdir / "feature_importance.csv", index=False)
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
    joblib.dump({"model": model, "feature_names": list(feature_names), "text_feature": TEXT_FEATURE, "baseline": baseline,
                 "meta": {"modelo": chosen, "seed": seed, **res["ambiente"]}}, model_path, compress=3)
    (rdir / "metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Treina, compara e avalia os modelos.")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    r = train(seed=a.seed)
    print(json.dumps({k: r[k] for k in ("modelo_escolhido", "teste", "metas")}, indent=2, ensure_ascii=False))
