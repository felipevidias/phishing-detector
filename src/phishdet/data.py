"""Pipeline de preparação dos dados (RF10-RF14).

Ordem: (1) descarte de vazios/malformados; (2) normalização; (3) remoção de duplicidades
exatas e pós-normalização; (4) balanceamento; (5) divisão estratificada por domínio
registrável (sem vazamento) + holdout temporal de phishing.
"""
import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from . import plataformas
from .features import InvalidURL, normalize_url, registrable_domain


def load_phishtank(path) -> pd.DataFrame:
    df = pd.read_csv(path)
    if "verified" in df.columns:
        df = df[df["verified"].astype(str).str.lower() == "yes"]
    out = pd.DataFrame({"url": df["url"]})
    out["submission_time"] = pd.to_datetime(df.get("submission_time"), errors="coerce", utc=True)
    return out


def load_tranco(path, top_n=500_000) -> pd.DataFrame:
    df = pd.read_csv(path, header=None, names=["rank", "domain"], nrows=top_n)
    return df.dropna()


def clean_urls(df: pd.DataFrame):
    """Retorna (df limpo com coluna 'url' normalizada, relatório de contagens)."""
    rep = {"bruto": len(df)}
    df = df.copy()
    df["url"] = df["url"].astype("string").str.strip()
    df = df[df["url"].notna() & (df["url"] != "")]
    rep["apos_remover_vazios"] = len(df)
    df = df.drop_duplicates(subset="url")
    rep["apos_duplicatas_exatas"] = len(df)

    def _norm(u):
        try:
            return normalize_url(u)
        except InvalidURL:
            return None
    df["url"] = df["url"].map(_norm)
    df = df[df["url"].notna()]
    rep["apos_remover_malformadas"] = len(df)
    df = df.drop_duplicates(subset="url")
    rep["apos_duplicatas_normalizadas"] = len(df)
    return df.reset_index(drop=True), rep


def build_legit_urls(tranco: pd.DataFrame, n: int, seed: int) -> pd.DataFrame:
    """Amostra n hosts da Tranco (lista com subdomínios reais) como URLs 'https://<host>'.
    Nenhum 'www.' ou subdomínio é inventado; o 'www.' inicial é ignorado nas características (features.py)."""
    s = tranco.sample(n=min(n, len(tranco)), random_state=seed)
    urls = ["https://" + str(d).strip().lower() for d in s["domain"]]
    return pd.DataFrame({"url": urls, "submission_time": pd.NaT})


def is_platform_url(url: str) -> bool:
    return plataformas.match(urlsplit(url).hostname or "") is not None


def drop_platforms(df: pd.DataFrame):
    """Remove URLs de encurtadores e plataformas de links/hospedagem: pela string do domínio não dá para
    julgar o destino (plataformas.py). Retorna (df filtrado, nº removido)."""
    mask = df["url"].map(is_platform_url)
    return df[~mask].reset_index(drop=True), int(mask.sum())


def add_group(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["group"] = [registrable_domain(urlsplit(u).hostname or "") for u in df["url"]]
    return df


def cap_per_domain(df: pd.DataFrame, max_per_domain: int, seed: int) -> pd.DataFrame:
    """Limita quantas URLs um mesmo domínio registrável pode ter (amostra com semente).

    O PhishTank tem domínios com milhares de URLs (encurtadores como l.ead.me e q-r.to,
    plataformas como adobe.com). Como a divisão agrupa por domínio, um grupo gigante cai
    inteiro em um único conjunto e passa a dominar a validação ou o teste. Requer coluna 'group'."""
    if not max_per_domain:
        return df
    shuffled = df.sample(frac=1.0, random_state=seed)
    keep = shuffled.groupby("group", sort=False).cumcount() < max_per_domain
    return shuffled[keep].sort_index()


def temporal_holdout(df: pd.DataFrame, frac=0.10):
    """Separa os phishing mais recentes (por submission_time) e retira do restante
    qualquer linha cujo domínio apareça nesse conjunto (evita vazamento)."""
    ph = df[(df["label"] == 1) & df["submission_time"].notna()].sort_values("submission_time")
    k = int(len(ph) * frac)
    if k == 0:
        return df, df.iloc[0:0]
    temporal = ph.iloc[-k:]
    rest = df.drop(temporal.index)
    rest = rest[~rest["group"].isin(set(temporal["group"]))]
    return rest, temporal


def balance(df: pd.DataFrame, seed: int) -> pd.DataFrame:
    return cap_per_class(df, df["label"].value_counts().min(), seed)


def cap_per_class(df: pd.DataFrame, n: int, seed: int) -> pd.DataFrame:
    parts = [df[df["label"] == c].sample(n=min(n, int((df["label"] == c).sum())), random_state=seed)
             for c in sorted(df["label"].unique())]
    return pd.concat(parts).reset_index(drop=True)


def group_split(df: pd.DataFrame, seed: int):
    """~72/14/14, estratificado, nenhum domínio registrável em dois conjuntos (RF14, RNF14)."""
    def one_fold(frame, n_splits):
        sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        rest_idx, hold_idx = next(sgkf.split(frame, frame["label"], frame["group"]))
        return frame.iloc[rest_idx], frame.iloc[hold_idx]
    rest, test = one_fold(df, 7)
    train, val = one_fold(rest, 6)
    return train.reset_index(drop=True), val.reset_index(drop=True), test.reset_index(drop=True)


def make_dataset(phishtank_csv, tranco_csv, out_dir="data/processed", report_path="reports/data_report.json",
                 seed=42, top_n=500_000, max_per_class=None, max_per_domain=20) -> dict:
    ph, rep_ph = clean_urls(load_phishtank(phishtank_csv))
    ph["label"] = 1
    ph, rem_ph = drop_platforms(ph)
    rep_ph["apos_remover_encurtadores_plataformas"] = len(ph)
    ph = add_group(ph)
    n_dom = ph["group"].nunique()
    ph = cap_per_domain(ph, max_per_domain, seed).drop(columns="group").reset_index(drop=True)
    rep_ph["apos_limite_por_dominio"] = len(ph)
    n_legit = len(ph) if max_per_class is None else min(len(ph), max_per_class)
    tr = load_tranco(tranco_csv, top_n)
    plat_tr = tr["domain"].astype(str).str.lower().map(lambda d: plataformas.match(d) is not None)
    rem_tr = int(plat_tr.sum())
    tr = tr[~plat_tr]                              # antes da amostragem, para manter o balanceamento
    lg = build_legit_urls(tr, n_legit, seed)
    lg, rep_lg = clean_urls(lg)
    lg["label"] = 0
    full = add_group(pd.concat([ph, lg], ignore_index=True))
    full, temporal = temporal_holdout(full)
    full = balance(full, seed)
    if max_per_class:
        full = cap_per_class(full, max_per_class, seed)
    train, val, test = group_split(full.reset_index(drop=True), seed)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    for name, d in [("train", train), ("val", val), ("test", test), ("temporal", temporal)]:
        d.to_csv(out / f"{name}.csv", index=False)
    report = {"seed": seed, "limite_urls_por_dominio": max_per_domain, "dominios_phishing": n_dom,
              "removidas_encurtadores_plataformas": {"phishtank": rem_ph, f"tranco_top_{top_n}": rem_tr,
                                                     "dominios_nas_listas": plataformas.total()},
              "tranco_hosts_com_subdominio_na_amostra": round(float(lg["url"].map(
                  lambda u: len((urlsplit(u).hostname or "").removeprefix("www.").split(".")) >
                  len(registrable_domain((urlsplit(u).hostname or "").removeprefix("www.")).split("."))).mean()), 4),
              "limpeza_phishtank": rep_ph, "limpeza_tranco": rep_lg,
              "tamanhos": {k: len(v) for k, v in [("train", train), ("val", val), ("test", test), ("temporal_phishing", temporal)]},
              "proporcao_phishing": {k: round(float(v["label"].mean()), 4) for k, v in [("train", train), ("val", val), ("test", test)]},
              "dominios_em_comum_train_test": len(set(train["group"]) & set(test["group"])),
              "dominios_em_comum_train_val": len(set(train["group"]) & set(val["group"])),
              "dominios_em_comum_val_test": len(set(val["group"]) & set(test["group"])),
              "dominios_em_comum_train_temporal": len(set(train["group"]) & set(temporal["group"]))}
    Path(report_path).parent.mkdir(parents=True, exist_ok=True)
    Path(report_path).write_text(json.dumps(report, indent=2, ensure_ascii=False))
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Prepara os dados (PhishTank + Tranco).")
    ap.add_argument("--phishtank", required=True, help="CSV do PhishTank (colunas url, submission_time, verified)")
    ap.add_argument("--tranco", required=True, help="CSV da Tranco com subdomínios (rank,domain; sem cabeçalho), ex.: lista diária ?subdomains=true")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--top-n", type=int, default=500_000)
    ap.add_argument("--max-per-domain", type=int, default=20,
                    help="máximo de URLs de phishing por domínio registrável (0 = sem limite)")
    a = ap.parse_args()
    print(json.dumps(make_dataset(a.phishtank, a.tranco, seed=a.seed, top_n=a.top_n,
                                  max_per_domain=a.max_per_domain), indent=2, ensure_ascii=False))
