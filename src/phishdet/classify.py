"""Classificação, probabilidade e explicação (RF05, RF07, RF08, RF17).

Não grava URLs em disco nem em log (RNF06) e não abre conexões (RNF04).
"""
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import pandas as pd

from urllib.parse import urlsplit

from . import plataformas
from .features import InvalidURL, extract_features, host_text, normalize_url

LABEL_PHISHING = "potencialmente phishing"
LABEL_LEGIT = "provavelmente legítima"

# Cada descrição só é emitida se o valor da característica a justificar (CT-I08).
_DESCRIBE = {
    "has_ip": lambda v: "O endereço usa um número IP em vez de um nome de domínio." if v >= 1 else None,
    "has_at": lambda v: "A URL contém o caractere '@', que pode disfarçar o destino real." if v >= 1 else None,
    "n_subdomains": lambda v: f"O endereço tem {int(v)} níveis de subdomínio." if v >= 3 else None,
    "host_hyphens": lambda v: f"O nome do domínio contém {int(v)} hífens." if v >= 2 else None,
    "host_digits": lambda v: f"O nome do domínio contém {int(v)} dígitos." if v >= 4 else None,
    "host_length": lambda v: f"O nome do domínio é longo ({int(v)} caracteres)." if v >= 30 else None,
    "suspicious_tld": lambda v: "A terminação do domínio é frequentemente associada a golpes." if v >= 1 else None,
    "n_susp_words_host": lambda v: "O domínio contém palavras típicas de golpes (como login ou verify)." if v >= 1 else None,
    "has_punycode": lambda v: "O domínio usa caracteres internacionais codificados (punycode)." if v >= 1 else None,
    "has_port": lambda v: "A URL indica uma porta de conexão explícita." if v >= 1 else None,
    "host_entropy": lambda v: "O nome do domínio parece uma sequência aleatória de caracteres." if v >= 3.8 else None,
}


class NotAssessable(ValueError):
    """Encurtador ou plataforma de links/hospedagem: o destino não pode ser avaliado pelo endereço."""

    def __init__(self, categoria: str, dominio: str):
        super().__init__(f"{categoria}: {dominio}")
        self.categoria, self.dominio = categoria, dominio


class ModelUnavailable(RuntimeError):
    """Arquivo do modelo ausente ou ilegível."""


@dataclass
class Result:
    label: str
    p_phishing: float
    confidence: float          # probabilidade da classe prevista
    factors: list = field(default_factory=list)
    normalized_url: str = ""

    @property
    def is_phishing(self) -> bool:
        return self.label == LABEL_PHISHING


def load_bundle(path) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ModelUnavailable("O arquivo do modelo não foi encontrado.")
    try:
        bundle = joblib.load(p)
        assert {"model", "feature_names", "baseline"} <= set(bundle)
    except Exception:
        raise ModelUnavailable("O arquivo do modelo está corrompido ou é incompatível.") from None
    return bundle


def _p_phish(model, X) -> "pd.Series":
    idx = list(model.classes_).index(1)
    return model.predict_proba(X)[:, idx]


def _ngram_trechos(model, text: str, k=3) -> list:
    """Trechos (n-gramas) do próprio domínio que mais aumentam a probabilidade de phishing, se o modelo for
    Pipeline(ColumnTransformer com TF-IDF 'txt', LogisticRegression). Só cita trechos presentes no texto."""
    try:
        ct, lr = model[0], model[-1]
        vec = ct.named_transformers_["txt"]
        sl = ct.output_indices_["txt"]
    except (AttributeError, KeyError, TypeError, IndexError):
        return []
    v = vec.transform([text]).tocoo()
    coef = lr.coef_[0][sl]
    vocab = vec.get_feature_names_out()
    contrib = sorted(((float(coef[j] * val), vocab[j]) for j, val in zip(v.col, v.data)), reverse=True)
    out = []
    for c, g in contrib:
        g = g.strip()
        if c <= 0 or len(g) < 3 or "." in g or any(g in o or o in g for o in out):
            continue
        out.append(g)
        if len(out) == k:
            break
    return [g for g in out if g in text]


def classify(raw_url: str, bundle: dict) -> Result:
    url = normalize_url(raw_url)          # levanta InvalidURL antes de tocar no modelo (RF02)
    m = plataformas.match(urlsplit(url).hostname or "")
    if m:                                 # não classifica: o domínio não diz nada sobre o destino
        raise NotAssessable(*m)
    names, model = bundle["feature_names"], bundle["model"]
    text_col = bundle.get("text_feature")
    feats = extract_features(url)
    x = pd.DataFrame([[feats[n] for n in names]], columns=names)
    if text_col:
        x[text_col] = host_text(url)
    p = float(_p_phish(model, x)[0])

    # Explicação por oclusão: quanto a probabilidade cai ao trocar cada característica
    # pelo valor típico de URL legítima. Funciona para qualquer algoritmo (RF08).
    variants = pd.concat([x] * len(names), ignore_index=True)
    for i, n in enumerate(names):
        variants.loc[i, n] = bundle["baseline"][n]
    delta = p - _p_phish(model, variants)
    ranked = sorted(zip(names, delta), key=lambda t: -t[1])
    factors = []
    for n, d in ranked:
        text = _DESCRIBE.get(n, lambda v: None)(feats[n])
        if text and d > 0 and len(factors) < 4:
            factors.append(text)
    if text_col:
        # Oclusão do texto do domínio inteiro: quanto a probabilidade cai sem os n-gramas.
        sem_texto = x.copy(); sem_texto[text_col] = ""
        d_txt = p - float(_p_phish(model, sem_texto)[0])
        trechos = _ngram_trechos(model, x[text_col].iloc[0]) if d_txt > 0.05 else []
        if trechos:
            factors.insert(0 if d_txt >= max([d for _, d in ranked] + [0]) else len(factors),
                           "O nome do domínio contém sequências de letras comuns em endereços de golpes conhecidos: "
                           + ", ".join(f"“{t}”" for t in trechos) + ".")
            factors = factors[:4]
    phishing = p >= 0.5
    if not factors:
        factors = (["O conjunto de características se assemelha ao de golpes conhecidos, sem um fator isolado dominante."]
                   if phishing else
                   ["Não foram encontrados sinais de risco comuns na estrutura do endereço."])
    return Result(LABEL_PHISHING if phishing else LABEL_LEGIT, p,
                  p if phishing else 1 - p, factors, url)
