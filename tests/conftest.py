"""Fixtures SINTÉTICAS: servem apenas para testar o software (código, pipeline, interface).
Nenhuma métrica obtida com elas representa o desempenho real do modelo."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

SYL = ["ba", "ko", "ri", "mu", "tel", "sa", "no", "vi", "lu", "ger", "pa", "do", "fe", "xi", "cor"]


def make_raw_files(tmp_path, n=600, seed=0):
    rng = np.random.default_rng(seed)
    word = lambda k=3: "".join(rng.choice(SYL, k))
    legit = sorted({word(3) + rng.choice([".com", ".org", ".net", ".com.br"]) for _ in range(n * 3)})
    pd.DataFrame({"r": range(1, len(legit) + 1), "d": legit}).to_csv(tmp_path / "tranco.csv", header=False, index=False)
    rows = []
    for i in range(n):
        kind = i % 4
        if kind == 0:
            u = f"http://{word(2)}-{word(2)}-{word(2)}.{rng.choice(['xyz','top','tk'])}/verify/login.php?id={i}"
        elif kind == 1:
            u = f"http://{rng.integers(1,255)}.{rng.integers(0,255)}.{rng.integers(0,255)}.{rng.integers(1,255)}/bank/{word()}"
        elif kind == 2:
            u = f"https://secure.account.update.paypal.{word(2)}-{i}.com/signin"
        else:
            u = f"https://{word(4)}{i}.{rng.choice(['icu','click','work'])}/"
        rows.append(u)
    rows += [rows[0], rows[0], "", "bom dia", "http://", "   "]            # duplicatas e inválidos (CT-M02)
    n_rows = len(rows)
    pd.DataFrame({"phish_id": range(n_rows), "url": rows,
                  "submission_time": pd.date_range("2026-01-01", periods=n_rows, freq="6h").astype(str),
                  "verified": "yes"}).to_csv(tmp_path / "phishtank.csv", index=False)
    return tmp_path / "phishtank.csv", tmp_path / "tranco.csv"


@pytest.fixture(scope="session")
def trained(tmp_path_factory):
    from phishdet.data import make_dataset
    from phishdet.train import train
    d = tmp_path_factory.mktemp("synthetic")
    ph, tr = make_raw_files(d)
    proc, rep = d / "processed", d / "reports"
    data_report = make_dataset(ph, tr, out_dir=proc, report_path=rep / "data_report.json", seed=1)
    res = train(proc, d / "model.joblib", rep, seed=1)
    return {"dir": d, "proc": proc, "reports": rep, "model": d / "model.joblib",
            "data_report": data_report, "result": res, "raw": (ph, tr)}


@pytest.fixture(scope="session")
def bundle(trained):
    from phishdet.classify import load_bundle
    return load_bundle(trained["model"])
