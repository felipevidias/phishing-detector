import json, socket, time, logging
import joblib, numpy as np, pandas as pd, pytest
from phishdet.classify import classify, load_bundle, ModelUnavailable, LABEL_PHISHING, LABEL_LEGIT
from phishdet.data import clean_urls
from phishdet.train import train

ALL_OK = {LABEL_PHISHING, LABEL_LEGIT}


def test_CT_M01_divisao_sem_vazamento(trained):
    tr, va, te = (pd.read_csv(trained["proc"] / f"{n}.csv") for n in ("train", "val", "test"))
    assert not set(tr["url"]) & set(te["url"])
    assert not set(tr["group"]) & set(te["group"]) and not set(tr["group"]) & set(va["group"]) and not set(va["group"]) & set(te["group"])
    for d in (tr, va, te):
        assert 0.35 < d["label"].mean() < 0.65          # estratificação aproximada


def test_CT_M01_limite_por_dominio():
    from phishdet.data import cap_per_domain
    df = pd.DataFrame({"url": [f"https://l.ead.me/{i}" for i in range(100)] + ["https://a.com/", "https://b.org/"],
                       "group": ["ead.me"] * 100 + ["a.com", "b.org"]})
    out = cap_per_domain(df, 20, seed=1)
    assert out["group"].value_counts().max() == 20 and {"a.com", "b.org"} <= set(out["group"])
    assert out.equals(cap_per_domain(df, 20, seed=1))          # determinístico
    assert len(cap_per_domain(df, 0, seed=1)) == len(df)       # 0 = sem limite


def test_CT_M02_limpeza(trained):
    rep = trained["data_report"]["limpeza_phishtank"]
    assert rep["bruto"] > rep["apos_remover_vazios"] >= rep["apos_remover_malformadas"] >= rep["apos_duplicatas_normalizadas"]
    ph, _ = trained["raw"]
    df, r = clean_urls(pd.read_csv(ph))
    assert df["url"].is_unique and df["url"].str.len().min() > 0


def test_CT_M03_balanceamento(trained):
    tr = pd.read_csv(trained["proc"] / "train.csv")
    assert 0.45 <= tr["label"].mean() <= 0.55


def test_CT_M04_artefatos_de_avaliacao(trained):
    for f in ("metrics.json", "avaliacao.png", "cv_comparison.csv", "feature_importance.csv", "erros_amostra.csv"):
        assert (trained["reports"] / f).exists()
    t = trained["result"]["teste"]
    assert {"accuracy", "precision_phishing", "recall_phishing", "f1_macro", "confusion_matrix"} <= set(t)


def test_CT_M06_M07_baseline_e_comparacao(trained):
    r = trained["result"]
    assert "baseline_dummy_teste" in r and r["modelo_escolhido"] in ("LogisticRegression", "RandomForest")
    from phishdet.train import FAMILIAS
    assert {x["algoritmo"] for x in r["cv_comparacao"]} == set(FAMILIAS)
    assert r["referencia_lr_x_rf"] in ("LogisticRegression", "RandomForest")
    assert r["metas"]["supera_baseline"]       # verifica apenas o mecanismo, com dados sintéticos


def test_CT_M09_reprodutibilidade(trained, tmp_path):
    r2 = train(trained["proc"], tmp_path / "m2.joblib", tmp_path / "rep2", seed=1)
    assert r2["teste"]["f1_macro"] == pytest.approx(trained["result"]["teste"]["f1_macro"], abs=1e-9)
    assert r2["cv"]["f1_macro_media"] == pytest.approx(trained["result"]["cv"]["f1_macro_media"], abs=1e-9)


def test_CT_M13_probabilidades(bundle):
    X = pd.DataFrame([[0] * len(bundle["feature_names"])], columns=bundle["feature_names"])
    p = bundle["model"].predict_proba(X)
    assert (p >= 0).all() and (p <= 1).all() and p.sum(axis=1)[0] == pytest.approx(1.0)


def test_CT_M13_brier_registrado(trained):
    assert 0 <= trained["result"]["teste"]["brier"] <= 1


def test_CT_M14_persistencia(trained, tmp_path):
    b1 = load_bundle(trained["model"])
    joblib.dump(b1, tmp_path / "copy.joblib"); b2 = load_bundle(tmp_path / "copy.joblib")
    te = pd.read_csv(trained["proc"] / "test.csv")
    from phishdet.train import feature_matrix
    X = feature_matrix(te, b1["feature_names"])
    assert np.array_equal(b1["model"].predict_proba(X), b2["model"].predict_proba(X))


def test_CT_M15_ordenacao_por_contribuicao(trained):
    imp = pd.read_csv(trained["reports"] / "feature_importance.csv")
    assert imp["importance"].is_monotonic_decreasing and len(imp) > 3


def test_CT_I06_classificacao_valida(bundle):
    urls = ["google.com", "https://www.bb.com.br/", "http://192.168.1.5/login", "http://a-b-c-d.xyz/verify?id=1",
            "https://secure.account.paypal.evil-9.com/signin", "exemplo.org/x/y/z", "http://x.top", "https://sub.sub.sub.sub.site.net/",
            "http://paypal.com@evil.click/", "https://bücher.de/"]
    for u in urls:
        assert classify(u, bundle).label in ALL_OK


def test_CT_I07_probabilidade_coerente(bundle):
    r = classify("http://192.168.1.5/login", bundle)
    assert 0 <= r.p_phishing <= 1 and (r.p_phishing >= 0.5) == r.is_phishing
    assert r.confidence == pytest.approx(r.p_phishing if r.is_phishing else 1 - r.p_phishing)


def test_CT_I08_explicacao_so_cita_fatores_reais(bundle):
    r = classify("http://a.b.c.d.e.secure-login.xyz/x@y", bundle)
    text = " ".join(r.factors).lower()
    assert "ip em vez" not in text                    # não há IP na URL
    r2 = classify("http://10.0.0.1/a@b", bundle)
    assert "ip" in " ".join(r2.factors).lower() or "assemelha" in " ".join(r2.factors).lower()
    assert r.factors


def test_CT_I09_carregamento(trained, tmp_path):
    assert load_bundle(trained["model"])["model"] is not None
    with pytest.raises(ModelUnavailable): load_bundle(tmp_path / "nao_existe.joblib")
    bad = tmp_path / "bad.joblib"; bad.write_bytes(b"lixo")
    with pytest.raises(ModelUnavailable): load_bundle(bad)


def test_CT_I10_desempenho(bundle):
    t = []
    for i in range(50):
        s = time.perf_counter(); classify(f"http://site{i}-login.example.xyz/a?b={i}", bundle); t.append(time.perf_counter() - s)
    assert max(t) <= 3.0


def test_CT_I11_sem_acesso_a_rede(bundle, monkeypatch):
    def boom(*a, **k): raise AssertionError("tentativa de conexão de rede")
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert classify("http://exemplo-teste.xyz/login", bundle).label in ALL_OK


def test_CT_I14_nao_persistencia(bundle, tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    caplog.set_level(logging.DEBUG)
    secret = "http://url-secreta-nao-gravar.xyz/abc"
    classify(secret, bundle)
    assert list(tmp_path.iterdir()) == []
    assert all("url-secreta" not in r.getMessage() for r in caplog.records)


def test_CT_I15_pipeline_ponta_a_ponta(trained):
    assert trained["model"].exists() and (trained["reports"] / "metrics.json").exists()
    assert trained["data_report"]["dominios_em_comum_train_test"] == 0


def test_CT_I16_determinismo(bundle):
    rs = [classify("http://login-verify.a.b.c.xyz/x", bundle) for _ in range(5)]
    assert all((r.label, r.p_phishing, r.factors) == (rs[0].label, rs[0].p_phishing, rs[0].factors) for r in rs)


def test_CT_I18_checklist_do_repositorio():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    for m in ("features.py", "data.py", "train.py", "classify.py", "ui_text.py"):
        assert (root / "src/phishdet" / m).exists()
    assert (root / "app.py").exists() and (root / "requirements.txt").exists()
    readme = (root / "README.md").read_text(encoding="utf-8")
    for k in ("acesso ao sistema", "reprodução", "limitações"):
        assert k in readme.lower()


def test_CT_M07_criterio_de_escolha():
    from phishdet.train import choose
    row = lambda rec, prec: ({"recall_media": rec, "precision_media": prec}, None)
    base = {"LogisticRegression": row(0.50, 0.80), "RandomForest": row(0.60, 0.80)}
    assert choose({**base, "TfidfLR": row(0.605, 0.90)}) == ("RandomForest", "RandomForest")      # ganho < 0,01
    assert choose({**base, "TfidfLR": row(0.70, 0.75)}) == ("RandomForest", "RandomForest")       # derruba precisão
    assert choose({**base, "TfidfLR": row(0.70, 0.80), "TfidfHostLR": row(0.68, 0.85)})[0] == "TfidfLR"
    assert choose({**base, "TfidfLR": row(0.70, 0.80), "TfidfHostLR": row(0.698, 0.85)})[0] == "TfidfLR"  # desempate: mais simples
    assert choose({"LogisticRegression": row(0.60, 0.8), "RandomForest": row(0.605, 0.8)}) == ("LogisticRegression", "LogisticRegression")


def test_CT_I05_texto_do_host_treino_inferencia(bundle):
    from phishdet.train import model_frame
    from phishdet.features import host_text, normalize_url, TEXT_FEATURE
    url = normalize_url("HTTPS://WWW.Login-Secure.Example.xyz/a")
    assert host_text(url) == "example.xyz"                         # só o domínio registrável (CT-M11)
    assert host_text(normalize_url("mail.google.com")) == host_text(normalize_url("google.com")) == "google.com"
    assert host_text(normalize_url("internetbanking.caixa.gov.br")) == "caixa.gov.br"
    fr = model_frame(pd.DataFrame({"url": [url]}), bundle["feature_names"])
    assert fr[TEXT_FEATURE].iloc[0] == host_text(url)
    assert list(fr.columns) == list(bundle["feature_names"]) + [TEXT_FEATURE]


def test_CT_M02_remove_encurtadores_e_plataformas():
    from phishdet.data import drop_platforms
    df = pd.DataFrame({"url": ["https://t.co/a", "https://x.github.io/", "https://exemplo.com/", "https://l.ead.me/b"]})
    out, n = drop_platforms(df)
    assert n == 3 and out["url"].tolist() == ["https://exemplo.com/"]


def test_lista_de_controle_fixa(bundle):
    import sys
    from pathlib import Path
    from phishdet import plataformas
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
    from lista_controle import avaliar, carregar_lista
    lista = carregar_lista()
    assert 30 <= len(lista) <= 40 and len(set(lista)) == len(lista)
    assert not [u for u in lista if plataformas.match(u.split("/")[0])]   # só sites, nenhum encurtador
    r = avaliar(bundle, lista)                                              # só executa: sem limiar (qualitativa)
    assert r["n"] == len(lista) and sum(r["contagem"].values()) == len(lista)
