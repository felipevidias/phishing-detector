import pytest
from unittest.mock import MagicMock
from phishdet.features import InvalidURL, extract_features, normalize_url, HOST_FEATURES
from phishdet.classify import classify


def test_CT_I01_normalizacao_equivalentes():
    a, b, c = normalize_url("HTTPS://Exemplo.com/a"), normalize_url("https://exemplo.com/a "), normalize_url("exemplo.com/a")
    assert a == b == "https://exemplo.com/a"
    assert c == "http://exemplo.com/a"          # regra documentada: sem protocolo => http://


def test_CT_I02_extracao_ip_arroba():
    f = extract_features(normalize_url("http://192.168.0.1/login@x"))
    assert (f["has_ip"], f["has_at"], f["https"], f["n_subdomains"], f["path_depth"]) == (1, 1, 0, 0, 1)
    assert f["host_length"] == 11 and f["host_dots"] == 3 and f["n_digits"] == 8


def test_CT_I03_dominio_em_vez_de_ip():
    # Regra definida: o 'www.' inicial é ignorado nas características de domínio (atalho de coleta, CT-M11),
    # então www.exemplo.com tem 0 subdomínios; um subdomínio real conta 1.
    f = extract_features(normalize_url("https://www.exemplo.com/pagina"))
    assert (f["has_ip"], f["https"], f["n_subdomains"], f["path_depth"]) == (0, 1, 0, 1)
    assert extract_features(normalize_url("https://loja.exemplo.com/pagina"))["n_subdomains"] == 1


def test_www_inicial_ignorado_nas_caracteristicas_de_dominio():
    a, b = extract_features(normalize_url("https://www.exemplo.com.br")), extract_features(normalize_url("https://exemplo.com.br"))
    assert {k: a[k] for k in HOST_FEATURES} == {k: b[k] for k in HOST_FEATURES}


@pytest.mark.parametrize("u", ["https://t.co/abc", "bit.ly/x", "https://l.ead.me/bfT1MW", "https://usuario.github.io/login"])
def test_encurtador_ou_plataforma_nao_chega_ao_modelo(u):
    from phishdet.classify import NotAssessable
    mock = {"model": MagicMock(), "feature_names": HOST_FEATURES, "baseline": {}}
    with pytest.raises(NotAssessable):
        classify(u, mock)
    mock["model"].predict_proba.assert_not_called()


def test_CT_I04_contagens():
    f = extract_features(normalize_url("http://a-b-c.site123.com/x?id=1&u=2"))
    assert (f["n_hyphens"], f["host_hyphens"], f["n_digits"], f["host_digits"], f["n_params"], f["n_dots"]) == (2, 2, 5, 3, 2, 2)


def test_CT_I05_consistencia_treino_inferencia(bundle):
    import pandas as pd
    from phishdet.train import feature_matrix
    url = normalize_url("http://login-secure.paypal.example.xyz/a?b=1")
    train_vec = feature_matrix(pd.DataFrame({"url": [url]}), bundle["feature_names"])
    feats = extract_features(url)
    assert list(train_vec.columns) == bundle["feature_names"]
    assert train_vec.iloc[0].tolist() == [feats[n] for n in bundle["feature_names"]]


@pytest.mark.parametrize("bad", ["", "   ", "bom dia", "bomdia", "ftp://x.com", "http://"])
def test_CT_I12_entrada_invalida_nao_chega_ao_modelo(bad):
    mock = {"model": MagicMock(), "feature_names": HOST_FEATURES, "baseline": {}}
    with pytest.raises(InvalidURL) as e:
        classify(bad, mock)
    assert str(e.value)                      # mensagem de orientação
    mock["model"].predict.assert_not_called(); mock["model"].predict_proba.assert_not_called()


@pytest.mark.parametrize("u", ["http://a\x00b.com/x", "http://a.com/" + "x" * 2100, "https://bücher.de/ä", "http://ex ample.com", "http://-a.com"])
def test_CT_I13_falha_na_extracao_tratada(u):
    try:
        out = normalize_url(u)
        extract_features(out)
    except InvalidURL:
        pass                                  # erro tratado; qualquer outra exceção reprova
