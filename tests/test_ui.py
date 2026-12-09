import re
from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest
from phishdet import ui_text as T

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = ["100% seguro", "totalmente seguro", "completamente seguro", "garantidamente", "sem nenhum risco",
             "definitivamente phishing", "com certeza é golpe", "é fraude"]


def run_app(model_path, monkeypatch):
    monkeypatch.setenv("PHISHDET_MODEL", str(model_path))
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=30)
    return at.run()


def analyze(at, text):
    at.text_input[0].input(text).run()
    at.button[0].click().run()
    return at


def all_text(at):
    parts = [e.value for e in at.markdown] + [e.value for e in at.error] + [e.value for e in at.success] + \
            [e.value for e in at.warning] + [e.value for e in at.info] + [e.value for e in at.caption]
    return "\n".join(parts)


def test_CT_U01_fluxo_principal(trained, monkeypatch):
    at = analyze(run_app(trained["model"], monkeypatch), "http://192.168.0.1/login@x")   # 3 ações: abrir, inserir, analisar
    assert not at.exception
    assert len(at.error) + len(at.success) == 1 and T.FACTORS_TITLE in all_text(at)


@pytest.mark.parametrize("entrada", ["", "bom dia"])
def test_CT_U02_U03_entradas_invalidas(trained, monkeypatch, entrada):
    at = analyze(run_app(trained["model"], monkeypatch), entrada)
    assert not at.exception and len(at.info) == 1
    assert len(at.error) == 0 and len(at.success) == 0         # nenhuma classificação exibida


def test_CT_U04_U05_U06_resultado_com_avisos(trained, monkeypatch):
    for url in ["http://a.b.c.d.verify-login-9.xyz/signin?id=1", "https://www.exemplo.com/"]:
        at = analyze(run_app(trained["model"], monkeypatch), url)
        txt = all_text(at)
        if at.error:                       # phishing: ícone + texto + recomendação de cautela
            assert "⚠️" in at.error[0].value and "cautela" in at.error[0].value
        else:                              # legítima: aviso de que não garante segurança
            assert "não garante" in at.success[0].value
        assert "estimativa" in txt and "%" in txt


def test_CT_U08_varredura_de_textos():
    src = (ROOT / "src/phishdet/ui_text.py").read_text(encoding="utf-8").lower() + (ROOT / "app.py").read_text(encoding="utf-8").lower()
    for bad in FORBIDDEN:
        assert bad not in src, bad


def test_CT_U09_aviso_de_aprendizado_de_maquina(trained, monkeypatch):
    at = run_app(trained["model"], monkeypatch)
    assert any("Aprendizado de Máquina" in w.value and "errar" in w.value for w in at.warning)


def test_CT_U10_pagina_de_informacoes(trained, monkeypatch):
    at = run_app(trained["model"], monkeypatch)
    about = " ".join(m.value for m in at.tabs[1].markdown)
    for k in ("Objetivo", "Como funciona", "Fontes de dados", "Limitações", "apoio à decisão"):
        assert k in about


def test_CT_U13_sem_dados_pessoais(trained, monkeypatch):
    at = run_app(trained["model"], monkeypatch)
    assert len(at.text_input) == 1 and at.text_input[0].label == T.INPUT_LABEL
    assert not at.checkbox and not at.selectbox and not at.text_area


def test_CT_U14_entradas_extremas(trained, monkeypatch):
    for u in ["http://" + "a" * 2100 + ".com", "https://bücher.de/ä", "http://ex ample.com"]:
        at = analyze(run_app(trained["model"], monkeypatch), u)
        assert not at.exception


def test_CT_U16_falha_de_carregamento_do_modelo(tmp_path, monkeypatch):
    at = run_app(tmp_path / "ausente.joblib", monkeypatch)
    assert not at.exception
    assert any(T.MODEL_UNAVAILABLE in e.value for e in at.error)
    assert "Traceback" not in all_text(at)


def test_encurtador_ou_plataforma_mensagem_propria(trained, monkeypatch):
    at = analyze(run_app(trained["model"], monkeypatch), "https://bit.ly/3abcde")
    assert not at.exception
    assert len(at.error) == 0 and len(at.success) == 0              # não classifica (nem como legítimo)
    assert any(T.PLATFORM_TITLE in w.value and "Tenha cautela" in w.value for w in at.warning)
    assert "confiança" not in all_text(at).lower().split("aprendizado")[-1] or not at.caption


def test_versao_web_monta_todos_os_arquivos_do_pacote():
    """web/index.html precisa montar todo módulo e lista de src/phishdet, senão o site quebra no navegador."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    html = (root / "web/index.html").read_text(encoding="utf-8")
    pacote = [p.relative_to(root).as_posix() for p in (root / "src/phishdet").rglob("*")
              if p.suffix in (".py", ".txt") and "__pycache__" not in p.parts]
    faltando = [p for p in pacote if f'"{p}"' not in html]
    assert not faltando, faltando
