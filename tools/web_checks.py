"""Verificações da versão web (stlite/GitHub Pages) com Playwright. Gera evidências em reports/.

Uso (com PYTHONPATH=src e `pip install playwright && playwright install chromium`):
  python tools/web_checks.py consistencia --site http://localhost:8765/
  python tools/web_checks.py u11 --site https://felipevidias.github.io/phishing-detector/
  python tools/web_checks.py u15 --site https://felipevidias.github.io/phishing-detector/

consistencia: analisa 10 URLs no navegador e compara rótulo, confiança exibida e fatores com
              phishdet.classify rodando no Python local (CT-I05/CT-I16) -> reports/consistencia_web.json
u11:          360/768/1366 px, sem rolagem horizontal, screenshots -> reports/screenshots/, reports/u11_<navegador>.json
              (--browser chromium|firefox|webkit)
u15:          tempo clique->resultado (5 repetições, app já carregado) e tempo do 1º carregamento
              -> reports/tempos_u15.json
"""
import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from phishdet import ui_text as T                       # noqa: E402
from phishdet.classify import classify, load_bundle     # noqa: E402

REP = ROOT / "reports"
LOAD_TIMEOUT_MS = 240_000
CONF_RE = re.compile(r"(\d+)%")

# 10 URLs: 5 construídas para exercitar fatores diferentes e 5 do conjunto de teste real.
URLS_FIXAS = ["google.com", "https://www.bb.com.br/", "http://192.168.0.1/login@x",
              "http://a.b.c.d.secure-login-verify.xyz/conta", "https://bücher.de/"]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def urls_de_teste():
    import pandas as pd
    te = pd.read_csv(ROOT / "data/processed/test.csv")
    return (te[te.label == 1]["url"].head(3).tolist() + te[te.label == 0]["url"].head(2).tolist())


def open_app(page, site):
    """Abre o site e espera a interface aparecer. Retorna o tempo (s) até o botão Analisar ficar visível."""
    t0 = time.perf_counter()
    page.goto(site, wait_until="domcontentloaded")
    page.get_by_role("button", name=T.BUTTON).wait_for(state="visible", timeout=LOAD_TIMEOUT_MS)
    return time.perf_counter() - t0


def analyze(page, url):
    """Digita a URL, clica em Analisar e lê o resultado. Retorna (dict resultado, segundos clique->resultado)."""
    box = page.get_by_label(T.INPUT_LABEL)
    box.fill(url)
    box.press("Enter")                                    # confirma o valor (rerun sem resultado)
    conf = page.get_by_text("Nível de confiança do modelo")
    conf.first.wait_for(state="detached", timeout=30_000)
    page.wait_for_timeout(300)
    t0 = time.perf_counter()
    page.get_by_role("button", name=T.BUTTON).click()
    conf.first.wait_for(state="visible", timeout=30_000)
    dt = time.perf_counter() - t0
    panel = page.locator('[role="tabpanel"]').first
    alert = panel.locator('[data-testid="stAlert"]').filter(has_not_text="Aprendizado de Máquina").first.inner_text()
    rotulo = ("potencialmente phishing" if "Potencialmente phishing" in alert
              else "provavelmente legítima" if "Provavelmente legítima" in alert else f"? {alert[:60]}")
    pct = int(CONF_RE.search(conf.first.inner_text()).group(1))
    fatores = [li.inner_text().strip() for li in panel.locator("li").all()]
    return {"rotulo": rotulo, "confianca_pct": pct, "fatores": fatores}, dt


def track_requests(page, store):
    page.on("request", lambda r: store.append(r.url))


def cmd_consistencia(site):
    bundle = load_bundle(ROOT / "models/model.joblib")
    urls = URLS_FIXAS + urls_de_teste()
    casos, reqs = [], []
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1366, "height": 900})
        load_s = open_app(page, site)
        track_requests(page, reqs)                      # só a partir do app carregado
        for u in urls:
            r = classify(u, bundle)
            local = {"rotulo": r.label, "confianca_pct": int(f"{r.confidence * 100:.0f}"),
                     "fatores": r.factors, "p_phishing": round(r.p_phishing, 6), "url_normalizada": r.normalized_url}
            web, _ = analyze(page, u)
            igual = (web["rotulo"], web["confianca_pct"], web["fatores"]) == (local["rotulo"], local["confianca_pct"], local["fatores"])
            casos.append({"url": u, "local": local, "web": web, "igual": igual})
            print(("OK  " if igual else "DIF ") + u[:70], local["rotulo"], local["confianca_pct"], web["confianca_pct"])
        b.close()
    hosts = sorted({urlsplit(x).hostname for x in reqs})
    analisados = {urlsplit(c["local"]["url_normalizada"]).hostname for c in casos}
    out = {"data": now(), "site": site, "stlite": "1.13.0", "pyodide": "314.0.3",
           "comparacao": "rótulo, confiança exibida (%, sem casas decimais, como na interface) e lista de fatores",
           "tempo_carregamento_s": round(load_s, 1), "n": len(casos), "todos_iguais": all(c["igual"] for c in casos),
           "requisicoes_durante_analises": len(reqs), "hosts_contatados_durante_analises": hosts,
           "algum_host_analisado_contatado": bool(set(hosts) & analisados), "casos": casos}
    (REP / "consistencia_web.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "casos"}, indent=2, ensure_ascii=False))


def cmd_u11(site, browser="chromium"):
    shots = REP / "screenshots"; shots.mkdir(parents=True, exist_ok=True)
    res = {}
    with sync_playwright() as p:
        b = getattr(p, browser).launch()
        for w in (360, 768, 1366):
            page = b.new_page(viewport={"width": w, "height": 800})
            open_app(page, site)
            web, _ = analyze(page, "http://a.b.c.d.secure-login-verify.xyz/conta")
            page.wait_for_timeout(500)
            m = page.evaluate("""() => {
                const el = document.scrollingElement, btn = [...document.querySelectorAll('button')].find(b => b.innerText.trim() === 'Analisar');
                const r = btn.getBoundingClientRect();
                const wide = [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > window.innerWidth + 1 && getComputedStyle(e).visibility !== 'hidden').length;
                return {scrollWidth: el.scrollWidth, clientWidth: el.clientWidth, botao_dentro: r.left >= 0 && r.right <= window.innerWidth,
                        elementos_alem_da_largura: wide, menor_fonte_px: Math.min(...[...document.querySelectorAll('p, li, label, button')].map(e => parseFloat(getComputedStyle(e).fontSize)))};
            }""")
            page.screenshot(path=str(shots / f"u11_{browser}_{w}px.png"), full_page=True)
            # O app rola dentro de um contêiner interno: 2º screenshot rolado até os fatores.
            page.locator('[role="tabpanel"]').first.locator("li").last.scroll_into_view_if_needed()
            page.wait_for_timeout(300)
            page.screenshot(path=str(shots / f"u11_{browser}_{w}px_resultado.png"))
            ok = (m["scrollWidth"] <= m["clientWidth"] and m["botao_dentro"] and m["elementos_alem_da_largura"] == 0
                  and m["menor_fonte_px"] >= 12 and web["rotulo"] in ("potencialmente phishing", "provavelmente legítima"))
            res[f"{w}px"] = {**m, "resultado_exibido": web["rotulo"], "screenshot": f"reports/screenshots/u11_{browser}_{w}px.png", "aprovado": ok}
            print(w, res[f"{w}px"])
            page.close()
        b.close()
    out = {"data": now(), "site": site, "navegador": f"{browser} (Playwright)",
           "criterio": "sem rolagem horizontal, botão Analisar visível na largura, nenhum elemento além da largura, fonte >= 12 px, resultado exibido",
           "larguras": res, "aprovado": all(v["aprovado"] for v in res.values())}
    (REP / f"u11_{browser}.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return out["aprovado"]


def cmd_u15(site):
    urls = URLS_FIXAS
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={"width": 1366, "height": 900})   # contexto novo = sem cache do navegador
        page = ctx.new_page()
        primeiro = open_app(page, site)
        analyze(page, "exemplo.com")                    # aquecimento (1ª análise, fora da medição)
        tempos = [round(analyze(page, u)[1], 3) for u in urls]
        page2 = ctx.new_page()
        recarga = open_app(page2, site)                 # 2º acesso, com cache do navegador
        b.close()
    out = {"data": now(), "site": site, "navegador": "Chromium (Playwright), viewport 1366x900",
           "medicao": "clique em 'Analisar' até o nível de confiança aparecer; app já carregado e aquecido",
           "tempos_s": tempos, "max_s": max(tempos), "media_s": round(sum(tempos) / len(tempos), 3), "limite_s": 3.0,
           "aprovado": max(tempos) <= 3.0,
           "primeiro_carregamento_s": round(primeiro, 1),
           "carregamento_com_cache_s": round(recarga, 1),
           "obs_carregamento": "1º carregamento = abrir a página sem cache até o botão Analisar ficar visível (baixa Pyodide e pacotes). Registrado como limitação, fora do critério do CT-U15."}
    (REP / "tempos_u15.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return out["aprovado"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("acao", choices=["consistencia", "u11", "u15"])
    ap.add_argument("--site", required=True)
    ap.add_argument("--browser", default="chromium", choices=["chromium", "firefox", "webkit"], help="só para u11")
    a = ap.parse_args()
    if a.acao == "u11":
        cmd_u11(a.site, a.browser)
    else:
        {"consistencia": cmd_consistencia, "u15": cmd_u15}[a.acao](a.site)
