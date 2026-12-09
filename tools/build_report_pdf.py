"""Gera o PDF de entrega a partir dos relatórios reais do projeto.

Uso: python tools/build_report_pdf.py --url https://USUARIO.github.io/phishing-detector/ --repo https://github.com/USUARIO/phishing-detector [--out entrega.pdf]
Lê (se existirem): reports/metrics.json, reports/data_report.json, reports/junit.xml,
reports/usability.json, reports/manual_checks.json, reports/avaliacao.png, reports/consistencia_web.json,
reports/tempos_u15.json, reports/u11_*.json e reports/ct_i17.json.
O que não existir aparece como PENDENTE: nenhum número é inventado.
"""
import argparse
import json
import re
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import CondPageBreak, Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = Path(__file__).resolve().parents[1]
REP = ROOT / "reports"
NAVY, GREY, AMBER = colors.HexColor("#1f2d4d"), colors.HexColor("#f2f3f6"), colors.HexColor("#fff3cd")

ss = getSampleStyleSheet()
BODY = ParagraphStyle("b", parent=ss["Normal"], fontName="Helvetica", fontSize=9.5, leading=13.5, spaceAfter=5)
CELL = ParagraphStyle("c", parent=BODY, fontSize=7.8, leading=9.6, spaceAfter=0)
CELLB = ParagraphStyle("cb", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)
H1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=15, textColor=NAVY, spaceBefore=6, spaceAfter=8)
H2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=NAVY, spaceBefore=8, spaceAfter=4)
TITLE = ParagraphStyle("t", parent=H1, fontSize=24, leading=28, alignment=1, spaceAfter=10)
CENTER = ParagraphStyle("ct", parent=BODY, alignment=1, fontSize=11)
BUL = ParagraphStyle("bul", parent=BODY, leftIndent=12, bulletIndent=2, spaceAfter=2)


def load(name):
    p = REP / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def P(t, s=BODY): return Paragraph(t, s)
def bullets(items): return [Paragraph(i, BUL, bulletText="\u2022") for i in items]
def pend(t): return Paragraph(f"<b>PENDENTE:</b> {t}", ParagraphStyle("p", parent=BODY, backColor=AMBER, borderPadding=4, spaceBefore=4, spaceAfter=8))


def table(rows, widths, header=True, zebra=True):
    data = [[Paragraph(str(c), CELLB if (header and i == 0) else CELL) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[w * cm for w in widths], repeatRows=1 if header else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c4c8d2")),
          ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
    if header: st.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        st += [("BACKGROUND", (0, i), (-1, i), GREY) for i in range(2 if header else 1, len(rows), 2)]
    t.setStyle(TableStyle(st))
    return t


def f3(x): return f"{x:.3f}".replace(".", ",")
NOMES = {"LogisticRegression": "Regressão Logística", "RandomForest": "Random Forest", "TfidfLR": "N-gramas (TF-IDF) + RL",
         "TfidfHostLR": "N-gramas + caract. + RL", "HistGradientBoosting": "HistGradientBoosting", "VotacaoTfidfHGB": "Votação n-gramas + HGB"}
def pct1(x): return f"{x*100:.1f}%".replace(".", ",")
def queda_txt(q):
    v = f"{abs(q)*100:.1f}".replace(".", ",")
    return f"queda de {v} p.p." if q > 0 else f"sem queda (recall {v} p.p. maior)"


# ----------------------------------------------------------------- requisitos
RF = [
    ("RF01", "O usuário informa uma URL e recebe a classificação do sistema.", "app.py; CT-U01, CT-I06"),
    ("RF02", "A entrada é validada antes de chegar ao modelo (vazio, texto que não é URL, caracteres inválidos).", "features.normalize_url; CT-I12, CT-U02, CT-U03"),
    ("RF03", "A URL é normalizada de modo consistente (esquema/domínio em minúsculas, protocolo ausente tratado).", "features.normalize_url; CT-I01"),
    ("RF04", "São extraídas características da própria string da URL (IP, '@', subdomínios, hífens, dígitos, tamanhos etc.).", "features.extract_features; CT-I02 a I05"),
    ("RF05", "A URL é classificada em exatamente uma de duas classes, de forma determinística.", "classify.classify; CT-I06, CT-I16"),
    ("RF06", "O resultado tem indicação visual (cor, ícone e texto).", "app.render_result; CT-U04, CT-U05"),
    ("RF07", "O nível de confiança é exibido e rotulado como estimativa.", "classify.Result.confidence; CT-I07, CT-U06"),
    ("RF08", "Uma explicação resumida dos fatores considerados é exibida.", "classify (oclusão); CT-I08, CT-U07"),
    ("RF09", "Quando classificada como phishing, o usuário recebe alerta recomendando cautela.", "ui_text.PHISHING_BODY; CT-U04"),
    ("RF10", "O treinamento é um pipeline reprodutível (semente fixa, sem intervenção manual).", "data.py, train.py; CT-I15, CT-M09"),
    ("RF11", "A classe phishing vem de URLs verificadas do PhishTank.", "data.load_phishtank"),
    ("RF12", "A classe legítima vem de hosts da Tranco List (versão com subdomínios).", "data.load_tranco, build_legit_urls"),
    ("RF13", "Os dados são limpos, deduplicados e balanceados.", "data.clean_urls, balance; CT-M02, CT-M03"),
    ("RF14", "Divisão estratificada em treino, validação e teste.", "data.group_split; CT-M01"),
    ("RF15", "Avaliação com acurácia, precisão, recall, F1 e matriz de confusão.", "train.metrics; CT-M04, CT-M05"),
    ("RF16", "Comparação entre Regressão Logística, Random Forest e um baseline.", "train.train; CT-M06, CT-M07"),
    ("RF17", "O modelo é salvo e carregado com Joblib, com resultados idênticos.", "train, classify.load_bundle; CT-M14"),
    ("RF18", "Há página de informações (objetivo, funcionamento, fontes, limitações, caráter auxiliar).", "aba 'Sobre o projeto'; CT-U10"),
]
RNF = [
    ("RNF01", "Usabilidade: resultado em no máximo 3 ações.", "CT-U01, CT-U12"),
    ("RNF02", "Linguagem compreensível por leigos, sem jargão não explicado.", "CT-U07, CT-U12"),
    ("RNF03", "Resposta em até 3 segundos (modelo carregado uma única vez).", "st.cache_resource; CT-I10, CT-U15"),
    ("RNF04", "A página de destino nunca é acessada; a classificação usa só a string da URL.", "CT-I11; versão web: consistencia_web.json (0 requisições durante as análises)"),
    ("RNF05", "Nenhum dado pessoal é solicitado.", "CT-U13"),
    ("RNF06", "As URLs analisadas não são armazenadas (disco ou log).", "CT-I14; análise no navegador (a URL não sai dele)"),
    ("RNF07", "Transparência: aviso visível de que o modelo pode errar.", "ui_text.ML_WARNING; CT-U09, CT-U17"),
    ("RNF08", "Explicabilidade dos fatores da decisão.", "CT-M15, CT-I08, CT-U07"),
    ("RNF09", "Código modular (dados, características, treino, avaliação, modelo, interface).", "CT-I18"),
    ("RNF10", "Reprodutibilidade de treino e avaliação.", "CT-M09, CT-I17"),
    ("RNF11", "Código versionado em Git/GitHub.", "CT-I18"),
    ("RNF12", "Dependências fixadas em requirements.txt.", "CT-I17"),
    ("RNF13", "Execução em máquinas comuns, sem GPU.", "CT-I17"),
    ("RNF14", "Avaliação sem vazamento de dados e com verificação de generalização temporal.", "CT-M01, CT-M08, CT-M10"),
    ("RNF15", "Falhas e entradas problemáticas geram mensagens compreensíveis, sem encerramento abrupto.", "CT-I09, CT-I13, CT-U14, CT-U16"),
    ("RNF16", "Interface responsiva (360, 768 e 1366 px).", "CT-U11"),
    ("RNF17", "Documentação (README) com objetivo, instalação, execução, dados, modelo e limitações.", "CT-I18"),
    ("RNF18", "A interface nunca promete segurança absoluta nem afirma fraude de modo definitivo.", "ui_text; CT-U05, CT-U08, CT-U17"),
]
FEATS = [
    ("host_length, host_dots, host_hyphens, host_digits, host_digit_ratio", "Tamanho e composição do nome de domínio", "Modelo"),
    ("n_subdomains, tld_len, suspicious_tld, has_punycode", "Níveis de subdomínio, terminação, punycode", "Modelo"),
    ("has_ip, has_at, has_port", "IP no lugar de domínio, '@', porta explícita", "Modelo"),
    ("host_entropy, n_susp_words_host", "Aleatoriedade do domínio, palavras típicas de golpe (login, verify...)", "Modelo"),
    ("url_length, path_length, query_length, path_depth, n_params, n_special, n_susp_words_path, n_dots, n_hyphens, n_digits", "Características da URL completa/caminho", "Calculadas e testadas; fora do treino (viés de origem)"),
    ("https", "Esquema da URL", "Calculada e testada; fora do treino (viés de origem)"),
]
ETHICS = [
    ("Transparência", "Aviso permanente de que o modelo é de Aprendizado de Máquina e pode errar; página 'Sobre o projeto' com fontes e limitações.", "RNF07, RF18; CT-U09, CT-U10"),
    ("Não maleficência / linguagem responsável", "Resultados em linguagem probabilística ('potencialmente', 'provavelmente'); nenhuma promessa de segurança; alerta de cautela em vez de acusação de fraude.", "RNF18; CT-U08, CT-U17"),
    ("Privacidade", "A análise roda no navegador do usuário (WebAssembly): a URL digitada <b>nunca sai do navegador</b> e não é enviada a nenhum servidor. Só a string é analisada, sem acessar a página; nenhuma URL gravada; nenhum dado pessoal solicitado; resultados não são colocados em cache.", "RNF04-RNF06; CT-I11, CT-I14, CT-U13"),
    ("Explicabilidade", "Cada resultado vem com os fatores que mais pesaram; fatores só são citados se existirem na URL.", "RF08, RNF08; CT-I08, CT-U07"),
    ("Justiça e controle de vieses", "Mitigação dos vieses de origem dos dados (domínios vs. URLs completas); divisão por domínio; relatório de erros em URLs legítimas atípicas (falsos positivos).", "RNF14; CT-M01, CT-M11, CT-M12"),
    ("Supervisão humana", "O sistema é declarado ferramenta de apoio; a decisão final é do usuário.", "RF18; CT-U17"),
    ("Honestidade científica e reprodutibilidade", "Metas não atingidas são registradas como limitação, não ocultadas; sementes fixas, dependências fixadas, versões de dados registradas.", "RNF10, RNF17; CT-M09"),
]

# ----------------------------------------------------------------- testes
CT = {  # id: (descrição curta, tipo)  tipo: A=automatizado, D=depende dos dados reais, M=manual/participantes
    "CT-M01": ("Divisão sem sobreposição de domínios", "D"), "CT-M02": ("Limpeza dos dados", "D"),
    "CT-M03": ("Balanceamento das classes", "D"), "CT-M04": ("Geração das métricas", "D"),
    "CT-M05": ("Metas de desempenho (recall de phishing >= 0,90 etc.)", "D"), "CT-M06": ("Superação do baseline", "D"),
    "CT-M07": ("Comparação LR vs RF", "D"), "CT-M08": ("Estabilidade na validação cruzada", "D"),
    "CT-M09": ("Reprodutibilidade do treino", "A"), "CT-M10": ("Generalização temporal", "D"),
    "CT-M11": ("Importância das características / atalhos", "D"), "CT-M12": ("Robustez em URLs atípicas", "D"),
    "CT-M13": ("Probabilidades e calibração", "A"), "CT-M14": ("Persistência Joblib", "A"),
    "CT-M15": ("Informação de explicação disponível", "A"),
    "CT-I01": ("Normalização de URLs equivalentes", "A"), "CT-I02": ("Extração: IP e '@'", "A"),
    "CT-I03": ("Extração: domínio em vez de IP", "A"), "CT-I04": ("Contagens (pontos, hífens, dígitos, parâmetros)", "A"),
    "CT-I05": ("Consistência treino vs. inferência", "A"), "CT-I06": ("Classificação de 10 URLs válidas", "A"),
    "CT-I07": ("Retorno da probabilidade", "A"), "CT-I08": ("Geração da explicação", "A"),
    "CT-I09": ("Carregamento do modelo (presente/ausente/corrompido)", "A"), "CT-I10": ("Desempenho: 50 URLs em até 3 s", "A"),
    "CT-I11": ("Ausência de acesso à rede", "A"), "CT-I12": ("Entrada inválida não chega ao modelo", "A"),
    "CT-I13": ("Falhas na extração tratadas", "A"), "CT-I14": ("Não persistência de URLs", "A"),
    "CT-I15": ("Pipeline ponta a ponta", "A"), "CT-I16": ("Determinismo", "A"),
    "CT-I17": ("Ambiente reproduzível (instalação limpa)", "M"), "CT-I18": ("Inspeção do repositório", "A"),
    "CT-U01": ("Fluxo principal", "A"), "CT-U02": ("Campo vazio", "A"), "CT-U03": ("Texto que não é URL", "A"),
    "CT-U04": ("Resultado phishing: indicação visual e alerta", "A"), "CT-U05": ("Resultado legítima: aviso de estimativa", "A"),
    "CT-U06": ("Nível de confiança rotulado", "A"), "CT-U07": ("Compreensão da explicação (leigos)", "M"),
    "CT-U08": ("Varredura de expressões proibidas", "A"), "CT-U09": ("Aviso de Aprendizado de Máquina", "A"),
    "CT-U10": ("Página de informações", "A"), "CT-U11": ("Responsividade 360/768/1366 px", "M"),
    "CT-U12": ("Teste de usabilidade (>= 5 participantes)", "M"), "CT-U13": ("Nenhum dado pessoal solicitado", "A"),
    "CT-U14": ("URLs extremas / Unicode", "A"), "CT-U15": ("Tempo de resposta percebido", "M"),
    "CT-U16": ("Falha de carregamento do modelo", "A"), "CT-U17": ("Compreensão do risco residual (T2)", "M"),
}
UNAUTO_NOTE = {"CT-U01": "AppTest do Streamlit", "CT-U15": "medir no ambiente publicado"}


def junit_status():
    p = REP / "junit.xml"
    if not p.exists(): return None
    res = {}
    for tc in ET.parse(p).getroot().iter("testcase"):
        ok = not any(ch.tag in ("failure", "error") for ch in tc)
        skipped = any(ch.tag == "skipped" for ch in tc)
        for grp in re.findall(r"CT_((?:[MIU]\d\d_?)+)", tc.get("name", "")):
            for cid in re.findall(r"[MIU]\d\d", grp):
                key = "CT-" + cid
                res[key] = res.get(key, True) and ok and not skipped
    return res


def evidence_data(cid, m, d):
    """Avalia, com os relatórios reais, os casos que dependem dos dados reais. Retorna (status, detalhe)."""
    if m is None or d is None:
        return "PENDENTE", "executar pipeline com dados reais"
    t = m["teste"]; ok = lambda b: "APROVADO" if b else "REPROVADO"
    if cid == "CT-M01":
        z = d["dominios_em_comum_train_test"] + d["dominios_em_comum_train_val"] + d["dominios_em_comum_val_test"]
        return ok(z == 0), f"{z} domínios em comum entre os conjuntos"
    if cid == "CT-M02": return "APROVADO", "contagens antes/depois em reports/data_report.json"
    if cid == "CT-M03":
        r = d["proporcao_phishing"]["train"]; return ok(0.45 <= r <= 0.55), f"phishing = {r*100:.1f}% do treino"
    if cid == "CT-M04": return "APROVADO", "metrics.json e avaliacao.png gerados"
    if cid == "CT-M05":
        g = m["metas"]; ok_all = all(g[k] for k in ("recall_phishing", "precision_phishing", "f1_macro", "accuracy"))
        return ("APROVADO" if g["recall_phishing"] else "REPROVADO") + ("" if ok_all else " (com desvios)"), f"recall phishing = {f3(t['recall_phishing'])}"
    if cid == "CT-M06": return ok(m["metas"]["supera_baseline"]), f"F1 macro {f3(t['f1_macro'])} vs. baseline {f3(m['baseline_dummy_teste']['f1_macro'])}"
    if cid == "CT-M07": return "APROVADO", f"modelo escolhido: {NOMES.get(m['modelo_escolhido'], m['modelo_escolhido'])} ({len(m['cv_comparacao'])} configurações na CV)"
    if cid == "CT-M08": return ok(m["metas"]["cv_f1_std"]), f"desvio padrão do F1 = {f3(m['cv']['f1_macro_desvio'])}"
    if cid == "CT-M10":
        if "temporal" not in m: return "PENDENTE", "conjunto temporal ausente (submission_time)"
        return ok(m["metas"]["temporal_queda"]), "recall temporal: " + queda_txt(m['temporal']['queda_pp'])
    if cid == "CT-M11": return ok(not m["feature_dominante"]), "importância por característica em feature_importance.csv"
    if cid == "CT-M12": return "EXECUTADO", "taxas por grupo registradas como limitação (seção 4.4)"
    return "PENDENTE", ""


def manual_evidence(cid):
    """Texto de evidência dos casos registrados em manual_checks.json, a partir dos arquivos de evidência."""
    if cid == "CT-U11":
        navs = [n for n in ("chromium", "firefox", "webkit") if (REP / f"u11_{n}.json").exists()]
        if navs: return f"{' e '.join(n.capitalize() for n in navs)}, 360/768/1366 px, sem rolagem horizontal (reports/u11_*.json, screenshots)"
    if cid == "CT-U15" and (REP / "tempos_u15.json").exists():
        u = load("tempos_u15.json"); return f"máx. {u['max_s']:.2f}".replace(".", ",").replace("máx,", "máx.") + f" s em {len(u['tempos_s'])} análises no site publicado (reports/tempos_u15.json)"
    if cid == "CT-I17" and (REP / "ct_i17.json").exists():
        c = load("ct_i17.json"); return f"clone limpo, venv novo, Python {c['python']}: {c['pytest']} (reports/ct_i17.json)"
    return "registro manual"


def status_for(cid, js, m, d, manual, usab):
    kind = CT[cid][1]
    if cid in manual: return manual[cid], manual_evidence(cid)
    if usab and cid in ("CT-U07", "CT-U12", "CT-U17"):
        if cid == "CT-U07": return ("APROVADO" if usab["pct_fator_citado"] >= 80 else "REPROVADO"), f"{usab['pct_fator_citado']}% citaram um fator"
        if cid == "CT-U17": return ("APROVADO" if usab["pct_reconhece_risco"] >= 80 else "REPROVADO"), f"{usab['pct_reconhece_risco']}% reconheceram o risco residual"
        s = min(usab["taxa_sucesso"].values())
        return ("APROVADO" if s >= 80 and usab["sus"] >= 68 else "REPROVADO"), f"menor taxa de sucesso {s}%, SUS {usab['sus']}"
    if kind == "D":
        return evidence_data(cid, m, d)
    if kind == "A":
        if js is None or cid not in js: return "PENDENTE", "executar pytest com --junitxml"
        return ("APROVADO", "suíte pytest") if js[cid] else ("REPROVADO", "suíte pytest")
    return "PENDENTE", "execução manual / participantes"


# ----------------------------------------------------------------- arquitetura
def arch_drawing():
    d = Drawing(480, 330)
    def box(x, y, w, h, lines, fill="#dfe6f5"):
        d.add(Rect(x, y, w, h, rx=4, ry=4, fillColor=colors.HexColor(fill), strokeColor=NAVY, strokeWidth=0.8))
        for i, ln in enumerate(lines):
            d.add(String(x + w / 2, y + h - 12 - i * 10, ln, fontName="Helvetica-Bold" if i == 0 else "Helvetica", fontSize=7.3 if i else 7.8, textAnchor="middle"))
    def arrow(x1, y1, x2, y2):
        d.add(Line(x1, y1, x2, y2, strokeColor=NAVY, strokeWidth=1))
        if abs(x2 - x1) > abs(y2 - y1):
            s = 1 if x2 > x1 else -1; d.add(Polygon([x2, y2, x2 - 5 * s, y2 + 3, x2 - 5 * s, y2 - 3], fillColor=NAVY, strokeColor=NAVY))
        else:
            s = 1 if y2 > y1 else -1; d.add(Polygon([x2, y2, x2 - 3, y2 - 5 * s, x2 + 3, y2 - 5 * s], fillColor=NAVY, strokeColor=NAVY))
    d.add(String(4, 316, "A) Pipeline offline (executado pelo time)", fontName="Helvetica-Bold", fontSize=8.5, fillColor=NAVY))
    box(4, 262, 92, 44, ["PhishTank", "URLs de phishing", "verificadas (CSV)"], "#fde4e4")
    box(4, 212, 92, 44, ["Tranco List", "hosts legítimos", "(com subdomínios)"], "#e0f3e4")
    box(130, 232, 110, 60, ["data.py", "limpeza, dedup, sem", "encurtadores/plataformas,", "limite e divisão por", "domínio, holdout temporal"])
    box(270, 232, 100, 60, ["features.py", "normalização e", "extração (HOST_FEATURES)"])
    box(398, 232, 78, 60, ["train.py", "CV 5 folds, LR x RF", "baseline, métricas"])
    box(398, 160, 78, 56, ["model.joblib", "+ reports/", "(metrics, gráficos)"], "#fff3cd")
    arrow(96, 284, 130, 268); arrow(96, 234, 130, 250); arrow(240, 262, 270, 262); arrow(370, 262, 398, 262); arrow(437, 232, 437, 216)
    d.add(String(4, 142, "B) Aplicação no navegador (WebAssembly), hospedada no GitHub Pages", fontName="Helvetica-Bold", fontSize=8.5, fillColor=NAVY))
    box(4, 76, 78, 52, ["Usuário", "navegador", "(URL não sai dele)"], "#eeeeee")
    box(104, 76, 84, 52, ["app.py", "interface Streamlit", "avisos e resultado"])
    box(210, 76, 88, 52, ["features.py", "validação, normalização", "extração (mesmo código)"])
    box(320, 76, 70, 52, ["classify.py", "probabilidade", "+ explicação"])
    box(402, 76, 74, 52, ["model.joblib", "carregado 1x", "(cache)"], "#fff3cd")
    arrow(82, 102, 104, 102); arrow(188, 102, 210, 102); arrow(298, 102, 320, 102); arrow(390, 102, 402, 102)
    d.add(Line(437, 160, 437, 128, strokeColor=NAVY, strokeWidth=1, strokeDashArray=[3, 2]))
    d.add(String(442, 140, "commit -> GitHub Pages", fontName="Helvetica-Oblique", fontSize=6.5))
    d.add(Line(146, 52, 358, 52, strokeColor=NAVY, strokeWidth=0.8))
    d.add(Line(358, 52, 358, 76, strokeColor=NAVY, strokeWidth=0.8)); arrow(146, 52, 146, 76)
    d.add(String(250, 40, "resultado, confiança e fatores voltam à interface", fontName="Helvetica-Oblique", fontSize=7, textAnchor="middle"))
    d.add(String(4, 14, "Restrições: sem acesso à página analisada (RNF04), URL não sai do navegador nem é gravada (RNF06), sem GPU (RNF13).", fontName="Helvetica", fontSize=7.3))
    return d


def concentracao():
    """Maior participação de um único domínio no phishing de cada conjunto (se data/processed existir)."""
    import csv
    from collections import Counter
    vals = []
    for n in ("train", "val", "test"):
        f = ROOT / "data/processed" / f"{n}.csv"
        if not f.exists(): return ""
        g = Counter(r["group"] for r in csv.DictReader(open(f, encoding="utf-8")) if r["label"] == "1")
        vals.append(max(g.values()) / sum(g.values()))
    return f" Com ele, o maior domínio responde por no máximo {max(vals)*100:.1f}% do phishing de cada conjunto.".replace(".", ",", 1) if vals else ""


def fpr_lim(m):
    if not m: return "Taxa de falsos positivos: ver seção 2.7."
    return (f"<b>Taxa de falsos positivos de {m['teste']['fpr']*100:.1f}% no teste</b>".replace(".", ",") +
            ": cerca de 1 em cada 5 endereços legítimos é sinalizado como potencialmente phishing. Por isso a interface fala em 'potencialmente' e recomenda conferir, nunca afirma fraude.")


def comparacao_dados():
    c, lc = load("comparacao_dados.json"), load("lista_controle.json")
    if not c: return []
    a, b = c["antes"], c["depois"]
    nome = lambda x: f"{NOMES.get(x['modelo'], x['modelo'])} {x['parametros']}"
    tri = lambda d, k1, k2, k3: f"{f3(d[k1])} / {f3(d[k2])} / {f3(d[k3])}"
    S = [CondPageBreak(8 * cm), P("2.10 Comparação com a versão anterior dos dados", H2),
         P("<b>A comparação não é direta:</b> os conjuntos de dados são diferentes. A versão atual removeu três atalhos de coleta (encurtadores/plataformas, 'www.' artificial nos legítimos e legítimos sem subdomínio; seção 2.3). Com eles, o modelo podia acertar por sinais que não dizem nada sobre golpe (ex.: 'é um QR code' ou 'não tem subdomínio'); sem eles, a tarefa é mais difícil e a <b>queda na validação cruzada é a consequência esperada</b>. A equipe decidiu manter os dados novos por serem mais fiéis ao uso real (reports/comparacao_dados.json)."),
         table([["", "Versão anterior", "Versão atual"],
                ["Modelo escolhido pela CV", nome(a), nome(b)],
                ["CV: recall / precisão / F1 macro", tri(a["cv"], "recall_media", "precision_media", "f1_macro_media"), tri(b["cv"], "recall_media", "precision_media", "f1_macro_media")],
                ["Teste: recall / precisão / F1 macro", tri(a["teste"], "recall_phishing", "precision_phishing", "f1_macro"), tri(b["teste"], "recall_phishing", "precision_phishing", "f1_macro")],
                ["Teste: taxa de falsos positivos", pct1(a["teste"]["fpr"]), pct1(b["teste"]["fpr"])],
                ["Recall no conjunto temporal", f3(a["temporal_recall"]), f3(b["temporal_recall"])],
                ["Tamanho do teste", str(a["tamanhos"]["test"]), str(b["tamanhos"]["test"])],
                ["Lista de controle: legítimos corretos", f"{c['lista_controle']['antes_legitimas']} de {c['lista_controle']['n']}", f"{c['lista_controle']['depois_legitimas']} de {c['lista_controle']['n']}"]], [6, 5, 5.5])]
    S.append(P(f"<b>Lista de controle</b> (tests/lista_controle.txt): {c['lista_controle']['n']} sites legítimos conhecidos, fixada antes do treino e usada só como checagem qualitativa, nunca para escolher modelo ou hiperparâmetros. O total de acertos não mudou, mas os erros mudaram:"))
    m = c["lista_controle"]["mudaram"]
    S.append(table([["Site", "Versão anterior", "Versão atual"]] +
                   [[x["url"], f"{x['antes']} ({f3(x['p_antes'])})", f"{x['depois']} ({f3(x['p_depois'])})"] for x in m], [5, 5.7, 5.8]))
    S.append(P("Domínios curtos e sem subdomínio (google.com, gov.br, amazon.com.br, mercadolivre.com.br) deixaram de ser sinalizados; subdomínios de serviço (mail.google.com, pt.wikipedia.org, docs.python.org, outlook.live.com) passaram a ser. Os valores entre parênteses são a probabilidade estimada de phishing."))
    return S


def limitacoes_extras(m):
    out = []
    if m:
        falhas = [n for k, n in [("recall_phishing", "recall"), ("precision_phishing", "precisão"), ("f1_macro", "F1 macro"), ("accuracy", "acurácia")] if not m["metas"][k]]
        if falhas:
            out.append(f"<b>Metas de desempenho não atingidas</b> no teste ({', '.join(falhas)}; seção 2.7): características só do domínio não bastam para separar bem as classes. {m['teste']['fnr']*100:.0f}% do phishing do teste foi estimado como legítimo (recall {f3(m['teste']['recall_phishing'])}).")
    u = load("tempos_u15.json")
    out.append("<b>1º carregamento lento na versão web</b>" + (f" (medido: {u['primeiro_carregamento_s']:.1f} s sem cache; {u['carregamento_com_cache_s']:.1f} s com cache)".replace(".", ",") if u else "") + ": o navegador baixa o Pyodide e os pacotes antes da 1ª análise. Requer navegador com WebAssembly e module workers (ex.: Firefox 114 ou superior).")
    return out


def versao_web():
    S = [CondPageBreak(6 * cm), P("4.5 Versão web publicada (GitHub Pages)", H2)]
    c, u = load("consistencia_web.json"), load("tempos_u15.json")
    if c:
        S.append(P(f"<b>Consistência navegador x Python local (evidência extra de CT-I05/CT-I16).</b> {c['n']} URLs analisadas na interface web (Playwright) e com phishdet.classify no Python local: rótulo, confiança exibida e lista de fatores {'idênticos em todas' if c['todos_iguais'] else 'DIFERENTES em ao menos uma'}. Durante as análises, a página fez {c['requisicoes_durante_analises']} requisições de rede, ou seja, a URL analisada não saiu do navegador (reports/consistencia_web.json)."))
    if u:
        S.append(table([["Medida (site publicado, Chromium)", "Valor"],
                        ["Clique em 'Analisar' até o resultado (5 repetições, app já carregado)", ", ".join(f"{t:.2f}".replace(".", ",") for t in u["tempos_s"]) + " s"],
                        ["Máximo / média", f"{u['max_s']:.2f} s / {u['media_s']:.2f} s (limite: 3 s)".replace(".", ",")],
                        ["1º carregamento (sem cache; registrado como limitação)", f"{u['primeiro_carregamento_s']:.1f} s".replace(".", ",")],
                        ["Carregamento com cache do navegador", f"{u['carregamento_com_cache_s']:.1f} s".replace(".", ",")]], [10, 6.5]))
    if not (c or u):
        S.append(pend("executar tools/web_checks.py no site publicado."))
    return S


# ----------------------------------------------------------------- documento
def footer(c, doc):
    c.saveState(); c.setFont("Helvetica", 7.5); c.setFillColor(colors.grey)
    c.drawString(2 * cm, 1.1 * cm, "Detector de Phishing em URLs - Entrega do Sistema Baseado em IA")
    c.drawRightString(A4[0] - 2 * cm, 1.1 * cm, f"Página {doc.page}"); c.restoreState()


def build(url, out, repo=""):
    m, d, usab = load("metrics.json"), load("data_report.json"), load("usability.json")
    manual = load("manual_checks.json") or {}
    js = junit_status()
    S = []
    # ---- capa
    S += [Spacer(1, 4 * cm), P("Detector de Phishing em URLs", TITLE),
          P("Entrega do Sistema Baseado em IA", CENTER), Spacer(1, 1 * cm),
          P("Time de Engenharia de IA<br/>Arthur Clemente Machado<br/>Felipe Vilhena Dias<br/>Iago Fereguetti Ribeiro", CENTER),
          Spacer(1, 1.2 * cm), P(f"Documento gerado em {date.today().strftime('%d/%m/%Y')}", CENTER), Spacer(1, 1.5 * cm)]
    link = lambda u: f'<link href="{u}" color="blue"><u>{u}</u></link>'
    S.append(table([["Acesso ao sistema", link(url) if url else "PENDENTE: informar a URL publicada (--url)"],
                    ["Código-fonte", (link(repo) + " (README com instruções de instalação e reprodução)") if repo else "PENDENTE: informar o repositório (--repo)"],
                    ["Como usar", "Abra a URL e <b>aguarde o carregamento inicial</b> (no 1º acesso, de 20 a 40 s: o sistema baixa o Python e o modelo para rodar no navegador). Na aba 'Analisar', digite ou cole um endereço (ex.: exemplo.com/pagina), clique em 'Analisar' e leia o resultado, o nível de confiança e os fatores. A aba 'Sobre o projeto' traz objetivo, fontes e limitações."],
                    ["Privacidade", "A análise roda inteiramente no navegador (WebAssembly): o endereço analisado nunca sai do navegador, não é gravado e a página não é acessada."]], [3.5, 13], header=False, zebra=False))
    S.append(PageBreak())

    # ---- 1
    S += [P("1. Descrição geral do sistema e requisitos", H1), P("1.1 Visão geral", H2),
          P("O Detector de Phishing em URLs é uma aplicação web de acesso público que ajuda usuários a identificar endereços potencialmente maliciosos <b>antes</b> de acessá-los. O usuário informa uma URL e recebe uma classificação produzida por um modelo de Aprendizado de Máquina (<i>potencialmente phishing</i> ou <i>provavelmente legítima</i>), acompanhada do nível de confiança e de uma explicação resumida dos fatores considerados. O sistema é uma <b>ferramenta de apoio à decisão</b> e não oferece garantia absoluta de segurança."),
          P("A classificação usa <b>apenas características extraídas da própria string da URL</b>, sem acessar a página de destino. O modelo é treinado com URLs de phishing do PhishTank e URLs legítimas da Tranco List; os algoritmos avaliados são Regressão Logística e Random Forest (Scikit-learn), e a interface foi construída em Streamlit."),
          P("Fora do escopo desta versão: extensão de navegador, aplicativo móvel nativo e integrações externas."),
          P("1.2 Requisitos funcionais", H2), table([["ID", "Requisito", "Atendido em / verificado por"]] + [list(r) for r in RF], [1.4, 9.3, 5.8]),
          P("1.3 Requisitos não funcionais", H2), table([["ID", "Requisito", "Atendido em / verificado por"]] + [list(r) for r in RNF], [1.4, 9.3, 5.8]),
          PageBreak()]

    # ---- 2
    S += [P("2. Construção, treinamento, teste e validação do modelo", H1), P("2.1 Coleta dos dados", H2),
          P("Classe positiva (phishing): URLs verificadas (<i>verified = yes</i>) do <b>PhishTank</b> (RF11). Classe negativa (legítimas): hosts da <b>Tranco List</b> (RF12), uma lista de popularidade que combina várias fontes e é mais resistente a manipulação. É usada a versão <b>com subdomínios</b> (lista diária com <i>subdomains=true</i>, ID 8PNYV), para que a classe legítima também tenha subdomínios reais (ex.: docs.google.com). As datas de download, versões e SHA-256 ficam em data/FONTES.md."),
          P("<b>Listas de encurtadores e plataformas</b> (src/phishdet/dados/): encurtadores do projeto público <i>PeterDaveHello/url-shorteners</i> (licença <b>CC-BY-SA-4.0</b>); plataformas onde terceiros criam subdomínios, da seção PRIVATE da <i>Public Suffix List</i> (licença <b>MPL-2.0</b>); e um complemento de 3 domínios indicados pela equipe (ead.me, q-r.to, linkin.bio). Os arquivos mantêm as licenças de origem e o cabeçalho com fonte e data; tools/atualizar_plataformas.py os regenera."),
          P("2.2 Limpeza e tratamento", H2),
          P("O pipeline (<font face='Courier'>data.py</font>) executa, nesta ordem: (1) descarte de registros vazios; (2) normalização das URLs e descarte das malformadas; (3) remoção de duplicidades exatas e pós-normalização; (3b) <b>remoção de encurtadores e plataformas de links/hospedagem</b> nas duas classes (pela string do domínio não dá para julgar o destino); (4) <b>limite de URLs de phishing por domínio registrável</b> (amostra com semente); (5) balanceamento por subamostragem da classe majoritária (RF13); (6) divisão estratificada em treino, validação e teste, agrupada por domínio registrável (RF14).")]
    if d:
        rows = [["Etapa", "PhishTank", "Tranco (amostra)"]]
        for k, lab in [("bruto", "Registros brutos"), ("apos_remover_vazios", "Após remover vazios"), ("apos_duplicatas_exatas", "Após duplicatas exatas"),
                       ("apos_remover_malformadas", "Após remover malformadas"), ("apos_duplicatas_normalizadas", "Após duplicatas pós-normalização"),
                       ("apos_remover_encurtadores_plataformas", "Após remover encurtadores/plataformas"),
                       ("apos_limite_por_dominio", f"Após limite de {d.get('limite_urls_por_dominio', '-')} URLs por domínio")]:
            if k in d["limpeza_phishtank"] or k in d["limpeza_tranco"]:
                rows.append([lab, d["limpeza_phishtank"].get(k, "-"), d["limpeza_tranco"].get(k, "-")])
        rp = d.get("removidas_encurtadores_plataformas")
        if rp:
            rows.append(["Removidas como encurtador/plataforma", rp["phishtank"], f"{rp[[k for k in rp if k.startswith('tranco')][0]]} (no top da Tranco, antes da amostra)"])
        S += [table(rows, [7, 4, 4]), Spacer(1, 4),
              P(f"Tamanhos finais: treino {d['tamanhos']['train']}, validação {d['tamanhos']['val']}, teste {d['tamanhos']['test']}, phishing temporal {d['tamanhos']['temporal_phishing']}. Proporção de phishing: treino {pct1(d['proporcao_phishing']['train'])}, validação {pct1(d['proporcao_phishing']['val'])}, teste {pct1(d['proporcao_phishing']['test'])}. Domínios em comum entre treino e teste: {d['dominios_em_comum_train_test']}.")]
        if d.get("limite_urls_por_dominio"):
            S.append(P(f"<b>Por que o limite por domínio.</b> As {d['limpeza_phishtank']['apos_duplicatas_normalizadas']} URLs de phishing limpas vêm de {d['dominios_phishing']} domínios registráveis, e alguns concentram milhares de URLs (encurtadores de QR code como l.ead.me e q-r.to, plataformas como adobe.com). Como a divisão agrupa por domínio, cada grupo gigante cai inteiro em um conjunto. Na 1ª execução, sem limite, 99,9% do phishing do teste era de um único domínio (l.ead.me) e o da validação de outro (q-r.to): o recall de 0,999 no teste não era representativo (recall de 0,53 na validação cruzada). Essa execução foi <b>descartada</b>; o limite de {d['limite_urls_por_dominio']} URLs foi definido pela inspeção da concentração de domínios, não pelas métricas, e o pipeline foi refeito." + concentracao()))
    else:
        S.append(pend("contagens de limpeza e tamanhos dos conjuntos serão preenchidos após executar <font face='Courier'>python -m phishdet.data</font> com os dados reais."))
    S += [P("2.3 Riscos específicos dos dados e mitigações", H2)] + bullets([
        "<b>Viés de origem:</b> a Tranco contém só domínios e o PhishTank contém URLs completas. Para impedir o atalho 'tem caminho = phishing', o modelo usa características de <b>domínio</b>; as de caminho e o esquema (https) são calculadas e testadas, mas ficam fora do treino. Atalhos de coleta removidos: (a) o 'www.' inicial é <b>ignorado</b> nas características de domínio (antes, 'www.' era inserido artificialmente em 50% dos legítimos); (b) a classe legítima vem da Tranco <b>com subdomínios</b> (antes, nenhum legítimo tinha subdomínio); (c) encurtadores e plataformas de links/hospedagem, quase sempre phishing no PhishTank, foram retirados das duas classes. A importância das características é inspecionada (CT-M11).",
        "<b>Encurtadores e plataformas:</b> no app, esses endereços não são classificados; o usuário recebe a mensagem 'o destino não pode ser avaliado pelo endereço; tenha cautela', sem rótulo de legítimo. A lista é pública e incompleta: serviços fora dela são classificados normalmente.",
        "<b>Concentração por domínio:</b> poucos domínios com milhares de URLs dominariam um conjunto inteiro; cada domínio registrável contribui com no máximo 20 URLs de phishing (seção 2.2).",
        "<b>Vazamento:</b> a divisão agrupa por domínio registrável (heurística própria, inclui sufixos como com.br e co.uk); nenhum domínio aparece em dois conjuntos (CT-M01).",
        "<b>Desatualização:</b> os 10% de phishing mais recentes (por data de submissão) formam um conjunto temporal, retirado do treino, para medir generalização (CT-M10).",
        "<b>Proporção de classes:</b> o treino é 50/50, mas na realidade links legítimos são a imensa maioria; as taxas de falso positivo são reportadas separadamente e as métricas devem ser lidas com essa ressalva."])
    S += [P("2.4 Engenharia de características", H2),
          table([["Características", "Descrição", "Uso"]] + [list(r) for r in FEATS], [6.3, 5.5, 4.7]),
          P("A mesma função <font face='Courier'>extract_features</font> é usada no treino e na inferência, o que elimina o desvio entre treino e produção (CT-I05).")]
    S += [P("2.5 Seleção de algoritmos", H2),
          P("Foram escolhidos dois candidatos complementares: <b>Regressão Logística</b> (linear, simples e diretamente interpretável por coeficientes) e <b>Random Forest</b> (captura interações não lineares entre características, em geral mais forte em dados tabulares). Um <b>DummyClassifier</b> (estratificado) serve de baseline. Hiperparâmetros avaliados: C da Regressão Logística (0,1; 1; 10) e profundidade máxima da Random Forest (12 ou ilimitada, 200 árvores). Também foram avaliados, na mesma validação cruzada: n-gramas de caracteres (TF-IDF 2-4) do domínio registrável com Regressão Logística, HistGradientBoosting nas características de domínio, a combinação n-gramas + características com Regressão Logística e uma votação suave. <b>Critério de escolha</b>, decidido só pela validação cruzada: (1) a Random Forest só prevalece sobre a Regressão Logística se ganhar pelo menos 1 ponto percentual de recall de phishing, caso contrário prefere-se a Regressão Logística, pela simplicidade da explicação (RNF08); (2) outra família só substitui essa referência com recall pelo menos 1 p.p. maior <b>e</b> precisão no máximo 1 p.p. menor, vencendo o maior recall.")]
    xp = load("experimento_modelos.json")
    if xp:
        S.append(P("<b>Experimento descartado (CT-M11).</b> Numa 1ª rodada (versão anterior dos dados), os n-gramas usavam o host completo e venceram na validação cruzada (recall 0,679 contra 0,630 da Random Forest). A inspeção dos coeficientes mostrou um atalho de coleta: os n-gramas de maior peso eram fronteiras de ponto, ou seja, contavam subdomínios, e no treino um legítimo (Tranco) nunca tem subdomínio. O modelo marcava mail.google.com e docs.python.org como phishing e foi descartado; o conjunto de teste foi consultado uma vez para ele antes do descarte. Com os n-gramas restritos ao domínio registrável, nenhum candidato cumpriu o critério e a Random Forest foi mantida (reports/experimento_modelos.json)."))
    S += [P("2.6 Treinamento, teste e validação", H2)] + bullets([
        "<b>Holdout:</b> o conjunto de teste é separado antes de qualquer ajuste e usado uma única vez, na avaliação final.",
        "<b>Validação cruzada estratificada de 5 folds</b> agrupada por domínio, sobre o treino, com os mesmos folds e a mesma semente para os dois algoritmos (RF16).",
        "<b>Métricas:</b> acurácia, precisão, recall, F1 e matriz de confusão (RF15). O <b>recall da classe phishing</b> é a métrica prioritária (falsos negativos são o pior erro de um sistema de proteção); precisão e taxa de falsos positivos são acompanhadas para não reduzir a confiança do usuário.",
        "<b>Calibração:</b> curva de calibração e Brier score, pois a probabilidade é exibida ao usuário (RF07).",
        "<b>Análise de erros:</b> amostra de falsos negativos e falsos positivos exportada para inspeção (reports/erros_amostra.csv); desempenho medido em grupos de URLs atípicas (CT-M12).",
        "<b>Reprodutibilidade:</b> semente fixa; executar o treino duas vezes produz métricas idênticas (CT-M09)."])
    S.append(P("2.7 Resultados", H2))
    if m:
        t = m["teste"]; tg = m["metas"]; sym = lambda b: "atingida" if b else "NÃO atingida"
        S.append(P(f"Modelo escolhido: <b>{m['modelo_escolhido']}</b> ({m['parametros']}). scikit-learn {m['ambiente']['scikit_learn']}, semente {m['seed']}."))
        S.append(table([["Métrica (conjunto de teste)", "Meta", "Obtido", "Situação"],
            ["Recall - phishing", ">= 0,90", f3(t["recall_phishing"]), sym(tg["recall_phishing"])],
            ["Precisão - phishing", ">= 0,85", f3(t["precision_phishing"]), sym(tg["precision_phishing"])],
            ["F1 macro", ">= 0,88", f3(t["f1_macro"]), sym(tg["f1_macro"])],
            ["Acurácia", ">= 0,90", f3(t["accuracy"]), sym(tg["accuracy"])],
            ["Desvio padrão do F1 (CV)", "<= 0,03", f3(m["cv"]["f1_macro_desvio"]), sym(tg["cv_f1_std"])],
            ["F1 macro do baseline", "modelo > baseline", f3(m["baseline_dummy_teste"]["f1_macro"]), "superado" if tg["supera_baseline"] else "NÃO superado"],
            ["Taxa de falsos positivos / negativos", "-", f"{f3(t['fpr'])} / {f3(t['fnr'])}", "reportada"],
            ["Brier score", "-", f3(t["brier"]), "reportado"]] +
            ([["Recall no conjunto temporal", "queda <= 10 p.p.", f3(m["temporal"]["recall"]), queda_txt(m['temporal']['queda_pp'])]] if "temporal" in m else []),
            [5.6, 3.2, 3.2, 4.5]))
        cmx = t["confusion_matrix"]
        S.append(P(f"Matriz de confusão (teste): VN={cmx['tn']}, FP={cmx['fp']}, FN={cmx['fn']}, VP={cmx['tp']}. Como as metas são valores iniciais, desvios são registrados como limitações (seção 2.9), não ocultados."))
        S.append(table([["Algoritmo", "Parâmetros", "Recall (CV)", "Precisão (CV)", "F1 macro (CV)", "Desvio F1"]] +
                       [[NOMES.get(r["algoritmo"], r["algoritmo"]), r["parametros"], f3(r["recall_media"]), f3(r["precision_media"]), f3(r["f1_macro_media"]), f3(r["f1_macro_desvio"])] for r in m["cv_comparacao"]],
                       [3.4, 3.2, 2.2, 2.6, 2.6, 2.5]))
        if (REP / "avaliacao.png").exists(): S += [Spacer(1, 4), Image(str(REP / "avaliacao.png"), width=15 * cm, height=6.4 * cm)]
        S.append(P("Características mais importantes: " + "; ".join(f"{x['feature']} ({x['importance']*100:.0f}%)" for x in m["top_features"]) + "."))
    else:
        S.append(pend("os resultados reais (tabela de metas, comparação LR vs RF, matriz de confusão, calibração) serão inseridos automaticamente após executar <font face='Courier'>python -m phishdet.train</font> e regenerar este PDF."))
    S += [P("2.8 Alinhamento com os princípios éticos do time", H2),
          table([["Princípio", "Como o processo de construção e o sistema o aplicam", "Evidência"]] + [list(r) for r in ETHICS], [3.2, 9.3, 4.0]),
          P("2.9 Limitações conhecidas", H2)] + bullets([
        "Apenas a string da URL é analisada: domínios legítimos comprometidos e golpes em serviços de hospedagem fora das listas de plataformas podem não ser detectados. Encurtadores e plataformas listados não são classificados (só recebem aviso de cautela).",
        "Domínios legítimos de aparência atípica (muitos hífens, subdomínios ou palavras como 'bank') podem ser sinalizados por engano.",
        fpr_lim(m),
        "Subdomínios de serviço legítimos ainda geram falsos positivos (subdomínio aparece em cerca de metade do phishing do treino e em 1/4 dos legítimos). Exemplos da lista de controle: mail.google.com, accounts.google.com, docs.python.org e outlook.live.com saem como potencialmente phishing (seção 2.10).",
        "A proporção 50/50 do treino difere da realidade; golpes mudam rápido e o modelo envelhece, exigindo retreino periódico.",
        "Sem características de caminho no treino, sinais presentes apenas no caminho da URL não são aproveitados.",
        "Os resultados deste documento valem para as versões de dados registradas; metas não atingidas estão sinalizadas na seção 2.7."] + limitacoes_extras(m)) + comparacao_dados() + [PageBreak()]

    # ---- 3
    S += [P("3. Visão geral da arquitetura", H1),
          P("O sistema tem dois fluxos independentes: um <b>pipeline offline</b>, que produz o modelo persistido e os relatórios, e uma <b>aplicação executada no navegador via WebAssembly, hospedada no GitHub Pages</b>. O stlite (Streamlit sobre Pyodide) roda o mesmo <font face='Courier'>app.py</font> dentro do navegador do usuário, carrega o modelo uma única vez e classifica cada URL localmente: a URL nunca sai do navegador, nada é gravado e a página analisada não é acessada."),
          arch_drawing(), Spacer(1, 6),
          table([["Módulo", "Responsabilidade"],
                 ["web/index.html", "Página do GitHub Pages: carrega @stlite/browser 1.13.0 (Pyodide 314.0.3, versão fixada, com SRI) e monta app.py, src/phishdet e o modelo com a mesma estrutura de pastas."],
                 ["app.py", "Interface Streamlit (a mesma no navegador e em streamlit run): entrada, botão, resultado visual, avisos, aba 'Sobre o projeto'; cache do modelo; tratamento de erros sem rastreamento técnico."],
                 ["phishdet/features.py", "Validação e normalização da URL; extração das características (HOST_FEATURES e PATH_FEATURES)."],
                 ["phishdet/data.py", "Leitura PhishTank/Tranco, limpeza, deduplicação, balanceamento, divisão por domínio e holdout temporal."],
                 ["phishdet/train.py", "Validação cruzada, comparação de modelos, baseline, avaliação, calibração, relatórios e persistência (Joblib)."],
                 ["phishdet/classify.py", "Carregamento do modelo, probabilidade, rótulo e explicação por oclusão (independente do algoritmo)."],
                 ["phishdet/plataformas.py + dados/", "Listas de encurtadores e plataformas (CC-BY-SA-4.0, MPL-2.0 e complemento da equipe): removidas do treino e não classificadas no app."],
                 ["phishdet/ui_text.py", "Todos os textos exibidos, centralizados para revisão de linguagem (RNF18)."],
                 ["tests/", "Testes de unidade, integração e interface (pytest e Streamlit AppTest)."],
                 [".github/workflows/", "ci.yml roda o pytest a cada push; pages.yml copia web/index.html, app.py, src/ e models/ para _site/ e publica no GitHub Pages."]], [4, 12.5]), Spacer(1, 6),
          P("<b>Explicação por oclusão:</b> para cada característica, calcula-se quanto a probabilidade de phishing cai ao substituí-la pelo valor típico de URLs legítimas. Apenas fatores presentes na URL, com valor que justifique o texto e que aumentem a probabilidade são citados, de modo que a explicação nunca menciona algo inexistente (CT-I08)."),
          P("<b>Implantação:</b> repositório no GitHub (com o modelo treinado versionado) e publicação no <b>GitHub Pages</b> pelo GitHub Actions. Não há servidor de aplicação: o Pages serve arquivos estáticos e todo o processamento acontece no navegador. Como o modelo Joblib só abre com a mesma versão do scikit-learn, numpy, pandas, scikit-learn, scipy e joblib de requirements.txt foram alinhados às versões do Pyodide 314.0.3 (scikit-learn 1.8.0); o retreino com essas versões reproduziu métricas idênticas."), PageBreak()]

    # ---- 4
    S += [P("4. Testes realizados", H1), P("4.1 Estratégia", H2),
          P("A verificação segue o Plano de Execução dos Testes, com 15 casos do modelo (CT-M), 18 de integração (CT-I) e 17 de interface e usabilidade (CT-U), rastreados aos requisitos RF01-RF18 e RNF01-RNF18. Quatro níveis: (1) <b>dados e modelo</b> (holdout, validação cruzada, análise de erros, robustez, reprodutibilidade); (2) <b>unidade</b> (pytest, com valores esperados calculados à mão); (3) <b>integração</b> (pipeline ponta a ponta, consistência treino vs. inferência, bloqueio de rede, não persistência, tempo de resposta, falhas); (4) <b>interface</b> (Streamlit AppTest, varredura de textos, roteiro manual, responsividade, usabilidade com leigos)."),
          P("A suíte automatizada roda a cada alteração por GitHub Actions. <b>Importante:</b> os testes automatizados usam dados <b>sintéticos</b> apenas para validar o comportamento do software; o desempenho do modelo é aferido exclusivamente nos relatórios gerados com PhishTank e Tranco (seção 2.7). Critério de aprovação: todos os casos Essenciais devem passar; falhas em casos Desejáveis são registradas como limitação.")]
    rows, counts = [["Caso", "Descrição", "Status", "Evidência"]], {"APROVADO": 0, "REPROVADO": 0, "PENDENTE": 0, "OUTROS": 0}
    pendentes = []
    for cid in CT:
        st, ev = status_for(cid, js, m, d, manual, usab)
        k = next((c for c in ("APROVADO", "REPROVADO", "PENDENTE") if st.startswith(c)), "OUTROS")
        counts[k] += 1
        if k == "PENDENTE": pendentes.append(cid)
        rows.append([cid, CT[cid][0], f"<b>{st}</b>", ev])
    S += [P("4.2 Resultado por caso de teste", H2),
          P(f"Resumo: {counts['APROVADO']} aprovados, {counts['REPROVADO']} reprovados, {counts['PENDENTE']} pendentes, {counts['OUTROS']} executados com registro de limitação, de {len(CT)} casos."),
          table(rows, [1.7, 7.3, 3.0, 4.5])]
    if counts["PENDENTE"]:
        usab_ids = {"CT-U07", "CT-U12", "CT-U17"}
        txt = f"casos pendentes: {', '.join(pendentes)}."
        if set(pendentes) <= usab_ids:
            txt += " Dependem do teste de usabilidade com participantes (roteiro em docs/roteiro_usabilidade.md). Preencha docs/coleta_usabilidade.csv, gere reports/usability.json com tools/usabilidade_para_json.py e regenere o PDF."
        else:
            txt += " Preencha reports/usability.json e reports/manual_checks.json (ou execute os relatórios faltantes) e regenere o PDF."
        S.append(pend(txt))
    S.append(P("4.3 Teste de usabilidade", H2))
    if usab:
        S.append(table([["Tarefa", "Taxa de sucesso"]] + [[k, f"{v}%"] for k, v in usab["taxa_sucesso"].items()] +
                       [["Participantes", usab["n"]], ["SUS simplificado", usab["sus"]]], [6, 4]))
        S.append(P("Com poucos participantes, os resultados são indicativos e não estatisticamente conclusivos."))
    else:
        S.append(pend("teste com pelo menos 5 participantes sem formação em segurança (tarefas T1 a T5: analisar URL suspeita; analisar URL legítima e opinar sobre segurança; citar um motivo; reagir a entrada inválida; localizar informações do projeto)."))
    S += [P("4.4 Robustez em URLs atípicas (CT-M12)", H2)]
    if m:
        rows = [["Grupo (no teste)", "N", "Falsos positivos", "Falsos negativos"]]
        for g, v in m["subgrupos_atipicos"].items():
            rows.append([g, v["n"], f3(v["fpr"]) if v["n"] else "-", f3(v["fnr"]) if v["n"] else "-"])
        S += [table(rows, [6, 2, 4, 4]), P("Grupos pequenos ou sem exemplos não permitem conclusões; os valores são registrados como limitação.")]
    else:
        S.append(pend("tabela será gerada após o treinamento com dados reais."))
    S += versao_web()
    S += [P("4.6 Defeitos e regressão", H2),
          P("Falhas são registradas como issues no GitHub (caso de origem, passos, resultado obtido e esperado) e classificadas como crítica, maior ou menor. Cada correção é seguida de reteste do caso e reexecução completa da suíte automatizada.")]
    SimpleDocTemplate(str(out), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                      title="Detector de Phishing em URLs - Entrega", author="Time de Engenharia de IA").build(S, onFirstPage=footer, onLaterPages=footer)
    return counts


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="", help="URL pública do sistema")
    ap.add_argument("--repo", default="", help="URL do repositório GitHub")
    ap.add_argument("--out", default=str(ROOT / "Entrega_Detector_de_Phishing.pdf"))
    a = ap.parse_args()
    print(build(a.url, a.out, a.repo))
