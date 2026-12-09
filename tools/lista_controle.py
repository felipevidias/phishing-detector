"""Checagem qualitativa: quantos sites legítimos conhecidos (tests/lista_controle.txt) o modelo classifica como
legítimos. NÃO é usada para escolher modelo ou hiperparâmetros (a escolha é só pela validação cruzada).

Uso: python tools/lista_controle.py [--modelo models/model.joblib] [--rotulo depois] [--out reports/lista_controle.json]
Acrescenta/atualiza a entrada <rotulo> no JSON de saída, para comparar antes/depois.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from phishdet import classify as C   # noqa: E402


def carregar_lista(path=ROOT / "tests/lista_controle.txt"):
    return [l.strip() for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]


def avaliar(bundle, urls):
    nao_avaliavel = getattr(C, "NotAssessable", ())
    linhas = []
    for u in urls:
        try:
            r = C.classify(u, bundle)
            linhas.append({"url": u, "resultado": r.label, "p_phishing": round(r.p_phishing, 3)})
        except nao_avaliavel:
            linhas.append({"url": u, "resultado": "não avaliável (encurtador/plataforma)", "p_phishing": None})
    cont = {}
    for l in linhas:
        cont[l["resultado"]] = cont.get(l["resultado"], 0) + 1
    return {"n": len(urls), "contagem": cont, "legitimas": cont.get(C.LABEL_LEGIT, 0), "itens": linhas}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--modelo", default=str(ROOT / "models/model.joblib"))
    ap.add_argument("--rotulo", default="atual")
    ap.add_argument("--out", default=str(ROOT / "reports/lista_controle.json"))
    a = ap.parse_args()
    res = avaliar(C.load_bundle(a.modelo), carregar_lista())
    res["data"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out = Path(a.out)
    dados = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    dados[a.rotulo] = res
    out.write_text(json.dumps(dados, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{a.rotulo}: {res['legitimas']}/{res['n']} legítimas | {res['contagem']}")
    for l in res["itens"]:
        print(f"  {l['url']:30s} {l['resultado']:40s} {l['p_phishing']}")
