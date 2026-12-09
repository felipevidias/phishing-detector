"""Converte docs/coleta_usabilidade.csv em reports/usability.json (CT-U07, CT-U12, CT-U17).

Uso: python tools/usabilidade_para_json.py [--csv docs/coleta_usabilidade.csv] [--out reports/usability.json]
Só considera linhas completas (todas as tarefas e as 10 notas SUS) e exige pelo menos 5 participantes.
"""
import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TASKS = ["T1", "T2", "T3", "T4", "T5"]
REQ = [f"{t}_sucesso" for t in TASKS] + ["T2_reconhece_risco", "T3_fator_correto"] + [f"SUS{i}" for i in range(1, 11)]


def sus_score(r):
    s = [int(r[f"SUS{i}"]) for i in range(1, 11)]
    if not all(1 <= v <= 5 for v in s):
        raise ValueError(f"{r['participante']}: notas SUS devem estar entre 1 e 5")
    return (sum(s[i] - 1 for i in (0, 2, 4, 6, 8)) + sum(5 - s[i] for i in (1, 3, 5, 7, 9))) * 2.5


def main(csv_path, out_path):
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8")))
    full = [r for r in rows if all((r.get(c) or "").strip() for c in REQ)]
    for r in full:
        for c in REQ[:7]:
            if r[c].strip() not in ("0", "1"):
                sys.exit(f"{r['participante']}: coluna {c} deve ser 0 ou 1 (veio {r[c]!r})")
    if len(full) < 5:
        sys.exit(f"Apenas {len(full)} participante(s) com dados completos; o plano exige pelo menos 5. Nada foi gerado.")
    n = len(full)
    pct = lambda col: round(100 * sum(int(r[col]) for r in full) / n, 1)
    out = {"n": n, "sus": round(sum(sus_score(r) for r in full) / n, 1),
           "taxa_sucesso": {t: pct(f"{t}_sucesso") for t in TASKS},
           "pct_fator_citado": pct("T3_fator_correto"), "pct_reconhece_risco": pct("T2_reconhece_risco")}
    Path(out_path).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=str(ROOT / "docs/coleta_usabilidade.csv"))
    ap.add_argument("--out", default=str(ROOT / "reports/usability.json"))
    a = ap.parse_args()
    main(a.csv, a.out)
