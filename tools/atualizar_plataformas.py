"""Baixa as listas públicas de encurtadores e plataformas e gera src/phishdet/dados/*.txt.

Fontes:
- Encurtadores: https://github.com/PeterDaveHello/url-shorteners (arquivo 'list'), licença CC-BY-SA-4.0.
- Plataformas onde terceiros criam subdomínios: seção PRIVATE da Public Suffix List
  (https://publicsuffix.org/list/public_suffix_list.dat), licença MPL-2.0.
O complemento (dados/complementos.txt) é mantido à mão e só contém domínios indicados pelo time.
Uso: python tools/atualizar_plataformas.py
"""
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src/phishdet/dados"
UA = {"User-Agent": "phishing-detector-academic-project/1.0"}
SHORT_URL = "https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/master/list"
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
DOM = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return r.read().decode("utf-8")


def write(name, header, domains):
    doms = sorted({d for d in domains if DOM.match(d)})
    (OUT / name).write_text("\n".join(f"# {h}" for h in header) + "\n" + "\n".join(doms) + "\n", encoding="utf-8")
    return len(doms)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    agora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    short = [l.strip().lower() for l in get(SHORT_URL).splitlines() if l.strip() and not l.startswith("#")]
    n1 = write("encurtadores.txt", [
        "Domínios de encurtadores de URL.",
        f"Fonte: {SHORT_URL} (projeto https://github.com/PeterDaveHello/url-shorteners).",
        "Licença: CC-BY-SA-4.0 (https://creativecommons.org/licenses/by-sa/4.0/). Autor: Peter Dave Hello e colaboradores.",
        "Este arquivo é uma cópia sem alterações de conteúdo (só normalizado para minúsculas e ordenado) e mantém a mesma licença.",
        f"Baixado em {agora} por tools/atualizar_plataformas.py."], short)
    psl = get(PSL_URL)
    ver = re.search(r"// VERSION: (\S+)", psl); com = re.search(r"// COMMIT: (\S+)", psl)
    priv = psl.split("===BEGIN PRIVATE DOMAINS===")[1].split("===END PRIVATE DOMAINS===")[0]
    plat = [l.strip().lower().removeprefix("*.") for l in priv.splitlines()
            if l.strip() and not l.startswith("//") and not l.startswith("!")]
    plat = [p.encode("idna").decode("ascii") if not p.isascii() else p for p in plat]
    n2 = write("plataformas_psl.txt", [
        "Domínios onde terceiros criam subdomínios (hospedagem, sites, DNS dinâmico etc.).",
        f"Fonte: seção PRIVATE da Public Suffix List, {PSL_URL}",
        f"Versão da PSL: {ver.group(1) if ver else '?'} (commit {com.group(1) if com else '?'}).",
        "Licença: Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). Este arquivo é derivado da PSL e permanece sob a MPL-2.0.",
        "Regras curinga '*.x' viram 'x'; exceções '!' são ignoradas.",
        f"Baixado em {agora} por tools/atualizar_plataformas.py."], plat)
    print(f"encurtadores.txt: {n1} | plataformas_psl.txt: {n2}")


if __name__ == "__main__":
    main()
