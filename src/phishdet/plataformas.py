"""Encurtadores e plataformas de links/hospedagem (RF02/RNF18).

Nesses domínios qualquer pessoa publica conteúdo ou cria um redirecionamento, então a string do domínio não
diz nada sobre o destino: um link de t.co ou de usuario.github.io pode levar a qualquer lugar. Por isso:
- no treino, URLs desses domínios são removidas das duas classes (data.py);
- no app, essas URLs não são classificadas: o usuário recebe um aviso próprio (classify.NotAssessable).

Listas (src/phishdet/dados/, com fonte e licença no cabeçalho de cada arquivo):
- encurtadores.txt: github.com/PeterDaveHello/url-shorteners (CC-BY-SA-4.0)
- plataformas_psl.txt: seção PRIVATE da Public Suffix List (MPL-2.0)
- complementos.txt: domínios indicados pelo time, com o motivo
Atualização: python tools/atualizar_plataformas.py
"""
from functools import lru_cache
from pathlib import Path

DADOS = Path(__file__).parent / "dados"
ARQUIVOS = {"encurtador": "encurtadores.txt", "plataforma": "plataformas_psl.txt", "complemento": "complementos.txt"}


@lru_cache(maxsize=1)
def _listas() -> dict:
    out = {}
    for cat, nome in ARQUIVOS.items():
        for linha in (DADOS / nome).read_text(encoding="utf-8").splitlines():
            d = linha.strip().lower()
            if d and not d.startswith("#"):
                out.setdefault(d, cat)
    return out


def match(host: str):
    """Retorna (categoria, domínio da lista) se o host for um desses domínios ou subdomínio deles; senão None."""
    host = (host or "").lower().rstrip(".")
    listas = _listas()
    labels = host.split(".")
    for i in range(len(labels) - 1):          # do sufixo mais longo para o mais curto; ignora o TLD isolado
        suf = ".".join(labels[i:])
        if suf in listas:
            return listas[suf], suf
    return None


def total() -> int:
    return len(_listas())
