"""Validação, normalização e extração de características de URLs (RF02, RF03, RF04).

A mesma função `extract_features` é usada no treino e na inferência (CT-I05).
Nenhuma função aqui acessa a rede (RNF04).
"""
import ipaddress
import math
import re
from urllib.parse import urlsplit

MAX_LEN = 2000
_CTRL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")
_LABEL = re.compile(r"^[a-z0-9-]{1,63}$")
_SPECIAL = set("@%$!*+,;~#|^")
_SECOND_LEVEL = {"com", "net", "org", "gov", "edu", "co", "ac", "or", "ne", "mil"}

SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "icu", "click", "work",
                   "support", "rest", "zip", "mov", "buzz", "cyou", "monster", "cfd"}
SUSPICIOUS_WORDS = ("login", "signin", "secure", "account", "update", "verify", "confirm",
                    "bank", "paypal", "password", "wallet", "webscr", "suporte", "senha")

# Características usadas pelo modelo (nível de domínio) e características de caminho,
# calculadas mas mantidas fora do treino por padrão (viés de origem dos dados, CT-M11).
HOST_FEATURES = ["host_length", "host_dots", "host_hyphens", "host_digits", "host_digit_ratio",
                 "n_subdomains", "has_ip", "has_at", "has_port", "host_entropy",
                 "suspicious_tld", "tld_len", "n_susp_words_host", "has_punycode"]
PATH_FEATURES = ["url_length", "path_length", "query_length", "path_depth", "n_params",
                 "n_special", "n_susp_words_path", "https", "n_dots", "n_hyphens", "n_digits"]
ALL_FEATURES = HOST_FEATURES + PATH_FEATURES


class InvalidURL(ValueError):
    """Entrada que não pode ser tratada como URL. A mensagem é exibível ao usuário."""


def _is_ipv4(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        return False


def normalize_url(raw) -> str:
    """Valida e normaliza. Sem protocolo => 'http://' (mesma regra no treino e na inferência)."""
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidURL("Digite um endereço (URL) para analisar.")
    s = raw.strip()
    if len(s) > MAX_LEN:
        raise InvalidURL(f"O endereço é longo demais (limite de {MAX_LEN} caracteres).")
    if _CTRL_OR_SPACE.search(s):
        raise InvalidURL("A entrada não parece uma URL válida: contém espaços ou caracteres de controle.")
    if "://" not in s:
        s = "http://" + s
    try:
        parts = urlsplit(s)
        port = parts.port
    except ValueError:
        raise InvalidURL("A entrada não parece uma URL válida.") from None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    if scheme not in ("http", "https") or not host:
        raise InvalidURL("A entrada não parece uma URL válida (use http:// ou https://).")
    if not _is_ipv4(host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise InvalidURL("O nome de domínio contém caracteres inválidos.") from None
        labels = host.split(".")
        if len(labels) < 2 or len(labels[-1]) < 2 or not all(_LABEL.match(l) for l in labels):
            raise InvalidURL("A entrada não parece uma URL válida.")
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = (userinfo + "@" if userinfo else "") + host + (f":{port}" if port else "")
    query = "?" + parts.query if parts.query else ""
    return f"{scheme}://{netloc}{parts.path}{query}"


def registrable_domain(host: str) -> str:
    if _is_ipv4(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


TEXT_FEATURE = "host_text"


def host_text(url: str) -> str:
    """Domínio registrável da URL (já normalizada), usado pelos n-gramas de caracteres.

    Usa só o domínio registrável (ex.: 'google.com', 'caixa.gov.br'), nunca o host completo: a Tranco
    só tem domínios registráveis, então no treino um legítimo nunca tem subdomínio (além do 'www.'
    acrescentado pelo pipeline). Com o host completo, os n-gramas em torno dos pontos aprendiam a
    contar subdomínios e marcavam mail.google.com ou docs.python.org como phishing (CT-M11).
    A informação de subdomínios fica só em n_subdomains, que tem a mitigação do 'www.'."""
    return registrable_domain((urlsplit(url).hostname or "").lower())


def extract_features(url: str) -> dict:
    """Recebe URL já normalizada; devolve dicionário com ALL_FEATURES, nessa ordem."""
    p = urlsplit(url)
    # 'www.' inicial é ignorado nas características de domínio: não diz nada sobre risco e, como a
    # presença dele difere entre as fontes de dados, viraria atalho de coleta (CT-M11).
    host = (p.hostname or "").lower().removeprefix("www.")
    ip = _is_ipv4(host)
    labels = host.split(".")
    tld = "" if ip else labels[-1]
    reg = registrable_domain(host)
    n_sub = 0 if ip else max(0, len(labels) - len(reg.split(".")))
    hd = sum(c.isdigit() for c in host)
    path_q = (p.path + " " + p.query).lower()
    f = {
        "host_length": len(host), "host_dots": host.count("."), "host_hyphens": host.count("-"),
        "host_digits": hd, "host_digit_ratio": hd / len(host) if host else 0.0,
        "n_subdomains": n_sub, "has_ip": int(ip), "has_at": int("@" in url),
        "has_port": int(p.port is not None), "host_entropy": _entropy(host),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS), "tld_len": len(tld),
        "n_susp_words_host": sum(w in host for w in SUSPICIOUS_WORDS),
        "has_punycode": int("xn--" in host),
        "url_length": len(url), "path_length": len(p.path), "query_length": len(p.query),
        "path_depth": len([s for s in p.path.split("/") if s]),
        "n_params": len([q for q in p.query.split("&") if q]),
        "n_special": sum(c in _SPECIAL for c in url),
        "n_susp_words_path": sum(w in path_q for w in SUSPICIOUS_WORDS),
        "https": int(p.scheme == "https"), "n_dots": url.count("."),
        "n_hyphens": url.count("-"), "n_digits": sum(c.isdigit() for c in url),
    }
    return {k: f[k] for k in ALL_FEATURES}
