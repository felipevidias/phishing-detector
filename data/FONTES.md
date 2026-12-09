# Fontes de dados

Os arquivos brutos ficam em `data/raw/` e **não são versionados** (ver `.gitignore`). Para reproduzir os
resultados, baixe as mesmas versões e confira o SHA-256.

| | PhishTank (classe phishing) | Tranco List (classe legítima) |
|---|---|---|
| URL de origem | http://data.phishtank.com/data/online-valid.csv | https://tranco-list.eu/top-1m.csv.zip (redireciona para `/download/daily/top-1m.csv.zip`) |
| Arquivo local | `data/raw/verified_online.csv` | `data/raw/top-1m.csv` (extraído do zip) |
| Forma de download | **Manual, pelo navegador**, em 08/12/2026 (arquivo salvo às 20:32, horário local). O download automatizado (curl) recebeu **HTTP 403 (bloqueio Cloudflare)** em 08/12/2026 ~22:22 UTC | Automatizado (curl), 2026-12-08T22:22:58Z |
| Versão / ID | Snapshot de URLs verificadas e online no momento do download; submissões de 2013-05-28 a 2026-12-08T21:51:20Z | **ID da lista: `648YX`** (consultado em https://tranco-list.eu/top-1m-id no momento do download; arquivo gerado em 2026-12-07) |
| Nº de linhas | 42.166 registros + cabeçalho (42.167 linhas físicas); 100% com `verified = yes` | 1.000.000 (sem cabeçalho, `rank,domain`) |
| Colunas | `phish_id, url, phish_detail_url, submission_time, verified, verification_time, online, target` | `rank, domain` |
| SHA-256 | `0b597f4568c8a0bdb90ea3aa47297b0d061218a6c8cf241880dc5cf72f720aa8` | `a699cbdb912cb36f95bc3404f30b035edb4522803fc36349e96d21125f50cf5a` |

## Tranco com subdomínios (classe legítima a partir de 08/12/2026)
A lista acima (648YX) tem o filtro de domínio registrável ligado (`filterPLD: on`): nenhum legítimo tinha subdomínio,
o que virava atalho para o modelo. A Tranco publica a lista diária **com subdomínios**, e ela passou a ser a fonte da classe legítima.

| | Tranco com subdomínios |
|---|---|
| Consulta do ID | `https://tranco-list.eu/api/lists/date/2026-12-07?subdomains=true` |
| **ID da lista** | **`8PNYV`** (criada em 2026-12-07; provedores crux, farsight, majestic, radar, umbrella; Dowdall; 2026-11-08 a 2026-12-07, a mesma janela e os mesmos provedores da 648YX, sem o filtro de domínio registrável) |
| URL de download | https://tranco-list.eu/download/8PNYV/1000000 |
| Arquivo local | `data/raw/top-1m-subdomains.csv` |
| Forma de download | Automatizado (curl), 2026-12-09T00:54:29Z, HTTP 200, `text/csv` |
| Nº de linhas | 1.000.000 (sem cabeçalho, `rank,domain`) |
| SHA-256 | `b06456a3bdbe0d751fd24a29de10d46ad181e3d32a0a5c2b731e8d3033e81026` |

O arquivo `top-1m.csv` (648YX) continua registrado acima porque foi a fonte da versão anterior (ver a comparação no README).

## Listas de encurtadores e plataformas (`src/phishdet/dados/`, versionadas)
URLs desses domínios são removidas das duas classes, e o app não as classifica (`src/phishdet/plataformas.py`).
Regeneração: `python tools/atualizar_plataformas.py`.

| Arquivo | Fonte | Licença | Versão | Domínios |
|---|---|---|---|---|
| `encurtadores.txt` | https://github.com/PeterDaveHello/url-shorteners (arquivo `list`) | CC-BY-SA-4.0 | commit `49c02a749f492ba51f38e65c1b8ae24fa6860e0d`, baixado em 2026-12-09T00:55Z | 1.454 |
| `plataformas_psl.txt` | Seção PRIVATE da Public Suffix List, https://publicsuffix.org/list/public_suffix_list.dat | MPL-2.0 | `2026-12-07_19-49-44_UTC` (commit `8b4c3bc3...`) | 3.615 |
| `complementos.txt` | Indicados pela equipe (ead.me, q-r.to, linkin.bio), com o motivo no arquivo | - | 2026-12-08 | 3 |

Observações:
- O pipeline usa os 500.000 primeiros hosts da Tranco (`--top-n`, padrão), remove encurtadores/plataformas e amostra deles o número de legítimas necessário.
- A lista "online-valid" do PhishTank muda continuamente. Outra data de download gera outro conjunto, e então as métricas mudam.
