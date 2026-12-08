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

Observações:
- O pipeline usa os 500.000 primeiros domínios da Tranco (`--top-n`, padrão) e amostra deles o número de legítimas necessário.
- A lista "online-valid" do PhishTank muda continuamente. Outra data de download gera outro conjunto, e então as métricas mudam.
