# Detector de Phishing em URLs

Aplicação web que estima se um endereço é **potencialmente phishing** ou **provavelmente legítimo**,
usando um modelo de Aprendizado de Máquina (Scikit-learn) treinado **somente com características da
string da URL** (a página de destino nunca é acessada). É uma ferramenta de apoio à decisão, **sem garantia de segurança**.

Time de Engenharia de IA: Arthur Clemente Machado, Felipe Vilhena Dias, Iago Fereguetti Ribeiro.

## Acesso ao sistema
URL pública: **https://felipevidias.github.io/phishing-detector/**
Repositório: https://github.com/felipevidias/phishing-detector

**Como usar**
1. Abra a URL e **aguarde o carregamento inicial**. No 1º acesso leva de 20 a 40 s (medido: ~21 s), porque o
   sistema baixa o Python e o modelo para rodar no seu navegador. Nos acessos seguintes o navegador usa o cache.
2. Na aba *Analisar*, digite ou cole um endereço (ex.: `exemplo.com/pagina`) e clique em **Analisar**.
3. Leia o resultado (*potencialmente phishing* ou *provavelmente legítima*), o **nível de confiança** (uma estimativa,
   não uma garantia) e os **fatores** que mais pesaram.
4. A aba *Sobre o projeto* traz objetivo, funcionamento, fontes de dados e limitações.

**Privacidade:** a análise roda **inteiramente no seu navegador** (WebAssembly). O endereço digitado **nunca sai do
navegador**: não é enviado a nenhum servidor, não é gravado e a página analisada não é acessada. Nenhum dado pessoal é solicitado.

## Arquitetura
- **Pipeline offline** (`src/phishdet/data.py`, `train.py`): dados brutos -> `models/model.joblib` + `reports/`.
- **Aplicação** (`app.py`, Streamlit): roda no navegador via [stlite](https://github.com/whitphx/stlite)
  (`@stlite/browser` 1.13.0, Pyodide 314.0.3 / Python 3.14, WebAssembly), hospedada no **GitHub Pages**.
  `web/index.html` carrega o stlite do jsDelivr (versão fixada, com SRI) e monta `app.py`, `src/phishdet/` e o modelo.
  O workflow `.github/workflows/pages.yml` copia esses arquivos para `_site/` e publica. Não há servidor de aplicação.
- O mesmo `app.py` roda localmente com `streamlit run app.py`.

## Estrutura
```
app.py                     interface Streamlit (local e navegador)
web/index.html             página do GitHub Pages (stlite)
src/phishdet/features.py   validação, normalização e extração de características
src/phishdet/data.py       pipeline de dados (limpeza, deduplicação, limite por domínio, balanceamento, divisão por domínio)
src/phishdet/train.py      treino, validação cruzada, comparação, avaliação e relatórios
src/phishdet/classify.py   carregamento do modelo, classificação, probabilidade e explicação
src/phishdet/ui_text.py    todos os textos da interface
tests/                     pytest (unidade, integração, interface); dados SINTÉTICOS só para testar o código
tools/build_report_pdf.py  gera o PDF de entrega a partir dos relatórios reais
tools/web_checks.py        verificações da versão web com Playwright (consistência, CT-U11, CT-U15)
tools/usabilidade_para_json.py  docs/coleta_usabilidade.csv -> reports/usability.json
data/FONTES.md             origem, data, versão, nº de linhas e SHA-256 dos dados brutos
docs/roteiro_usabilidade.md     roteiro do teste com participantes (T1-T5, SUS)
```

## Reprodução (Python 3.12, sem GPU)
As versões de numpy, pandas, scikit-learn, scipy e joblib em `requirements.txt` são **as mesmas do Pyodide 314.0.3**:
o `model.joblib` só abre com a mesma versão do scikit-learn usada no treino.
```bash
python -m venv .venv
source .venv/bin/activate            # Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt
export PYTHONPATH=src                # Windows (PowerShell): $env:PYTHONPATH="src"

# 1) Dados em data/raw/ (não versionados; ver data/FONTES.md para versões e SHA-256):
#    PhishTank: http://data.phishtank.com/data/online-valid.csv -> data/raw/verified_online.csv
#               (o download automatizado foi bloqueado pelo Cloudflare; baixamos pelo navegador)
#    Tranco:    https://tranco-list.eu/top-1m.csv.zip -> data/raw/top-1m.csv (rank,domain; sem cabeçalho)
# 2) Pipeline de dados -> data/processed/ e reports/data_report.json
python -m phishdet.data --phishtank data/raw/verified_online.csv --tranco data/raw/top-1m.csv
# 3) Treino + avaliação -> models/model.joblib e reports/metrics.json
python -m phishdet.train
# 4) Testes -> reports/junit.xml
pytest -q --junitxml=reports/junit.xml
# 5) Aplicação local
streamlit run app.py
# 6) Versão web local (mesma montagem do workflow do Pages)
mkdir -p _site/src/phishdet _site/models && cp web/index.html _site/ && cp app.py _site/ \
  && cp src/phishdet/*.py _site/src/phishdet/ && cp models/model.joblib _site/models/
python -m http.server 8765 --directory _site      # abrir http://localhost:8765/
# 7) Verificações web (opcional): pip install playwright && playwright install chromium firefox
python tools/web_checks.py consistencia --site http://localhost:8765/
# 8) PDF de entrega (usa os relatórios acima)
python tools/build_report_pdf.py --url https://felipevidias.github.io/phishing-detector/ --repo https://github.com/felipevidias/phishing-detector
```

## Publicação
Cada push em `main` roda os testes (`ci.yml`) e publica no GitHub Pages (`pages.yml`; em Settings -> Pages,
*Source: GitHub Actions*). Para atualizar o modelo: retreine, faça commit de `models/model.joblib` e `reports/` e dê push.
Se trocar a versão do `@stlite/browser` em `web/index.html`, confira a versão do Pyodide dela e alinhe o scikit-learn
em `requirements.txt` antes de retreinar.

## Resultados (resumo; detalhes em `reports/metrics.json` e no PDF)
Random Forest escolhida pela validação cruzada (entre 10 configurações de 6 famílias; `reports/cv_comparison.csv`). No teste: recall de phishing 0,576, precisão 0,796, F1 macro 0,708,
acurácia 0,714. **As metas de desempenho (recall >= 0,90, precisão >= 0,85, F1 >= 0,88, acurácia >= 0,90) não foram
atingidas** e estão registradas como limitação. Estabilidade na CV, superação do baseline e generalização temporal foram atingidas.

## Decisões de projeto e limitações
- **Limite de 20 URLs de phishing por domínio registrável** (`--max-per-domain`). Na 1ª execução, sem limite, o teste
  ficou 99,9% composto por um único domínio (`l.ead.me`, encurtador de QR code) e a validação por outro (`q-r.to`):
  o recall de 0,999 no teste não era representativo (CV ~0,53). Essa execução foi descartada, o limite foi definido
  pela inspeção da concentração de domínios (não pelas métricas) e o pipeline foi refeito.
- O modelo usa **características de domínio** (`HOST_FEATURES`). As características de caminho existem e são testadas,
  mas ficam fora do treino porque a Tranco List só tem domínios (atalho "tem caminho = phishing"; CT-M11).
- Esquema (`https`) fora do treino pelo mesmo motivo. URLs sem protocolo são tratadas como `http://`.
- Domínios da Tranco recebem `www.` em 50% dos casos (amostragem com semente) para que "ter subdomínio" não vire atalho.
- Divisão por domínio registrável (heurística própria, inclui `com.br`, `co.uk` etc.) para evitar vazamento.
- **Tentativa de melhoria descartada** (`reports/experimento_modelos.json`): n-gramas de caracteres (TF-IDF), HistGradientBoosting
  e combinações foram comparados na mesma validação cruzada, com o critério declarado antes (recall >= RF + 0,01 e
  precisão >= RF - 0,01). O vencedor da 1ª rodada usava n-gramas do host completo e aprendera a contar subdomínios
  (atalho de coleta: a Tranco não tem subdomínios), marcando `mail.google.com` e `docs.python.org` como phishing. Foi
  descartado. Com os n-gramas só do domínio registrável, nenhum candidato cumpriu o critério e a Random Forest foi mantida.
  A Tranco nunca é usada como allowlist nem como feature (vazaria o rótulo).
- Falsos positivos em domínios legítimos longos ou com hífens (CT-M12), muito curtos ou com subdomínios de serviço:
  `google.com` (0,65), `gov.br` (0,75), `accounts.google.com` (0,90) e `web.whatsapp.com` (0,83) saem como potencialmente
  phishing. No treino, hosts curtos são majoritariamente encurtadores e serviços "link na bio" rotulados como phishing. Golpes em plataformas legítimas, domínios comprometidos e a proporção de
  classes (50/50 no treino vs. realidade) limitam o desempenho.
- **1º carregamento lento** (~20-40 s) na versão web, pelo download do Pyodide e dos pacotes. Requer navegador com
  suporte a WebAssembly e module workers (ex.: Firefox >= 114).
- O modelo final prevê com `n_jobs=1`: em paralelo, a Random Forest gerava probabilidades com variação de ~1e-16 entre
  chamadas, o que quebraria a comparação exata de CT-M14/CT-I16.
- Nenhuma URL é gravada em disco ou log; nenhum dado pessoal é solicitado.
