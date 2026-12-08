# Detector de Phishing em URLs

Aplicação web que estima se um endereço é **potencialmente phishing** ou **provavelmente legítimo**,
usando um modelo de Aprendizado de Máquina (Scikit-learn) treinado **somente com características da
string da URL** (a página de destino nunca é acessada). É uma ferramenta de apoio à decisão, **sem garantia de segurança**.

Time de Engenharia de IA: Arthur Clemente Machado, Felipe Vilhena Dias, Iago Fereguetti Ribeiro.

## Acesso ao sistema
URL pública: **<COLE AQUI A URL DO STREAMLIT COMMUNITY CLOUD>**

Uso: abra a aba *Analisar*, digite ou cole um endereço (ex.: `exemplo.com/pagina`), clique em **Analisar**
e leia o resultado, o nível de confiança e os fatores. A aba *Sobre o projeto* traz objetivo, fontes e limitações.

## Estrutura
```
app.py                  interface Streamlit
src/phishdet/features.py   validação, normalização e extração de características
src/phishdet/data.py       pipeline de dados (limpeza, deduplicação, balanceamento, divisão por domínio)
src/phishdet/train.py      treino, validação cruzada, comparação, avaliação e relatórios
src/phishdet/classify.py   carregamento do modelo, classificação, probabilidade e explicação
src/phishdet/ui_text.py    todos os textos da interface
tests/                  pytest (unidade, integração, interface); dados SINTÉTICOS só para testar o código
tools/build_report_pdf.py  gera o PDF de entrega a partir dos relatórios reais
```

## Reprodução (Python 3.12, sem GPU)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=src      # Windows (PowerShell): $env:PYTHONPATH="src"

# 1) Baixe os dados e coloque em data/raw/ (registre data e versão no relatório):
#    PhishTank:  https://phishtank.org/developer_info.php  -> verified_online.csv (colunas url, submission_time, verified)
#    Tranco:     https://tranco-list.eu/  -> top-1m.csv (rank,domain; sem cabeçalho)
# 2) Pipeline de dados -> data/processed/ e reports/data_report.json
python -m phishdet.data --phishtank data/raw/verified_online.csv --tranco data/raw/top-1m.csv
# 3) Treino + avaliação -> models/model.joblib e reports/metrics.json
python -m phishdet.train
# 4) Testes -> reports/junit.xml
pytest -q --junitxml=reports/junit.xml
# 5) Aplicação local
streamlit run app.py
# 6) PDF de entrega (usa os relatórios acima)
python tools/build_report_pdf.py
```

## Publicação (URL pública)
GitHub Pages só serve páginas estáticas e **não executa Python**. Use o **Streamlit Community Cloud**, que
publica direto do repositório GitHub:
1. Faça `git add models/model.joblib reports/ && git commit && git push` (o modelo treinado precisa estar no repositório).
2. Em https://share.streamlit.io, *Create app* -> repositório -> branch `main` -> arquivo `app.py` -> *Deploy*.
3. Copie a URL gerada (`https://<nome>.streamlit.app`) para este README e para a entrega.
Alternativa equivalente: Hugging Face Spaces (SDK Streamlit).

## Decisões de projeto e limitações (resumo)
- O modelo usa **características de domínio** (`HOST_FEATURES`). As características de caminho existem e são testadas,
  mas ficam fora do treino porque a Tranco List só tem domínios (atalho "tem caminho = phishing"; CT-M11).
  Para usá-las, forneça URLs legítimas com caminhos reais e ajuste `feature_names` em `train()`.
- Esquema (`https`) fora do treino pelo mesmo motivo. URLs sem protocolo são tratadas como `http://`.
- Domínios da Tranco recebem `www.` em 50% dos casos (amostragem com semente) para que "ter subdomínio" não vire atalho.
- Divisão por domínio registrável (heurística própria, inclui `com.br`, `co.uk` etc.) para evitar vazamento.
- Golpes em plataformas legítimas, domínios comprometidos e a proporção de classes (50/50 no treino vs. realidade)
  limitam o desempenho; ver `reports/metrics.json` e o PDF.
- Nenhuma URL é gravada em disco ou log; nenhum dado pessoal é solicitado.
