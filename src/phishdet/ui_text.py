"""Todos os textos exibidos ao usuário (revisão de linguagem: RNF07, RNF18)."""
TITLE = "Detector de Phishing em URLs"
SUBTITLE = "Cole um endereço e veja uma estimativa de risco antes de acessá-lo."
ML_WARNING = ("Esta análise é feita por um modelo de Aprendizado de Máquina, que pode errar. "
              "Use o resultado como apoio à sua decisão, não como garantia de segurança.")
INPUT_LABEL = "Endereço (URL) a analisar"
INPUT_PLACEHOLDER = "exemplo.com/pagina"
BUTTON = "Analisar"
PHISHING_TITLE = "⚠️ Potencialmente phishing"
PHISHING_BODY = ("Recomendamos cautela: não informe senhas ou dados pessoais e evite acessar "
                 "este endereço sem confirmar sua origem por outro canal.")
LEGIT_TITLE = "✅ Provavelmente legítima"
LEGIT_BODY = ("O modelo não encontrou sinais fortes de risco. Isso é apenas uma estimativa e "
              "não garante que o endereço seja seguro: continue atento ao remetente e ao conteúdo da página.")
CONFIDENCE = "Nível de confiança do modelo (estimativa, não garantia): {pct:.0f}%"
FACTORS_TITLE = "Por que o modelo chegou a esse resultado"
MODEL_UNAVAILABLE = ("O serviço de análise está temporariamente indisponível. "
                     "Tente novamente mais tarde.")
UNEXPECTED_ERROR = "Não foi possível analisar este endereço. Verifique o texto digitado e tente novamente."
TAB_ANALYZE = "Analisar"
TAB_ABOUT = "Sobre o projeto"
ABOUT_MD = """
### Objetivo
Ajudar pessoas a identificar endereços potencialmente maliciosos **antes** de acessá-los.
É uma ferramenta de **apoio à decisão**; não substitui o seu julgamento nem outras medidas de proteção.

### Como funciona
Um modelo de Aprendizado de Máquina (Scikit-learn) analisa **apenas o texto do endereço**
(tamanho, subdomínios, hífens, dígitos, uso de IP, entre outros). O sistema **não acessa a página**
indicada, **não armazena** os endereços informados e **não solicita dados pessoais**.

### Fontes de dados
- Phishing: URLs verificadas do [PhishTank](https://phishtank.org/).
- Legítimas: domínios da [Tranco List](https://tranco-list.eu/).

### Limitações conhecidas
- O resultado é uma estimativa e o modelo pode errar, tanto classificando um golpe como legítimo quanto o contrário.
- Golpes hospedados em plataformas conhecidas, ou em domínios legítimos comprometidos, podem não ser detectados.
- Os dados de treino têm proporção de classes diferente da realidade e os golpes mudam rapidamente.
- Endereços legítimos incomuns (muito longos, com muitos hífens ou encurtadores) podem ser sinalizados por engano.
"""
