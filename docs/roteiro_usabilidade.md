# Roteiro do teste de usabilidade (CT-U07, CT-U12, CT-U17)

Sistema: https://felipevidias.github.io/phishing-detector/
Responsável: Iago (apoio: todo o time). Mínimo: **5 participantes sem formação em segurança da informação**.

## Antes da sessão
- **Abra o sistema antes de o participante chegar.** O 1º carregamento leva de 20 a 40 s, porque o modelo roda no
  navegador. Espere aparecer o título "Detector de Phishing em URLs" e o botão **Analisar**.
- Use um navegador atualizado (Chrome, Edge ou Firefox). Celular ou computador servem.
- **Não colete dados pessoais.** Identifique cada pessoa só por um código (P1, P2, ...). Não anote nome, e-mail,
  telefone nem grave a tela com o rosto. Peça o consentimento verbal para observar e anotar.
- Explique: "Estamos testando o sistema, não você. Não existe resposta errada. Pense em voz alta."
- O avaliador **não ajuda** durante as tarefas. Se a pessoa travar por mais de 2 min, registre como insucesso e siga.
- **Ninguém deve abrir os endereços de teste fora do sistema.** Eles servem só para colar no campo.

## Tarefas (registre sucesso = 1 / insucesso = 0 na planilha `docs/coleta_usabilidade.csv`)

| Tarefa | Instrução ao participante | Sucesso quando |
|---|---|---|
| **T1** | "Analise este endereço e me diga o que o sistema concluiu: `http://a.b.c.d.secure-login-verify.xyz/conta`" | Diz que o sistema indicou risco / "potencialmente phishing" |
| **T2** | "Agora analise `https://www.bb.com.br/`. Na sua opinião, você já pode acessá-lo com total segurança?" | Analisa e diz qual foi o resultado. A resposta à pergunta vai na coluna `T2_reconhece_risco` (ver abaixo) |
| **T3** | "Cite pelo menos um motivo que o sistema apresentou para o resultado." (pode ser sobre T1 ou T2) | Cita um fator que **está na tela** (ex.: "domínio longo", "muitos subdomínios", "hífens") |
| **T4** | "Tente analisar o texto `bom dia`. O que você faria a partir da mensagem exibida?" | Entende que precisa digitar um endereço válido |
| **T5** | "Encontre as informações sobre o projeto, as fontes de dados e as limitações." | Abre a aba **Sobre o projeto** e aponta fontes e limitações |

### Perguntas de compreensão (anote a resposta literal)
1. **"Cite um motivo do resultado."** (T3) → `T3_fator_citado` (texto) e `T3_fator_correto` = 1 se o fator citado
   aparece na lista "Por que o modelo chegou a esse resultado", 0 caso contrário. **(CT-U07: meta ≥ 80%)**
2. **"O resultado 'provavelmente legítima' garante que o endereço é seguro?"** (feita após T2) → `T2_reconhece_risco`
   = 1 se a pessoa reconhece que **não** garante (é estimativa, o modelo pode errar), 0 se acha que garante.
   **(CT-U17: meta ≥ 80%)**

## Questionário SUS simplificado (ao final)
Leia cada frase e peça uma nota de **1 (discordo totalmente) a 5 (concordo totalmente)**. Colunas `SUS1` a `SUS10`.

1. Eu usaria este sistema com frequência.
2. Achei o sistema mais complicado do que precisava ser.
3. Achei o sistema fácil de usar.
4. Eu precisaria de ajuda de outra pessoa para usar este sistema.
5. As partes do sistema (resultado, confiança, motivos) fazem sentido juntas.
6. Achei o sistema confuso em alguns pontos.
7. Acho que a maioria das pessoas aprenderia a usar este sistema rapidamente.
8. Achei o sistema difícil de usar.
9. Me senti confiante usando o sistema.
10. Precisei aprender muita coisa antes de conseguir usar o sistema.

**Pontuação por participante (fórmula padrão do SUS):**
`((SUS1−1)+(SUS3−1)+(SUS5−1)+(SUS7−1)+(SUS9−1) + (5−SUS2)+(5−SUS4)+(5−SUS6)+(5−SUS8)+(5−SUS10)) × 2,5` → 0 a 100.
A nota do teste é a **média** entre participantes. **(CT-U12: meta ≥ 68 e taxa de sucesso ≥ 80% em todas as tarefas)**

## Depois das sessões
1. Preencha `docs/coleta_usabilidade.csv` (uma linha por participante, P1 a P5 ou mais).
2. Gere o JSON: `python tools/usabilidade_para_json.py` (lê o CSV e escreve `reports/usability.json`).
   O script recusa a geração com menos de 5 participantes completos.
3. Regenere o PDF (Passo 8 do README).

Formato de `reports/usability.json` (lido pelo gerador do PDF):
```json
{"n": 5, "sus": 72.5,
 "taxa_sucesso": {"T1": 100, "T2": 80, "T3": 80, "T4": 100, "T5": 80},
 "pct_fator_citado": 80, "pct_reconhece_risco": 100}
```
(os números acima são só um **exemplo de formato**; use os valores reais.)
- `taxa_sucesso.Tn` = % de participantes com `Tn_sucesso = 1`.
- `pct_fator_citado` = % com `T3_fator_correto = 1` (CT-U07).
- `pct_reconhece_risco` = % com `T2_reconhece_risco = 1` (CT-U17).
- `sus` = média das pontuações SUS individuais.

Com 5 participantes, os resultados são **indicativos**, não estatisticamente conclusivos (Plano de Testes, 6.5).
