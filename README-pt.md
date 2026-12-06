# vuln-report-checker

Um validador e avaliador defensivo de relatórios de divulgação de
vulnerabilidades — para defensores e para quem está começando em
bug bounty. Ele transforma uma lista solta de ideias de
vulnerabilidade em um **portão de qualidade verificável**: um relatório
só passa quando está completo, reproduzível e prova que foi autorizado
e está dentro do escopo.

> **Crédito / inspiração:** Inspirado no
> [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
> de elementalsouls / Sachin Sharma — um pacote de skills para o Claude
> Code voltado a bug hunting e red team externo, com 85 skills e 681
> padrões de relatórios divulgados em 24 classes principais de
> vulnerabilidade. Ideia original de Sachin Sharma. Esta é uma
> **reimplementação independente e defensiva** de Marcelo Sampaio —
> nenhum código ou texto de relatório foi copiado do Claude-BugHunter.

## O que ele faz

- **Valida a completude** — título, classe da vulnerabilidade, ativo
  afetado, passos para reproduzir, impacto, evidências, remediação e
  escopo são todos obrigatórios.
- **Falha fechada na autorização** — um relatório sem prova verificável
  de autorização (nome do programa + URL da política / ticket / ID /
  data) é rejeitado. Frases como "sem permissão" são falhas graves.
- **Verifica o escopo contra uma allowlist** — só alvos autorizados são
  aceitos. Qualquer coisa fora da allowlist é sinalizada e **nunca é
  testada**. Esta ferramenta não tem código de rede: ela só lê o
  arquivo do relatório.
- **Dá nota de 0 a 100** com feedback por seção, para quem está
  começando aprender exatamente o que melhorar — em vez de só receber
  uma lista de padrões.
- **Gera um template Markdown limpo** para o relatório de divulgação.
- **24 classes de vulnerabilidade embutidas** (XSS, SQLi, SSRF, IDOR,
  …), cada uma com referência CWE.

## O que ele NÃO faz

Nada de scan, exploração, payloads ou requisições a qualquer alvo.
Para testar alguma coisa, faça isso só dentro de um programa de bug
bounty / VDP autorizado, em ativos dentro do escopo, pelo canal
oficial do programa.

## Instalação

Python 3.10+, sem dependências (só stdlib).

```bash
git clone https://github.com/Sampaio12/vuln-report-checker.git
cd vuln-report-checker
python -m unittest discover -s tests -v
```

## Uso

```bash
# Validar um relatório (saída 0 = válido, 1 = inválido, 2 = erro)
python -m report_checker validate examples/good_report.json --allowlist examples/allowlist.txt

# Dar nota de 0 a 100 com feedback por seção
python -m report_checker score examples/good_report.json --allowlist examples/allowlist.txt

# Imprimir um template Markdown em branco (ou gravar com -o report.md)
python -m report_checker template

# Listar as 24 classes de vulnerabilidade
python -m report_checker classes

# Rodar a demonstração (relatório bom vs. ruim)
python -m report_checker demo
```

`--json` imprime a saída em JSON para `validate` e `score`.

## Formato do relatório

Um relatório é um objeto JSON (veja `examples/good_report.json`,
que passa, e `examples/bad_report.json`, que falha de propósito).
Os campos são: `title`, `vulnerability_class`, `affected_asset`,
`steps_to_reproduce`, `impact`, `evidence`, `remediation` e `scope`.

## Allowlist

Um alvo por linha, `#` para comentários (veja
`examples/allowlist.txt`). Adicione um alvo **somente** com
autorização por escrito. Sem allowlist, o escopo não pode ser
confirmado e um aviso é emitido.

## Pontuação

| Seção | Peso |
|---|---|
| Passos para reproduzir | 25 |
| Impacto | 20 |
| Evidências | 15 |
| Ativo afetado | 10 |
| Remediação | 10 |
| Escopo / autorização | 10 |
| Título | 5 |
| Classe da vulnerabilidade | 5 |

Notas: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40. Um relatório que falha
na validação é **limitado a 49 pontos**, então nunca parece "bom".

## O que foi melhorado em relação ao conceito original

- **De padrões para portão de qualidade:** 681 padrões soltos viram
  um validador — o relatório passa ou não passa.
- **Autorização em primeiro lugar:** escopo/autorização é um requisito
  rígido, que falha fechado, e não um detalhe.
- **Allowlist de escopo:** alvos fora do escopo são sinalizados, nunca
  testados (e esta ferramenta nem consegue testar nada — é offline por
  design).
- **Feedback concreto:** nota de 0 a 100 com orientação por seção para
  quem está começando, em vez de só exemplos para imitar.
- **Só stdlib, offline:** sem dependências, sem rede, sem segredos.

## Contribuição / Segurança

Veja [CONTRIBUTING.md](CONTRIBUTING.md) e [SECURITY.md](SECURITY.md).

## Licença

MIT — veja [LICENSE](LICENSE). O Claude-BugHunter original também é
licenciado em MIT.
