# vuln-report-checker

> **Um bom relatório de divulgação é completo, reproduzível, autorizado — e comprovável.**
> Um validador e avaliador defensivo de relatórios de divulgação de vulnerabilidades. Ele transforma uma lista solta de ideias de vulnerabilidade num **portão de qualidade verificável**: um relatório só passa quando está completo, reproduzível e prova que foi autorizado e está dentro do escopo.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-29%2F29%20passando-brightgreen.svg)](#testes)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#instalação)
[![Dependencies](https://img.shields.io/badge/dependências-só%20stdlib-brightgreen.svg)](#instalação)

## Por que importa

A maioria dos relatórios de divulgação rejeitados não erra sobre o bug — erra por estar incompleto, irreproduzível ou sem prova de autorização. Esta ferramenta dá a defensores e a quem está começando em bug bounty um padrão concreto a cumprir *antes* de enviar: validar a completude, provar escopo e autorização e receber uma nota de 0 a 100 com feedback por seção sobre exatamente o que melhorar. Um relatório bom é triado mais rápido; um ruim é corrigido antes de desperdiçar o tempo de quem revisa.

> **Inspirado no [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), de [elementalsouls](https://github.com/elementalsouls) / Sachin Sharma** — um pacote de skills para o Claude Code voltado a bug hunting e red team externo, com 85 skills e 681 padrões de relatórios divulgados em 24 classes principais de vulnerabilidade. Ideia original de Sachin Sharma. Esta é uma **reimplementação independente e defensiva de Marcelo Sampaio** — nenhum código ou texto de relatório foi copiado do Claude-BugHunter.

## O que ele faz

- **Valida a completude** — título, classe da vulnerabilidade, ativo afetado, passos para reproduzir, impacto, evidências, remediação e escopo são todos obrigatórios.
- **Falha fechada na autorização** — um relatório sem prova verificável de autorização (nome do programa + URL da política / ticket / ID / data) é rejeitado. Frases como "sem permissão" são falhas graves.
- **Verifica o escopo contra uma allowlist** — só alvos autorizados são aceitos. Qualquer coisa fora da allowlist é sinalizada e **nunca é testada**. Esta ferramenta não tem código de rede: ela só lê o arquivo do relatório.
- **Dá nota de 0 a 100** com feedback por seção, para quem está começando aprender exatamente o que melhorar — em vez de só receber uma lista de padrões para imitar.
- **Gera um template Markdown limpo** para o relatório de divulgação.
- **24 classes de vulnerabilidade embutidas** (XSS, SQLi, SSRF, IDOR, …), cada uma com referência CWE.

## O que ele NÃO faz

Nada de scan, exploração, payloads ou requisições a qualquer alvo.
Para testar alguma coisa, faça isso só dentro de um programa de bug
bounty / VDP autorizado, em ativos dentro do escopo, pelo canal
oficial do programa.

## Melhorias de segurança em relação ao conceito original

- **De padrões para portão de qualidade** — 681 padrões soltos viram um validador: o relatório passa ou não passa.
- **Autorização em primeiro lugar** — escopo/autorização é um requisito rígido, que falha fechado, e não um detalhe.
- **Allowlist de escopo** — alvos fora do escopo são sinalizados, nunca testados (e esta ferramenta nem consegue testar nada — é offline por design).
- **Feedback concreto** — nota de 0 a 100 com orientação por seção para quem está começando, em vez de só exemplos para imitar.
- **Teto de nota com falha fechada** — um relatório que falha na validação é **limitado a 49 pontos**, então nunca parece "bom".
- **Só stdlib, offline** — sem dependências, sem rede, sem segredos.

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

**Resultado da demonstração:** o relatório bom de exemplo tira **100/100 (A)**; o relatório ruim de exemplo tira **41/100 (D)**.

## Formato do relatório

Um relatório é um objeto JSON:

```json
{
  "title": "Stored XSS in the comment field of https://example.com/blog",
  "vulnerability_class": "xss",
  "affected_asset": "https://example.com/blog",
  "steps_to_reproduce": ["1. ...", "2. ...", "3. ..."],
  "impact": "Any visitor who views a poisoned comment ...",
  "evidence": ["Screenshot: ...", "HTTP excerpt: ..."],
  "remediation": "Encode all user-supplied output ...",
  "scope": "Bug bounty program 'Example VDP' at https://example.com/security — authorized testing on *.example.com, program ID VDP-2026-014, tested 2026-12-05."
}
```

Veja `examples/good_report.json` (passa) e
`examples/bad_report.json` (falha de propósito).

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

## Testes

```bash
python -m unittest discover -s tests -v
```

**29/29 testes passando.** Todos os testes rodam offline — a ferramenta não tem código de rede.

## Estrutura do projeto

```text
report_checker/   cli.py, validator.py, scoring.py, classes.py, template.py
examples/         good_report.json, bad_report.json, allowlist.txt, demo.py
tests/            test_report_checker.py
```

## Contribuição / Segurança

Veja [CONTRIBUTING.md](CONTRIBUTING.md) e [SECURITY.md](SECURITY.md).

## Créditos

- **Ideia original:** [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), de Sachin Sharma / elementalsouls (MIT)
- **Reimplementação defensiva:** [Marcelo Sampaio](https://github.com/Sampaio12)

## Licença

MIT — veja [LICENSE](LICENSE). O Claude-BugHunter original também é licenciado em MIT.

## Autor

**Marcelo Sampaio** ([@Sampaio12](https://github.com/Sampaio12)) — 3º Sargento do Exército Brasileiro · TI / Cybersecurity · Hacker ético, Python, Linux.
