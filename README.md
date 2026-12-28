<p align="center"><img src="img/capa.svg" width="100%" alt="DAEDALUS. Ante casum. O relatório que diz o que não conseguiu ver"></p>

**Ferramenta em Python que verifica hosts Proxmox VE e VMware ESXi por SSH, em modo somente leitura, e mostra também o que não conseguiu ver.**

| 54 | 6 de 10 | 13 |
|:---:|:---:|:---:|
| achados no laboratório | máquinas lidas por dentro | etapas sem dado, com o motivo |

[![Visão geral do relatório de laboratório: 54 achados, 6 de 10 VMs lidas por dentro e 13 etapas sem dado](img/relatorio-visao-geral.png)](#abrir-o-relatório)

> [!IMPORTANT]
> **Projeto pessoal, em desenvolvimento.** São ensaios de laboratório, com dados fictícios, sem homologação em produção. O código principal é fechado: este repositório é uma vitrine, com todos os direitos reservados.

[Abrir o relatório](#abrir-o-relatório) · [Evidências](evidencias/) · [Código](trechos/) · [Limites](#limites) · [**English**](#in-english)

## O problema

Num virtualizador moram o controlador de domínio, o ERP, o site e, às vezes, até o backup. Se o host cai, todos caem. Quem avalia esse risco precisa juntar versão, CVE, configuração, contas, backup e sinais estranhos, sem parar nem mudar nada em produção.

E sobra a dúvida mais perigosa: o que não apareceu no relatório está certo, ou só não foi olhado?

## Ausência de evidência não é segurança

No laboratório há dez máquinas. O DAEDALUS leu seis por dentro. As outras quatro não somem nem viram "aprovado": uma não respondeu, duas estavam desligadas e uma usa Alpine, que ainda não tem leitor de pacotes. Cada lacuna vira uma linha na aba Cobertura:

![Aba Cobertura do relatório de laboratório: as 13 etapas sem dado, cada uma com o motivo](img/relatorio-cobertura.png)

O melhor exemplo é a VM 100, um Windows Server 2012 R2 com a última atualização em fevereiro de 2023. O relatório não lista nenhuma CVE do Windows para ela. Não porque esteja em dia, mas porque os documentos da Microsoft não foram carregados na rodada. A Cobertura diz isso. Sem essa linha, o silêncio pareceria boa notícia.

## Como funciona

Um comando só, na estação do analista. Cada etapa é uma parte do Olho de Hórus:

![Arquitetura em seis etapas. Na estação: entrar por SSH, cruzar offline e relatar. No host: ler, olhar por dentro e limpar. O que faltou ver vai para a Cobertura](img/arquitetura.svg)

Numa leitura proposta em 1911, cada parte do olho vale uma fração, de 1/2 a 1/64, e a soma dá 63/64. A egiptologia já contestou essa leitura, mas a conta serve a uma ferramenta de segurança: nenhuma verificação vê tudo, e o pedaço que falta precisa ter nome.

O que ele faz diferente:

- **Lista fechada de comandos.** Cada comando é uma sequência fixa de argumentos, sem shell. Um campo fora do padrão é recusado antes de rodar.
- **Hash antes de rodar.** O programa vai num arquivo único e só executa se o SHA-256 recebido for o mesmo da estação.
- **Limpeza com prova.** A pasta temporária é apagada e conferida. O que ficar vira achado de severidade alta.
- **Cruzamento offline.** As bases de vulnerabilidade ficam só na estação, cada uma com a data no relatório.
- **Só biblioteca padrão do Python.** Nada é instalado no host.

## Abrir o relatório

O relatório de laboratório é [um arquivo HTML só](relatorio/daedalus-relatorio-de-laboratorio.html), que abre sem internet. O GitHub mostra o código dele, então é preciso baixar:

1. Abra o [arquivo](relatorio/daedalus-relatorio-de-laboratorio.html) e clique em **Download raw file**, o ícone de seta para baixo.
2. Abra o arquivo baixado no navegador.

O que procurar nele:

- **Sinais de invasão:** oito pistas, todas plantadas no laboratório. Nenhuma prova uma invasão: cada uma pede a conferência de uma pessoa.
- **Um programa chamado `<script>alert(1)</script>`:** foi plantado na VM 106. O relatório mostra o nome e não executa nada, porque todo dado do host é tratado como hostil.
- **A aba de rede do navegador:** o relatório não busca nada fora dele. A política de segurança da página bloqueia.

![Aba Sinais de invasão do relatório de laboratório: oito pistas plantadas, com evidência, o que avaliar e a fonte](img/relatorio-sinais.png)

## O que dá para conferir

[![testes dos trechos](https://github.com/ZeldrisMercy/daedalus-showcase/actions/workflows/testes.yml/badge.svg)](https://github.com/ZeldrisMercy/daedalus-showcase/actions/workflows/testes.yml)

| Evidência | Quem está de fora consegue checar? |
|---|---|
| [14 testes dos trechos](trechos/test_trechos.py), em Python 3.9 e 3.13 | Sim. Rodam em público na aba Actions |
| [CVSS igual ao da biblioteca de referência em 5.184 vetores](evidencias/cvss-5184-vetores.md) | Sim. O método está descrito, e o código do cálculo está aqui inteiro |
| [Relatório gerado pela própria ferramenta](evidencias/README.md), com o hash | Em parte. Dá para abrir, conferir o hash e ver as mudanças de rótulo |
| [284 testes da bateria completa](evidencias/testes-2026-12-27.txt), em 27/12/2026 | Não. É registro do autor, porque o código é fechado |

São quatro trechos do código, 184 linhas de 8.385:

| Arquivo | O que mostra |
|---|---|
| [`comandos.py`](trechos/comandos.py) | Comando fora da lista não roda, e toda falha vira um motivo |
| [`destino.py`](trechos/destino.py) | Nada digitado vira opção do ssh, e chave de host desconhecida interrompe a coleta |
| [`cvss.py`](trechos/cvss.py) | A nota é calculada a partir do vetor; vetor quebrado fica sem nota, nunca com zero |
| [`lacuna.py`](trechos/lacuna.py) | Resposta cortada vira lacuna, não aprovação |

## O que foi ensaiado, e como

| Ensaio | Parte real | Parte simulada |
|---|---|---|
| Ida e volta por SSH | Cliente e servidor OpenSSH, em contêiner | Respostas do Proxmox |
| Pacotes das VMs Linux | `dpkg-query` e `rpm -qa` em cinco distribuições, em contêiner | Agente QEMU |
| Leitura dentro das VMs do ESXi | Simulador oficial da VMware, com Debian 12 e Rocky 9 em contêiner | O próprio ESXi |
| Cruzamento de CVE | Bases do OSV, da Microsoft, do CVE Program e do KEV | Versões e builds dos hosts |
| VMs Windows | Scripts no PowerShell 7, em Linux | Registro, KBs e agente |

## Limites

- **Sem homologação em produção.** O que esta vitrine mostra são ensaios de laboratório: respostas gravadas de um Proxmox simulado, contêineres reais e o simulador oficial da VMware.
- **VMs Windows, só com respostas simuladas.** O HardeningKitty, ferramenta de terceiros, é citado como integração opcional, não como teste feito: os scripts em volta foram ensaiados no PowerShell 7 em Linux, e a auditoria dele, que exige Windows, não faz parte dos ensaios documentados.
- **Não comprova invasão.** Os sinais são pistas, e a taxa de acerto nunca foi medida.
- **As contagens de CVE são de amostra.** O relatório de laboratório usa 20 registros do OSV e 16 do CVE Program. Elas mostram o cruzamento funcionando, não o risco de um host.
- **"Somente leitura" tem três exceções, e o relatório as registra.** Um arquivo temporário no host; o HardeningKitty dentro da VM Windows, só se for pedido; e, no ESXi, uma conta temporária quando a leitura principal falha. Todas são apagadas e conferidas, e o que ficar aparece no relatório.
- **Fora do escopo:** vCenter, e a leitura por dentro de VM sem agente QEMU ou VMware Tools.

## Direitos

© 2026 [Ícaro de Souza Mariano](https://github.com/ZeldrisMercy). **Todos os direitos reservados.** Ver este repositório no GitHub não dá direito de usar, copiar, modificar, distribuir ou executar o conteúdo. [Termos completos](LICENSE) · [Créditos e licenças de terceiros](CREDITOS.md).

---

# In English

**A Python tool that checks Proxmox VE and VMware ESXi hosts over SSH, read-only, and also shows what it could not see.** In the lab: 54 findings, 6 of 10 machines read from the inside and 13 steps without data, each with its reason.

> [!IMPORTANT]
> **Personal project, in development.** These are lab tests, with fictitious data and no production validation. The main code is closed: this repository is a showcase, all rights reserved.

## The problem

One hypervisor holds the domain controller, the ERP, the website and sometimes even the backup. When the host falls, they all fall. Whoever assesses that risk has to bring together versions, CVEs, configuration, accounts, backups and odd signs, without stopping or changing anything in production.

And the most dangerous doubt remains: is what did not show up in the report fine, or was it never looked at?

## Absence of evidence is not security

The lab has ten machines. DAEDALUS read six from the inside. The other four neither vanish nor turn into "passed": one did not answer, two were off and one runs Alpine, which has no package reader yet. Every gap becomes a row in the [Coverage tab](img/relatorio-cobertura.png):

| Steps without data | Why |
|---:|---|
| 4 | The machine did not answer or was off |
| 3 | Reading would carry risk: listing firewall rules could load kernel modules |
| 2 | A package reader or the program's version was missing |
| 4 | The database was not loaded in this run |

The best example is VM 100, a Windows Server 2012 R2 last updated in February 2023. The report lists no Windows CVE for it. Not because it is up to date, but because the Microsoft documents were not loaded in that run. The Coverage tab says so. Without that line, silence would look like good news.

## How it works

A single command on the analyst's workstation. Each step is one part of the Eye of Horus:

![Architecture in six steps. On the workstation: enter over SSH, match offline and report. On the host: read, look inside and clean up. What was not seen goes to Coverage](img/arquitetura-en.svg)

In a reading proposed in 1911, each part of the eye is worth a fraction, from 1/2 to 1/64, and they add up to 63/64. Egyptologists have since disputed it, but the sum suits a security tool: no check sees everything, and the missing piece needs a name.

It uses only the Python standard library and installs nothing on the host.

## Open the report

The lab report is [a single HTML file](relatorio/daedalus-relatorio-de-laboratorio.html), in Portuguese, that opens offline. GitHub shows its source, so open the file, click **Download raw file** and open the download in your browser. Look for the eight planted signs of intrusion, and for a program called `<script>alert(1)</script>` that is shown and never runs.

## What you can verify

| Evidence | Can an outsider check it? |
|---|---|
| [14 tests of the excerpts](trechos/test_trechos.py), on Python 3.9 and 3.13 | Yes. They run in public under Actions |
| [CVSS equal to a reference library on 5,184 vectors](evidencias/cvss-5184-vetores.md) | Yes. The method is described, and the scoring code is here in full |
| [Report produced by the tool itself](evidencias/README.md), with its hash | In part. You can open it, check the hash and see which labels changed |
| [284 tests of the full battery](evidencias/testes-2026-12-27.txt), on 27 December 2026 | No. It is the author's record, because the code is closed |

The four [excerpts](trechos/) are 184 lines out of 8,385: the command allowlist, the SSH destination, the CVSS score and the cut answer that becomes a gap.

## Limits

- **Not validated in production.** What this showcase presents are lab tests: recorded answers from a simulated Proxmox host, real containers and VMware's official simulator.
- **Windows VMs, with simulated answers only.** HardeningKitty, a third-party tool, is mentioned as an optional integration, not as a completed test: the scripts around it were rehearsed on PowerShell 7 on Linux, and its audit, which requires Windows, is not part of the documented tests.
- **It does not prove an intrusion.** The signs are leads for a person to check, and the hit rate has never been measured.
- **The CVE counts come from samples.** The lab report uses 20 OSV records and 16 from the CVE Program. They show the matching at work, not the risk of a host.
- **"Read-only" has three exceptions, and the report records them.** A temporary file on the host; HardeningKitty inside the Windows VM, only if asked for; and, on ESXi, a temporary account when the main path fails. All are removed and checked, and anything left shows up in the report.
- **Out of scope:** vCenter, and reading inside a VM without the QEMU agent or VMware Tools.

## Rights

© 2026 [Ícaro de Souza Mariano](https://github.com/ZeldrisMercy). **All rights reserved.** Seeing this repository on GitHub grants no right to use, copy, modify, distribute or run its content. [Full terms](LICENSE) · [Credits and third-party licences](CREDITOS.md).

<p align="center"><i>Respice solem</i> · Observe o Sol · Look to the Sun</p>
