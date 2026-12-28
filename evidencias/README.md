# Evidências · Evidence

| Arquivo / File | O que prova / What it proves | O que não prova / What it does not |
|---|---|---|
| [`testes-2026-12-27.txt`](testes-2026-12-27.txt) | Os 284 testes da bateria completa, um a um, com data e commit / The 284 tests of the full battery, one by one | É registro do autor: o código é fechado / It is the author's record: the code is closed |
| [`cvss-5184-vetores.md`](cvss-5184-vetores.md) | O cálculo do CVSS é igual ao da biblioteca de referência em todos os vetores base / The CVSS score equals the reference library on every base vector | Nada sobre o resto do cruzamento / Nothing about the rest of the crossing |
| [`SHA256SUMS`](SHA256SUMS) | O relatório e as imagens dele são estes, byte a byte / The report and its pictures are these, byte by byte | Não autentica a origem nem a data / It does not authenticate source or date |

Os testes dos [trechos](../trechos/) rodam em público na aba Actions, em Python 3.9 e 3.13. O resultado é aberto; o log pede uma conta do GitHub. / *The tests of the [excerpts](../trechos/) run in public under Actions. The result is open; the log asks for a GitHub account.*

Os testes com `esxi`, `windows` ou `hardeningkitty` no nome usam hosts, VMs e clientes simulados. Eles provam o comportamento do código, não uma execução num Windows ou ESXi real. / *Tests with `esxi`, `windows` or `hardeningkitty` in their names use simulated hosts, VMs and clients. They prove how the code behaves, not a run on real Windows or ESXi.*

## O relatório de laboratório

O [relatório](../relatorio/daedalus-relatorio-de-laboratorio.html) foi gerado pelo próprio DAEDALUS (commit `6385c20`) em 27/12/2026, a partir de um Proxmox simulado, com dados fictícios. Depois disso, só quatro coisas mudaram, e nenhuma toca em achado, número ou linha:

1. a faixa "Laboratório, dados fictícios" no topo;
2. no rodapé da impressão, o aviso padrão de uso restrito virou "Laboratório · dados fictícios";
3. na capa da impressão, o aviso padrão de guarda do documento virou "Demonstração com dados fictícios de laboratório.";
4. o estilo da faixa e um ajuste para telas pequenas: nomes nas abas e tabelas com rolagem.

SHA-256 do arquivo como saiu da ferramenta: `4c72c14c0551c49125755d09e497ebc5659654ac4a79fdbe986a4b9c9babdd3f`.

As imagens da [Cobertura](../img/relatorio-cobertura.png) e dos [sinais de invasão](../img/relatorio-sinais.png) foram feitas desse arquivo. A imagem da [visão geral](../img/relatorio-visao-geral.png) é da rodada de 21/12/2026, com dois retoques feitos depois: o selo "Laboratório · dados fictícios" no cabeçalho e "Lynis emitiu 1 aviso", que saía como "1 avisos" e a versão atual já escreve certo. Os totais das duas rodadas são iguais: 54 achados (10 altos, 31 médios, 2 baixos e 11 informativos), 6 de 10 VMs lidas por dentro e 13 etapas sem dado. Uma linha mudou: "2 convidados sem backup nos últimos 8 dias" virou 3, porque as datas do laboratório são fixas e o relógio andou. Com o relógio voltado para 21/12, a ferramenta repete os mesmos 54 achados e o texto da imagem.

## The lab report, in English

DAEDALUS itself generated the [report](../relatorio/daedalus-relatorio-de-laboratorio.html) (commit `6385c20`) on 27 December 2026, from a simulated Proxmox host with fictitious data. Four things changed afterwards, none of them a finding, a number or a row: a "lab, fictitious data" banner; the two standard restricted-use notices of the printed version; and small-screen styling. The pictures of the [Coverage](../img/relatorio-cobertura.png) and [intrusion signs](../img/relatorio-sinais.png) tabs come from this file. The [overview picture](../img/relatorio-visao-geral.png) is from the run of 21 December, with the same totals and two touch-ups made later: the "Laboratório · dados fictícios" (lab, fictitious data) label in the header, and a plural slip in the Lynis line, which the current version already writes correctly. One line differs, from 2 to 3 guests without a recent backup, because the lab dates are fixed and the clock moved. With the clock set back, the tool repeats the text of that picture.
