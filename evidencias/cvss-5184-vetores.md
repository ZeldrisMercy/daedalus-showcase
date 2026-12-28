# CVSS 3.x em 5.184 vetores · CVSS 3.x on 5,184 vectors

**Resultado em 27/12/2026: 5.184 comparados, 0 diferenças.** / *Result on 27 December 2026: 5,184 compared, 0 differences.*

O vetor base do CVSS 3.x tem oito métricas. Multiplicando os valores possíveis, são 2.592 combinações na versão 3.0 e 2.592 na 3.1. A nota de [`trechos/cvss.py`](../trechos/cvss.py), que é o mesmo arquivo da ferramenta, foi comparada em todas elas com a da biblioteca [cvss 3.6](https://github.com/RedHatProductSecurity/cvss), da Red Hat Product Security.

*A CVSS 3.x base vector has eight metrics, which gives 2,592 combinations in version 3.0 and 2,592 in 3.1. The score from [`trechos/cvss.py`](../trechos/cvss.py), the same file the tool uses, was compared on all of them with Red Hat Product Security's [cvss 3.6](https://github.com/RedHatProductSecurity/cvss).*

O ensaio foi este, em Python 3.13 / *The check was this one, on Python 3.13*:

```python
import importlib.util, itertools
from cvss import CVSS3                                   # pip install cvss==3.6

spec = importlib.util.spec_from_file_location("proprio", "trechos/cvss.py")
proprio = importlib.util.module_from_spec(spec); spec.loader.exec_module(proprio)

total = diferentes = 0
for v in itertools.product(("3.0", "3.1"), "NALP", "LH", "NLH", "NR", "UC", "HLN", "HLN", "HLN"):
    vetor = "CVSS:%s/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s" % v
    total += 1
    diferentes += proprio.base_score(vetor) != float(CVSS3(vetor).base_score)
print(total, "comparados,", diferentes, "diferenças")    # 5184 comparados, 0 diferenças
```
