# DAEDALUS · Copyright (c) 2026 Ícaro de Souza Mariano. Todos os direitos reservados / All rights reserved.
"""Tests of the four excerpts. Adapted from the private battery; the last CVSS test is new.

They run in public on GitHub Actions, with the standard library only: python -m unittest discover -s trechos -v
"""
import itertools
import unittest

import comandos
import cvss
import destino
import lacuna

WRITE_WORDS = {"set", "create", "delete", "remove", "start", "stop", "restart", "reboot", "shutdown",
               "suspend", "update", "upgrade", "install", "exec", "file-write", "fsfreeze-freeze",
               "power.on", "power.off", "destroy", "migrate", "rollback", "snapshot", "-f", "--force"}


class Comandos(unittest.TestCase):
    def test_no_write_verbs(self):
        for name, table in comandos.PLATFORMS.items():
            for key, argv in table.items():
                words = {w for part in argv for w in part.replace("/", " ").replace(".", " ").split()}
                self.assertFalse(words & WRITE_WORDS, (name, key, argv))

    def test_fields_reject_injection(self):
        runner = comandos.Runner("pve")
        for values in (dict(node="pve01", vmid="100;rm", agent="get-osinfo"),
                       dict(node="pve01", vmid="100", agent="exec"),
                       dict(node="pve01", vmid="100", agent="file-write"),
                       dict(node="../x", vmid="100", agent="info"),
                       dict(node="pve01 --x", vmid="100", agent="info")):
            result = runner.run("agente", **values)
            self.assertFalse(result["ok"])
            self.assertIn("recusado", result["motivo"])
        esx = comandos.Runner("esxi")
        self.assertIn("recusado", esx.run("avancado", opt="/x; reboot")["motivo"])
        self.assertIn("recusado", esx.run("inexistente")["motivo"])

    def test_failures_become_reasons(self):
        runner = comandos.Runner("pve", timeout=1)
        runner.allow = {"ausente": ("comando-que-nao-existe-daedalus",), "lento": ("sleep", "5"),
                        "falha": ("sh", "-c", "echo erro >&2; exit 3"), "env": ("sh", "-c", "echo $PATH")}
        self.assertEqual(runner.run("ausente")["motivo"], "comando inexistente neste host")
        self.assertIn("sem resposta", runner.run("lento")["motivo"])
        self.assertEqual(runner.run("falha")["motivo"], "código 3: erro")
        self.assertEqual(runner.run("env")["saida"].strip(), comandos.SAFE_PATH)
        self.assertEqual([entry["ok"] for entry in runner.log], [False, False, False, True])

    def test_total_time_budget(self):
        self.assertEqual(comandos.Runner("pve", budget=-1).run("versao")["motivo"], "tempo total da coleta esgotado")


class Destino(unittest.TestCase):
    def test_ip_dns_alias_and_port(self):
        cases = {
            "root@192.0.2.5": ("root@192.0.2.5", None),
            "root@pve01.lab.example:2222": ("root@pve01.lab.example", 2222),
            "esxi-lab": ("esxi-lab", None),
            "root@[fe80::1]:22": ("root@fe80::1", 22),
            "[2001:db8::5]": ("2001:db8::5", None),
        }
        for dest, expected in cases.items():
            self.assertEqual(destino.destination(dest), expected, dest)

    def test_port_in_destination_wins_over_option(self):
        self.assertEqual(destino.destination("root@h:2222", 2200), ("root@h", 2222))
        self.assertEqual(destino.destination("root@h", 2200), ("root@h", 2200))

    def test_option_injection_and_odd_destinations_refused(self):
        for bad in ("-oProxyCommand=x", "root@-oProxyCommand=x", "root@h;rm -rf /", "root@h:99999", "a@b@c",
                    "root@h:0", "", "root@h space"):
            with self.assertRaises(ValueError, msg=bad):
                destino.destination(bad)

    def test_unknown_host_key_stops_and_options_end(self):
        argv = destino.transport("root@pve01.lab.example:2222", "true")
        self.assertEqual(argv, ["ssh", "-T", "-o", "LogLevel=ERROR", "-o", "StrictHostKeyChecking=yes", "-p", "2222",
                                "--", "root@pve01.lab.example", "true"])


class Cvss(unittest.TestCase):
    def test_known_scores(self):
        for vector, score in (("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
                              ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 7.1),
                              ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
                              ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
                              ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6)):
            self.assertEqual(cvss.base_score(vector), score, vector)

    def test_other_versions_and_broken_vectors_give_no_score(self):
        self.assertIsNone(cvss.base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"))
        self.assertIsNone(cvss.base_score("CVSS:3.1/AV:X"))

    def test_every_base_vector_stays_in_range(self):
        total = 0
        for v in itertools.product(("3.0", "3.1"), "NALP", "LH", "NLH", "NR", "UC", "HLN", "HLN", "HLN"):
            score = cvss.base_score("CVSS:%s/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s" % v)
            self.assertTrue(0 <= score <= 10 and round(score, 1) == score, v)
            self.assertEqual(score == 0, v[-3:] == ("N", "N", "N"), v)
            total += 1
        self.assertEqual(total, 5184)


class Lacuna(unittest.TestCase):
    def test_cut_answer_is_a_gap(self):
        self.assertIn("veio cortada", lacuna.linux_gap(dict(tipo="linux", completo=False)))

    def test_firewall_that_cannot_be_read_is_a_gap(self):
        sec = dict(tipo="linux", completo=True, firewall=dict(sem_systemctl=True, ufw=False))
        self.assertIn("firewall não verificável", lacuna.linux_gap(sec))

    def test_complete_answer_has_no_gap(self):
        self.assertIsNone(lacuna.linux_gap(dict(tipo="linux", completo=True, firewall=dict(sem_systemctl=False))))


if __name__ == "__main__":
    unittest.main()
