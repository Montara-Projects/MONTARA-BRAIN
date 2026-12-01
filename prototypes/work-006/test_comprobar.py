import unittest
from pathlib import Path

from comprobar import consultar, expediente, generaciones, leer_json


RAIZ = Path(__file__).parent


class Cotejo(unittest.TestCase):
    def setUp(self):
        self.f = leer_json(RAIZ / "ficha-55.json")
        self.d = leer_json(RAIZ / "lectura-55.json")

    def estados(self):
        return {estado for estado, _ in expediente(self.f, self.d)}

    def test_entrega_publica(self):
        self.assertEqual(self.estados(), {"COINCIDE", "LOCALIZADA", "NOT RUN"})

    def test_lecturas_acotadas_sin_listar_hilos_ni_logs(self):
        recursos = {("MONTARA-BRAIN", "issues/55"): self.d["issue"],
                    ("Montara-Core", "pulls/37"): self.d["pr"]}
        for comentario in self.d["comentarios"]:
            recursos["MONTARA-BRAIN", f"issues/comments/{comentario['id']}"] = comentario
        for e in self.d["ejecuciones"]:
            base = f"actions/runs/{e['run']['id']}/attempts/1"
            recursos["Montara-Core", base] = e["run"]
            recursos["Montara-Core", base + "/jobs?per_page=100"] = e["jobs"]
        lecturas = []

        def leer(repo, ruta):
            lecturas.append((repo, ruta))
            return recursos[repo, ruta]

        self.assertEqual(consultar(self.f, leer), self.d)
        self.assertCountEqual(lecturas, list(recursos))
        self.assertEqual(len(lecturas), 8)

    def test_exito_en_otro_sha(self):
        self.d["ejecuciones"][0]["run"]["head_sha"] = "1" * 40
        self.assertIn("REVISAR", self.estados())

    def test_workflow_evento_y_rama(self):
        run = self.d["ejecuciones"][1]["run"]
        for clave in ["path", "event", "head_branch"]:
            with self.subTest(clave=clave):
                original, run[clave] = run[clave], "otro"
                self.assertIn("REVISAR", self.estados())
                run[clave] = original

    def test_intento_distinto(self):
        self.d["ejecuciones"][0]["run"]["run_attempt"] += 1
        self.assertIn("INCOMPLETO", self.estados())

    def test_job_verde_de_otro_run(self):
        self.d["ejecuciones"][0]["jobs"]["jobs"][0]["run_id"] += 1
        self.assertIn("INCOMPLETO", self.estados())

    def test_job_ausente_saltado_o_en_curso(self):
        lista = self.d["ejecuciones"][0]["jobs"]
        job = lista["jobs"][0]
        job["conclusion"] = "skipped"
        self.assertIn("REVISAR", self.estados())
        job["status"] = "in_progress"
        self.assertIn("INCOMPLETO", self.estados())
        lista["jobs"].pop()
        self.assertIn("INCOMPLETO", self.estados())

    def test_fail_declarado_y_observado(self):
        self.f["ci"][1]["resultado"] = "FAIL"
        self.f["ci"][1]["jobs"]["package-smoke"] = "FAIL"
        e = self.d["ejecuciones"][1]
        e["run"]["conclusion"] = "failure"
        e["jobs"]["jobs"][0]["conclusion"] = "failure"
        self.assertEqual(self.estados(), {"COINCIDE", "LOCALIZADA", "NOT RUN"})

    def test_candidato_no_es_integracion(self):
        self.d["pr"]["merged"] = False
        self.d["pr"]["merge_commit_sha"] = self.d["pr"]["head"]["sha"]
        self.assertIn("REVISAR", self.estados())

    def test_falta_ci_del_squash(self):
        self.f["ci"].pop()
        self.assertIn("INCOMPLETO", self.estados())

    def test_ausencia_de_qa_y_comentario_de_otro_hilo(self):
        self.f["referencias"].pop("qa")
        self.d["comentarios"][1]["issue_url"] += "0"
        filas = list(expediente(self.f, self.d))
        self.assertIn(("INCOMPLETO", "Falta referencia a qa"), filas)
        self.assertFalse(any(estado == "LOCALIZADA" for estado, _ in filas))

    def test_discrepancia_de_panel_solo_con_fila_y_expectativa(self):
        issue = self.d["issue"]["html_url"]
        self.d["panel"] = {"proyecto": "https://github.com/orgs/Montara-Projects/projects/2",
                           "issue": issue, "status": "Todo"}
        self.assertNotIn("REVISAR", self.estados())
        self.f["estado_panel"] = "Done"
        self.assertIn("REVISAR", self.estados())
        self.d["panel"]["issue"] = issue + "0"
        self.assertIn("INCOMPLETO", self.estados())

    def test_registro_incluye_generacion_historica(self):
        registro = "| Compi | Companion | Activo · generación 002 |"
        relevo = "- Identidad: Compi-001\nRelevo previsto Compi-002"
        self.assertEqual(generaciones("Compi", registro, relevo)[0], "REVISAR")
        self.assertEqual(generaciones("Compi", registro, "Compi-002")[0], "INCOMPLETO")
        self.assertEqual(generaciones("Alfred", "- Alfred-004: activo", "- Identidad: Alfred-004")[0],
                         "COINCIDE")


if __name__ == "__main__":
    unittest.main()
