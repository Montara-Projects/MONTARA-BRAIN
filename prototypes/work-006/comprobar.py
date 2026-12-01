"""Cotejo de referencias públicas de MONTARA. Sin escrituras, tokens ni decisión de aceptación."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


ORG = "Montara-Projects"
BRAIN = f"https://github.com/{ORG}/MONTARA-BRAIN"
CORE = f"https://github.com/{ORG}/Montara-Core"
AGENTES = ("Archi", "Efrain", "Eugenia", "Compi", "Quasimodo", "Alfred")
CI = {"PASS": "success", "FAIL": "failure"}


def numero(valor):
    if type(valor) is not int or valor < 1:
        raise ValueError("Se esperaba un identificador entero positivo")
    return valor


def leer_json(ruta):
    return json.loads(Path(ruta).read_text(encoding="utf-8"))


def cita(url):
    patron = re.escape(BRAIN) + r"/issues/([1-9]\d*)#issuecomment-([1-9]\d*)"
    match = re.fullmatch(patron, url)
    if not match:
        raise ValueError("Se requiere un comentario exacto en BRAIN")
    return match.groups()


def obtener(repo, ruta):
    with urlopen(f"https://api.github.com/repos/{ORG}/{repo}/{ruta}", timeout=15) as respuesta:
        return json.load(respuesta)


def consultar(ficha, get=obtener):
    """Usa recursos exactos; nunca enumera hilos ni descarga logs. Project requiere otra lectura."""
    datos = {"issue": get("MONTARA-BRAIN", f"issues/{numero(ficha['issue'])}"),
             "pr": get("Montara-Core", f"pulls/{numero(ficha['pr'])}"),
             "comentarios": [], "ejecuciones": [], "panel": None}
    for url in dict.fromkeys(ficha["referencias"].values()):
        _, identificador = cita(url)
        datos["comentarios"].append(get("MONTARA-BRAIN", f"issues/comments/{identificador}"))
    for entrada in ficha["ci"]:
        base = f"actions/runs/{numero(entrada['run'])}/attempts/{numero(entrada['intento'])}"
        datos["ejecuciones"].append({"run": get("Montara-Core", base),
                                     "jobs": get("Montara-Core", base + "/jobs?per_page=100")})
    return datos


def comparar(ambito, real, esperado):
    if real is None:
        return "INCOMPLETO", f"{ambito}: falta la lectura"
    if real != esperado:
        return "REVISAR", f"{ambito}: esperado {esperado}, observado {real}"
    return "COINCIDE", f"{ambito}: {esperado}"


def resultado(objeto):
    if objeto.get("status") != "completed":
        return None
    return objeto.get("conclusion")


def comprobar_ci(entrada, esperado, rama, datos):
    rid, intento = numero(entrada["run"]), numero(entrada["intento"])
    nombre = f"run {rid}/{intento}"
    lecturas = [x for x in datos if x["run"].get("id") == rid
                and x["run"].get("run_attempt") == intento]
    if len(lecturas) != 1:
        yield "INCOMPLETO", f"{nombre}: se requiere una lectura inequívoca del intento"
        return
    run, lista = lecturas[0]["run"], lecturas[0]["jobs"]
    for campo, valor in (("html_url", f"{CORE}/actions/runs/{rid}"), ("head_sha", esperado),
                         ("path", entrada["workflow"]), ("event", entrada["evento"])):
        yield comparar(f"{nombre} {campo}", run.get(campo), valor)
    if rama:
        yield comparar(f"{nombre} rama", run.get("head_branch"), rama)
    else:
        yield "INCOMPLETO", f"{nombre}: falta la rama de referencia de la PR"
    yield comparar(nombre, resultado(run), CI[entrada["resultado"]])
    jobs = lista.get("jobs", [])
    if lista.get("total_count") != len(jobs) or not entrada["jobs"]:
        yield "INCOMPLETO", f"{nombre}: lista de jobs parcial o sin comprobaciones declaradas"
        return
    for etiqueta, estado in entrada["jobs"].items():
        hallados = [j for j in jobs if j.get("name") == etiqueta and j.get("run_id") == rid
                    and j.get("run_attempt") == intento and j.get("head_sha") == esperado]
        if len(hallados) != 1:
            yield "INCOMPLETO", f"{nombre} {etiqueta}: job ausente o ambiguo para ese SHA/intento"
        else:
            yield comparar(f"{nombre} {etiqueta}", resultado(hallados[0]), CI[estado])


def expediente(ficha, datos):
    issue = f"{BRAIN}/issues/{numero(ficha['issue'])}"
    yield comparar("Issue", datos["issue"].get("html_url"), issue)
    yield comparar("PR", datos["pr"].get("html_url"), f"{CORE}/pull/{numero(ficha['pr'])}")
    for campo in ("responsable", "alcance", "siguiente"):
        if not isinstance(ficha.get(campo), str) or not ficha[campo].strip():
            yield "INCOMPLETO", f"Falta {campo}"
    for rol in ("qa", "decision"):
        if not ficha.get("referencias", {}).get(rol):
            yield "INCOMPLETO", f"Falta referencia a {rol}"
            continue
        url = ficha["referencias"][rol]
        hilo, comentario = cita(url)
        api_issue = f"https://api.github.com/repos/{ORG}/MONTARA-BRAIN/issues/{hilo}"
        presente = any(x.get("html_url") == url and x.get("id") == int(comentario)
                       and x.get("issue_url") == api_issue for x in datos["comentarios"])
        yield ("LOCALIZADA" if presente else "INCOMPLETO"), f"{rol}: {url}"
    pruebas = ficha.get("ci", [])
    for punto in (["candidato", "integracion"] if datos["pr"].get("merged") else ["candidato"]):
        if sum(entrada.get("punto") == punto for entrada in pruebas) != 1:
            yield "INCOMPLETO", f"Se requiere una comprobación inequívoca para {punto}"
    for entrada in pruebas:
        sha = entrada["sha"]
        if not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError("Se requiere el SHA completo")
        punto = entrada["punto"]
        if punto == "candidato":
            yield comparar("HEAD de PR", datos["pr"]["head"].get("sha"), sha)
            rama = datos["pr"]["head"].get("ref")
        elif punto == "integracion":
            yield comparar("PR integrada", datos["pr"].get("merged"), True)
            yield comparar("Commit integrado", datos["pr"].get("merge_commit_sha"), sha)
            rama = datos["pr"].get("base", {}).get("ref")
        else:
            raise ValueError("Este perfil sólo coteja candidato de PR y commit integrado")
        yield from comprobar_ci(entrada, sha, rama, datos["ejecuciones"])
    limites = ficha.get("sin_probar")
    if not isinstance(limites, list) or not all(isinstance(s, str) and s.strip() for s in limites):
        raise ValueError("Declarar los límites de prueba en una lista")
    for limite in limites:
        yield "NOT RUN", limite
    panel = datos.get("panel")
    if panel is None or not ficha.get("estado_panel"):
        yield "NOT RUN", "Project #2: sin lectura o sin expectativa explícita"
    elif panel.get("proyecto") != f"https://github.com/orgs/{ORG}/projects/2" or panel.get("issue") != issue:
        yield "INCOMPLETO", "La fila del panel no identifica este proyecto e issue"
    else:
        yield comparar("Status declarado en Project #2", panel.get("status"), ficha["estado_panel"])


def generaciones(agente, registro, relevo):
    if agente == "Alfred":
        patron = r"^- Alfred-(\d{3}):"
    else:
        patron = rf"^\| {agente} \|[^|]*\|[^|\n]*generación (\d{{3}})\s*\|"
    declaradas = re.findall(patron, registro, re.MULTILINE)
    titulos = re.findall(r"^- Identidad:\s*([A-Za-z]+-\d{3})\s*$", relevo, re.MULTILINE)
    if len(declaradas) != 1 or len(titulos) != 1:
        return "INCOMPLETO", f"{agente}: generación ausente, ambigua o formato desconocido"
    return comparar(f"Identidad de {agente}", titulos[0], f"{agente}-{declaradas[0]}")


def relevos(raiz):
    registro = (raiz / "agents/README.md").read_text(encoding="utf-8")
    for agente in AGENTES:
        carpeta = raiz / "agents" / agente.lower()
        try:
            yield generaciones(agente, registro, (carpeta / "HANDOVER.md").read_text(encoding="utf-8"))
            if not (carpeta / "OPERATIVA.md").read_text(encoding="utf-8").strip():
                yield "INCOMPLETO", f"{agente}: guía operativa vacía"
        except FileNotFoundError as error:
            yield "INCOMPLETO", f"{agente}: falta {Path(error.filename).name}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="modo", required=True)
    ficha_cmd = sub.add_parser("expediente")
    ficha_cmd.add_argument("ficha")
    fuente = ficha_cmd.add_mutually_exclusive_group(required=True)
    fuente.add_argument("--captura")
    fuente.add_argument("--publico", action="store_true", help="Sólo GET a la API pública de GitHub")
    sub.add_parser("relevos").add_argument("raiz", type=Path)
    args = parser.parse_args()
    try:
        if args.modo == "relevos":
            filas = list(relevos(args.raiz))
        else:
            ficha = leer_json(args.ficha)
            datos = consultar(ficha) if args.publico else leer_json(args.captura)
            filas = list(expediente(ficha, datos))
        for estado, detalle in filas:
            print(f"{estado}\t{detalle}")
        return int(any(estado in {"REVISAR", "INCOMPLETO"} for estado, _ in filas))
    except (OSError, URLError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"INCOMPLETO: entrada o lectura: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
