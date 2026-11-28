"""
TiendaSegura - Aplicación Web Remediada y Segura (DevSecOps)
Evaluación Parcial N° 3 - OCY1102 Ciberseguridad en Desarrollo
Estudiante: Katalina Sofía Pérez González
"""

import base64
import json
import os
import re
import sqlite3
import subprocess

from flask import Flask, g, redirect, request, session
from markupsafe import escape

app = Flask(__name__)

# FIX: Clave secreta segura desde variable de entorno
app.secret_key = os.environ.get("SECRET_KEY", "duoc-clave-segura-prod-2026")

# FIX: Configuración de cookies de sesión seguras
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = False

DB_PATH = "tiendasegura.db"
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")
IP_PATTERN = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def pagina(contenido_html):
    return f"""
    <h1><a href="/">TiendaSegura</a></h1>
    <hr />
    {contenido_html}
    """


@app.route("/")
def index():
    return pagina("<p>Bienvenido a TiendaSegura (Versión Remediada y Segura).</p>")


# ---------------------------------------------------------------------------
# FIX 1: Consulta SQL Parametrizada y Escapado HTML (SQLi y XSS Reflejado)
# ---------------------------------------------------------------------------
@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    if not q:
        return pagina("<p>Ingrese un término de búsqueda.</p>")

    # Consulta segura con placeholders (?).
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",),
    ).fetchall()

    # Sanitización con escape() para prevenir XSS.
    html = f"<h2>Resultados para: {escape(q)}</h2><ul>"
    for fila in filas:
        html += f"<li>{escape(fila['nombre'])} - ${fila['precio']}</li>"
    html += "</ul>"
    return pagina(html)


# ---------------------------------------------------------------------------
# FIX 2: Prevención de XSS Almacenado en Comentarios
# ---------------------------------------------------------------------------
@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "Anónimo")
        texto = request.form.get("texto", "")
        if texto:
            db.execute(
                "INSERT INTO comentarios (autor, texto) VALUES (?, ?)",
                (autor, texto),
            )
            db.commit()
        return redirect("/comentarios")

    filas = db.execute(
        "SELECT autor, texto FROM comentarios ORDER BY id DESC"
    ).fetchall()
    html = "<h2>Comentarios</h2>"
    for fila in filas:
        html += (
            f"<p><b>{escape(fila['autor'])}:</b> "
            f"{escape(fila['texto'])}</p>"
        )
    return pagina(html)


# ---------------------------------------------------------------------------
# FIX 3: Prevención de Inyección de Comandos (subprocess sin shell + Regex)
# ---------------------------------------------------------------------------
@app.route("/diagnostico", methods=["GET", "POST"])
def diagnostico():
    salida = ""
    if request.method == "POST":
        host = request.form.get("host", "127.0.0.1")

        # Validación Regex de formato IPv4.
        if not IP_PATTERN.match(host):
            salida = (
                "Error: La dirección IP no es válida o contiene "
                "caracteres prohibidos."
            )
        else:
            try:
                # Invocación segura en formato lista sin shell.
                res = subprocess.run(
                    ["ping", "-c", "1", host],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=5,
                )
                salida = res.stdout if res.returncode == 0 else res.stderr
            except Exception as exc:
                salida = f"Error al ejecutar diagnóstico: {str(exc)}"

    html = f"""
    <h2>Diagnóstico de Red</h2>

    <pre>{escape(salida)}</pre>
    """
    return pagina(html)


# ---------------------------------------------------------------------------
# FIX 4: Prevención de Path Traversal (os.path.basename + abspath)
# ---------------------------------------------------------------------------
@app.route("/factura")
def factura():
    archivo_solicitado = request.args.get("archivo", "")
    nombre_seguro = os.path.basename(archivo_solicitado)
    ruta_absoluta = os.path.abspath(
        os.path.join(FACTURAS_DIR, nombre_seguro)
    )
    dir_facturas_abs = os.path.abspath(FACTURAS_DIR)

    if (
        not ruta_absoluta.startswith(dir_facturas_abs)
        or not os.path.exists(ruta_absoluta)
    ):
        return pagina("<p>Acceso denegado o archivo no encontrado.</p>"), 403

    with open(ruta_absoluta, "r", encoding="utf-8") as archivo:
        contenido = archivo.read()
    return pagina(f"<pre>{escape(contenido)}</pre>")


# ---------------------------------------------------------------------------
# FIX 5: Eliminación de Pickle -> Sustitución por JSON Segura
# ---------------------------------------------------------------------------
@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    mensaje = ""
    if request.method == "POST":
        datos_b64 = request.form.get("datos", "")
        try:
            datos_json = base64.b64decode(datos_b64).decode("utf-8")
            prefs = json.loads(datos_json)
            mensaje = (
                "Preferencias guardadas correctamente: "
                f"{escape(str(prefs))}"
            )
        except Exception:
            mensaje = (
                "Error: El formato de preferencias no es un objeto JSON válido."
            )

    html = f"""
    <h2>Preferencias de Usuario</h2>

    <p>{mensaje}</p>
    """
    return pagina(html)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)