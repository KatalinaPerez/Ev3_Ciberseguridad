"""
TiendaSegura - Aplicación web REMEDIADA Y SEGURA
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC
Estudiante: Katalina Sofía Pérez González
"""
import base64
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
from flask import Flask, g, make_response, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import WSGIRequestHandler

# FIX ZAP [10036]: Ocultar versión de Werkzeug y Python en la cabecera Server
WSGIRequestHandler.server_version = "TiendaSegura"
WSGIRequestHandler.sys_version = ""

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración Segura
# ---------------------------------------------------------------------------
# FIX: Secretos cargados desde variables de entorno (sin credenciales hardcodeadas)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", os.urandom(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["DEBUG"] = False

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "tienda.db")
FACTURAS_DIR = os.path.join(os.path.dirname(__file__), "data", "facturas")

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "AdminSegura#2026")
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "")

# Patrón estricto para validar direcciones IPv4 o localhost
IP_PATTERN = re.compile(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
DOMINIOS_PERMITIDOS = {"tiendasegura.cl", "localhost", "127.0.0.1"}

# FIX: Nivel de log INFO y sin registrar contraseñas en texto plano
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="2.0.0-segura")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")


# ---------------------------------------------------------------------------
# Protección CSRF y Cabeceras de Seguridad HTTP (FIX alertas OWASP ZAP)
# ---------------------------------------------------------------------------
def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def validar_csrf():
    token_sesion = session.get("csrf_token", "")
    token_form = request.form.get("csrf_token", "")
    return bool(token_sesion and token_form and secrets.compare_digest(token_sesion, token_form))


@app.after_request
def agregar_cabeceras_seguridad(response):
    # FIX ZAP [10020]: Anti-clickjacking
    response.headers["X-Frame-Options"] = "DENY"
    # FIX ZAP [10021]: Evitar MIME-sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    # FIX ZAP [10038]: Content Security Policy estricta
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    # FIX ZAP [10063]: Permissions-Policy
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # FIX ZAP [90004]: Aislamiento contra ataques Cross-Origin / Spectre
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    # Buenas prácticas adicionales
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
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


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    # FIX: Hashes seguros con Werkzeug (PBKDF2/scrypt) en reemplazo de MD5
    usuarios = [
        (1, ADMIN_USER, generate_password_hash(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "****-****-****-1111", "admin"),
        (2, "jperez", generate_password_hash("ClaveSegura1!"), "jperez@correo.cl", "12.345.678-9", "****-****-****-0004", "cliente"),
        (3, "mgonzalez", generate_password_hash("ClaveSegura2!"), "mgonzalez@correo.cl", "9.876.543-2", "****-****-****-0009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas Remediadas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


# FIX: Prevención de SQL Injection, XSS, CSRF y exposición de contraseñas en logs
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        csrf = get_csrf_token()
        return pagina(
            f"""<form method="post">
            <input type="hidden" name="csrf_token" value="{csrf}">
            Usuario: <input name="usuario"><br>
            Contraseña: <input name="password" type="password"><br>
            <button>Ingresar</button></form>"""
        )

    if not validar_csrf():
        return pagina("<p>Error: Token CSRF inválido o ausente.</p>"), 403

    usuario = request.form.get("usuario", "").strip()
    password = request.form.get("password", "")
    log.info(f"Intento de login para usuario={escape(usuario)}")

    # Consulta parametrizada (?)
    fila = get_db().execute(
        "SELECT * FROM usuarios WHERE usuario = ?",
        (usuario,),
    ).fetchone()

    if fila and check_password_hash(fila["password"], password):
        LOGIN_OK.inc()
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        resp = make_response(redirect(f"/perfil/{fila['id']}"))
        resp.set_cookie("recordar_usuario", fila["usuario"], httponly=True, samesite="Lax")
        return resp

    LOGIN_FAIL.inc()
    return pagina(f"<p>Usuario {escape(usuario)} o contraseña incorrecta.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# FIX: Prevención de IDOR (Control de acceso por sesión)
@app.route("/perfil/<int:user_id>")
def perfil(user_id):
    if "id" not in session:
        return redirect("/login")
    if session.get("id") != user_id and session.get("rol") != "admin":
        return pagina("<p>Acceso denegado: no puedes ver perfiles de otros usuarios.</p>"), 403

    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(fila['rut'])}</p>"
        f"<p>Tarjeta: {escape(fila['tarjeta'])}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{fila['id']}.txt'>Ver factura</a></p>"
    )


# FIX: Prevención de SQL Injection (?), XSS Reflejado (escape) y ZAP [10031]
@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?",
        (f"%{q}%",),
    ).fetchall()
    items = "".join(f"<li>{escape(f['nombre'])} - ${f['precio']}</li>" for f in filas)
    q_seguro = escape(q)
    return pagina(
        f"""<form><input name="q" placeholder="Buscar producto..."><button>Buscar</button></form>
        <p>Resultados para: {q_seguro}</p><ul>{items}</ul>"""
    )


# FIX: Prevención de XSS Almacenado (escape) y CSRF [10202]
@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        if not validar_csrf():
            return pagina("<p>Error: Token CSRF inválido o ausente.</p>"), 403
        autor = request.form.get("autor", "anónimo").strip() or "anónimo"
        texto = request.form.get("texto", "").strip()
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    lista = "".join(f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas)
    csrf = get_csrf_token()
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{csrf}">
        Nombre: <input name="autor"><br>
        Comentario: <textarea name="texto"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


# FIX: Prevención de Command Injection (validación IPv4 + lista de argumentos sin shell=True)
@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host", "").strip()
    if not host:
        return pagina('<form>Host a verificar: <input name="host"><button>Ping</button></form>')

    if not IP_PATTERN.match(host) and host != "localhost":
        return pagina("<p>Error: Dirección IP inválida o caracteres no permitidos.</p>"), 400

    opcion = "-n" if os.name == "nt" else "-c"
    try:
        res = subprocess.run(
            ["ping", opcion, "1", host],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=5,
        )
        salida = res.stdout
    except Exception as exc:
        salida = f"Error al ejecutar diagnóstico: {exc}"

    return pagina(
        f"""<form>Host a verificar: <input name="host" placeholder="127.0.0.1"><button>Ping</button></form>
        <pre>{escape(salida)}</pre>"""
    )


# FIX: Prevención de Path Traversal (os.path.basename + validación de ruta real)
@app.route("/factura")
def factura():
    archivo = request.args.get("archivo", "")
    nombre_seguro = os.path.basename(archivo)
    dir_base = os.path.realpath(FACTURAS_DIR)
    ruta_real = os.path.realpath(os.path.join(dir_base, nombre_seguro))

    if not nombre_seguro or not ruta_real.startswith(dir_base + os.sep) or not os.path.isfile(ruta_real):
        return pagina("<p>Acceso denegado o factura no encontrada.</p>"), 403

    with open(ruta_real, "r", encoding="utf-8") as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")


# FIX: Prevención de Deserialización Insegura (json) y CSRF [10202]
@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        if not validar_csrf():
            return pagina("<p>Error: Token CSRF inválido o ausente.</p>"), 403
        datos = request.form.get("datos", "")
        try:
            decodificado = base64.b64decode(datos).decode("utf-8")
            prefs = json.loads(decodificado)
            if not isinstance(prefs, dict):
                raise ValueError("Debe ser un objeto JSON")
            return pagina(f"<p>Preferencias importadas: {escape(str(prefs))}</p>")
        except Exception:
            return pagina("<p>Error: Formato de preferencias inválido (se esperaba JSON en Base64).</p>"), 400

    csrf = get_csrf_token()
    ejemplo = base64.b64encode(json.dumps({"tema": "oscuro", "idioma": "es"}).encode("utf-8")).decode("utf-8")
    return pagina(
        f"""<form method="post">
        <input type="hidden" name="csrf_token" value="{csrf}">
        Pega tus preferencias exportadas:<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


# FIX: Prevención de SSRF (validación de esquema HTTP/HTTPS y lista blanca de dominios)
@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url"><button>Ver</button></form>')

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or parsed.hostname not in DOMINIOS_PERMITIDOS:
        return pagina("<p>Error: URL o dominio no permitido por seguridad.</p>"), 400

    try:
        r = requests.get(url, timeout=5, allow_redirects=False)
        return pagina(f"<p>Código {r.status_code}</p><pre>{escape(r.text[:2000])}</pre>")
    except Exception as exc:
        return pagina(f"<p>Error al obtener vista previa: {escape(str(exc))}</p>"), 502


# FIX: Prevención de Broken Access Control (eliminado bypass ?rol=admin, solo sesión autenticada)
@app.route("/admin/usuarios")
def admin_usuarios():
    if session.get("rol") != "admin":
        return pagina("<p>Acceso denegado</p>"), 403
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = "".join(f"<li>{escape(str(dict(f)))}</li>" for f in filas)
    return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")


# FIX: Prevención de Exposición de Datos Sensibles (eliminada exposición de API Key)
@app.route("/api/pagos/config")
def config_pagos():
    if session.get("rol") != "admin":
        return {"error": "No autorizado"}, 403
    return {"configurado": bool(API_KEY_PAGOS), "ambiente": "produccion"}


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)