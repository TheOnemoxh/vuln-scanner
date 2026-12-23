"""Vulnlab: a deliberately vulnerable app used to measure webprobe.

Every vulnerable route has a fixed twin with ``-safe`` in its path. The scanner must flag
the first and stay quiet on the second; ``lab/expected.yml`` lists both.

DO NOT deploy this anywhere reachable from a network you do not control.
"""

from __future__ import annotations

import html
import json
import os
import sqlite3
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

# One database per process, so parallel test runs or two labs on one machine do not clash.
DB_PATH = Path(
    os.environ.get("VULNLAB_DB") or Path(tempfile.gettempdir()) / f"vulnlab-{os.getpid()}.sqlite3"
)

app = FastAPI(title="Vulnlab", docs_url=None, redoc_url=None, openapi_url=None)


def _sleep(seconds: Any) -> int:
    # SQLite has no sleep(); this stands in for MySQL's SLEEP() so the time-based
    # detector can be exercised without running a MySQL server.
    time.sleep(min(float(seconds), 10))
    return 0


def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.create_function("SLEEP", 1, _sleep)
    return connection


def run(sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    connection = db()
    try:
        return connection.execute(sql, params).fetchall()
    finally:
        connection.close()


def seed() -> None:
    DB_PATH.unlink(missing_ok=True)
    connection = db()
    with connection:
        connection.executescript(
            """
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL, hidden INTEGER);
            INSERT INTO products VALUES
              (1, 'Lemon tea', 'Drinks', 3.5, 0), (2, 'Coffee beans', 'Drinks', 12.0, 0),
              (3, 'Gift card', 'Gifts', 25.0, 0), (4, 'Mug', 'Gifts', 8.0, 0),
              (5, 'Prototype gadget', 'Secret', 999.0, 1);
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT, password TEXT);
            INSERT INTO users VALUES
              (1, 'alice', 'alice@vulnlab.test', 'correct-horse'), (2, 'bob', 'bob@vulnlab.test', 'hunter2');
            """
        )
    connection.close()


seed()


@app.middleware("http")
async def headers(request: Request, call_next: Any) -> Response:
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Powered-By"] = "Vulnlab/1.0.3"
    return response


def page(title: str, body: str, head: str = "") -> HTMLResponse:
    return HTMLResponse(
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>{head}"
        f"<script src='/static/jquery-3.4.1.min.js'></script><script src='/static/app.js'></script>"
        f"</head><body><nav><a href='/'>Vulnlab</a></nav><h1>{html.escape(title)}</h1>{body}</body></html>"
    )


@app.get("/")
def index() -> HTMLResponse:
    return page(
        "Vulnlab",
        """
        <h2>Cross-site scripting</h2><ul>
          <li><a href="/xss/search?q=tea">Search</a> · <a href="/xss/search-safe?q=tea">safe</a></li>
          <li><a href="/xss/profile?name=guest">Profile</a> · <a href="/xss/profile-safe?name=guest">safe</a></li>
          <li><a href="/xss/greet?user=guest">Greeting</a> · <a href="/xss/greet-safe?user=guest">safe</a></li>
          <li><a href="/xss/dom">DOM</a> · <a href="/xss/dom-safe">safe</a></li>
        </ul>
        <form method="post" action="/xss/comment"><textarea name="text">hello</textarea><button>Comment</button></form>
        <form method="post" action="/xss/comment-safe"><textarea name="text">hello</textarea><button>Comment (safe)</button></form>
        <h2>SQL injection</h2><ul>
          <li><a href="/sqli/products?category=Gifts">Products</a> · <a href="/sqli/products-safe?category=Gifts">safe</a></li>
          <li><a href="/sqli/item?id=1">Item</a> · <a href="/sqli/item-safe?id=1">safe</a></li>
          <li><a href="/sqli/check?user=alice">Username check</a> · <a href="/sqli/check-safe?user=alice">safe</a></li>
          <li><a href="/login">Login (JSON API)</a> · <a href="/login-safe">safe</a></li>
        </ul>
        <h2>Other</h2><ul>
          <li><a href="/go?next=/account">Redirect</a> · <a href="/go-safe?next=/account">safe</a></li>
          <li><a href="/account">Account</a></li>
          <li><a href="/debug/error">Debug error</a></li>
        </ul>
        """,
    )


# ---------------------------------------------------------------- XSS


@app.get("/xss/search")
def xss_search(q: str = "") -> HTMLResponse:
    return page("Search", f"<p>Results for {q}</p><p>No products found.</p>")


@app.get("/xss/search-safe")
def xss_search_safe(q: str = "") -> HTMLResponse:
    return page("Search", f"<p>Results for {html.escape(q)}</p><p>No products found.</p>")


@app.get("/xss/profile")
def xss_profile(name: str = "guest") -> HTMLResponse:
    return page("Profile", f'<form><input name="name" value="{name}"><button>Save</button></form>')


@app.get("/xss/profile-safe")
def xss_profile_safe(name: str = "guest") -> HTMLResponse:
    return page(
        "Profile",
        f'<form><input name="name" value="{html.escape(name)}"><button>Save</button></form>',
    )


@app.get("/xss/greet")
def xss_greet(user: str = "guest") -> HTMLResponse:
    return page(
        "Greeting",
        f"<p id='hi'></p><script>var user = '{user}'; document.getElementById('hi').textContent = 'Hi ' + user;</script>",
    )


@app.get("/xss/greet-safe")
def xss_greet_safe(user: str = "guest") -> HTMLResponse:
    encoded = (
        json.dumps(user).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    )
    return page(
        "Greeting",
        f"<p id='hi'></p><script>var user = {encoded}; document.getElementById('hi').textContent = 'Hi ' + user;</script>",
    )


@app.post("/xss/comment")
async def xss_comment(request: Request) -> HTMLResponse:
    text = str((await request.form()).get("text", ""))
    return page("Comment", f"<p>Preview:</p><textarea>{text}</textarea>")


@app.post("/xss/comment-safe")
async def xss_comment_safe(request: Request) -> HTMLResponse:
    text = str((await request.form()).get("text", ""))
    return page("Comment", f"<p>Preview:</p><textarea>{html.escape(text)}</textarea>")


DOM_PAGE = """
<p>Welcome, <span id="who"></span>!</p>
<script>
  const who = decodeURIComponent(location.hash.slice(1)) || 'friend';
  document.getElementById('who').{sink} = who;
</script>
"""


@app.get("/xss/dom")
def xss_dom() -> HTMLResponse:
    return page("DOM", DOM_PAGE.replace("{sink}", "innerHTML"))


@app.get("/xss/dom-safe")
def xss_dom_safe() -> HTMLResponse:
    return page("DOM", DOM_PAGE.replace("{sink}", "textContent"))


# ---------------------------------------------------------------- SQL injection


def _products_table(rows: list[tuple[Any, ...]]) -> str:
    cells = "".join(f"<tr><td>{html.escape(str(r[1]))}</td><td>{r[3]}</td></tr>" for r in rows)
    return f"<table><tr><th>Name</th><th>Price</th></tr>{cells}</table>"


@app.get("/sqli/products")
def sqli_products(category: str = "Gifts") -> HTMLResponse:
    query = f"SELECT * FROM products WHERE category = '{category}' AND hidden = 0"
    try:
        rows = run(query)
    except sqlite3.Error as exc:
        return HTMLResponse(
            f"<h1>Database error</h1><pre>sqlite3.OperationalError: {html.escape(str(exc))}</pre>",
            status_code=500,
        )
    return page("Products", _products_table(rows))


@app.get("/sqli/products-safe")
def sqli_products_safe(category: str = "Gifts") -> HTMLResponse:
    rows = run("SELECT * FROM products WHERE category = ? AND hidden = 0", (category,))
    return page("Products", _products_table(rows))


def _item(rows: list[tuple[Any, ...]]) -> HTMLResponse:
    if not rows:
        return page("Item", "<p>Item not found.</p>")
    name, price = rows[0][1], rows[0][3]
    return page(
        "Item",
        f"<h2>{html.escape(name)}</h2><p>Price: {price}</p><p>Ships in 2 days. Rated 4.5 by 120 customers. Add it to your basket today.</p>",
    )


@app.get("/sqli/item")
def sqli_item(id: str = "1") -> HTMLResponse:
    try:
        rows = run(f"SELECT * FROM products WHERE id = {id} AND hidden = 0")
    except sqlite3.Error:
        rows = []  # errors are hidden: only boolean inference works
    return _item(rows)


@app.get("/sqli/item-safe")
def sqli_item_safe(id: str = "1") -> HTMLResponse:
    rows = run("SELECT * FROM products WHERE id = ? AND hidden = 0", (id,))
    return _item(rows)


@app.get("/sqli/check")
def sqli_check(user: str = "alice") -> HTMLResponse:
    try:
        run(f"SELECT id FROM users WHERE username = '{user}'")
    except sqlite3.Error:
        pass  # same page whatever happens: only timing leaks
    return page("Username check", "<p>Thanks, the request was recorded.</p>")


@app.get("/sqli/check-safe")
def sqli_check_safe(user: str = "alice") -> HTMLResponse:
    run("SELECT id FROM users WHERE username = ?", (user,))
    return page("Username check", "<p>Thanks, the request was recorded.</p>")


LOGIN_PAGE = """
<form id="login"><input type="email" name="email" id="email"><input type="password" name="password" id="password">
<button type="submit">Log in</button></form><p id="out"></p>
<script>
document.getElementById('login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await fetch('{endpoint}', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email: document.getElementById('email').value, password: document.getElementById('password').value})});
  document.getElementById('out').textContent = (await r.json()).message || 'error';
});
</script>
"""


@app.get("/login")
def login_page() -> HTMLResponse:
    return page("Login", LOGIN_PAGE.replace("{endpoint}", "/api/login"))


@app.get("/login-safe")
def login_page_safe() -> HTMLResponse:
    return page("Login", LOGIN_PAGE.replace("{endpoint}", "/api/login-safe"))


@app.post("/api/login")
async def api_login(request: Request) -> JSONResponse:
    body = await request.json()
    query = f"SELECT id FROM users WHERE email = '{body.get('email', '')}' AND password = '{body.get('password', '')}'"
    try:
        rows = run(query)
        row = rows[0] if rows else None
    except sqlite3.Error as exc:
        return JSONResponse({"error": f"{type(exc).__name__}: {exc}"}, status_code=500)
    return JSONResponse(
        {"message": "welcome" if row else "invalid credentials"}, status_code=200 if row else 401
    )


@app.post("/api/login-safe")
async def api_login_safe(request: Request) -> JSONResponse:
    body = await request.json()
    rows = run(
        "SELECT id FROM users WHERE email = ? AND password = ?",
        (str(body.get("email", "")), str(body.get("password", ""))),
    )
    row = rows[0] if rows else None
    return JSONResponse(
        {"message": "welcome" if row else "invalid credentials"}, status_code=200 if row else 401
    )


# ---------------------------------------------------------------- redirects, CORS, cookies


@app.get("/go")
def go(next: str = "/") -> RedirectResponse:
    return RedirectResponse(next, status_code=302)


@app.get("/go-safe")
def go_safe(next: str = "/") -> RedirectResponse:
    safe = next if next.startswith("/") and not next.startswith(("//", "/\\")) else "/"
    return RedirectResponse(safe, status_code=302)


@app.get("/api/me")
def api_me(request: Request) -> JSONResponse:
    response = JSONResponse({"user": "alice", "email": "alice@vulnlab.test"})
    origin = request.headers.get("origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


@app.get("/api/stats")
def api_stats() -> JSONResponse:
    return JSONResponse({"products": 5}, headers={"Access-Control-Allow-Origin": "*"})


@app.get("/account")
def account() -> HTMLResponse:
    response = page(
        "Account",
        "<p>Signed in as alice.</p><p><a href='/api/me'>Profile API</a> · <a href='/api/stats'>Stats API</a></p>",
    )
    response.set_cookie("session", "c2Vzc2lvbi1hbGljZQ", path="/")
    response.set_cookie("theme", "dark", httponly=True, samesite="lax", path="/")
    return response


@app.get("/debug/error")
def debug_error() -> PlainTextResponse:
    try:
        int("not a number")
    except ValueError:
        return PlainTextResponse(traceback.format_exc(), status_code=500)
    return PlainTextResponse("unreachable")


# ---------------------------------------------------------------- exposed files and assets


@app.get("/.git/HEAD")
def git_head() -> PlainTextResponse:
    return PlainTextResponse("ref: refs/heads/main\n")


@app.get("/.env")
def dotenv() -> PlainTextResponse:
    return PlainTextResponse(
        "DATABASE_URL=postgres://app:app@db/app\nSECRET_KEY=lab-not-a-real-secret\nDEBUG=true\n"
    )


@app.get("/static/jquery-3.4.1.min.js")
def jquery() -> Response:
    # Only the banner of the real file: enough to fingerprint the version.
    return Response(
        "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\nwindow.jQuery=window.$=function(){};\n",
        media_type="application/javascript",
    )


@app.get("/static/app.js")
def app_js() -> Response:
    return Response(
        "console.log('vulnlab');\n//# sourceMappingURL=app.js.map\n",
        media_type="application/javascript",
    )


@app.get("/static/app.js.map")
def app_js_map() -> JSONResponse:
    return JSONResponse(
        {
            "version": 3,
            "file": "app.js",
            "sources": ["src/app.ts", "src/secrets.ts"],
            "names": [],
            "mappings": "AAAA",
        }
    )


@app.get("/{path:path}")
def not_found(path: str) -> HTMLResponse:
    # Single-page-app style catch-all: unknown paths answer 200, a classic false-positive trap.
    return page("Vulnlab", "<p>Page not found. Try the <a href='/'>home page</a>.</p>")
