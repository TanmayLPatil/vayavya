"""Vayavya's graded black-box lab.

Deliberately vulnerable on localhost, organised by finding severity so a scan's
precision and recall can be measured against a known ground truth. Every route is
intentionally simplistic; the app is a measurement fixture, not a product.

Run:  python -m uvicorn labs.graded.app:app --host 127.0.0.1 --port 8765
Then: vayavya recon openapi <campaign> --url http://127.0.0.1:8765/openapi.json
"""

from __future__ import annotations

from html import escape

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

app = FastAPI(title="Vayavya graded lab", version="1.0")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def _secure(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


def _json(payload, status_code=200):
    return _secure(JSONResponse(payload, status_code=status_code))


@app.get("/health")
def health():
    return _json({"ok": True})


@app.get("/")
def root():
    return _secure(HTMLResponse("<html><body><h1>Vayavya graded lab</h1></body></html>"))


# -- info ------------------------------------------------------------------ #


@app.get("/lab/info/headers")
def info_headers():
    # Intentionally omits every tracked security header.
    return JSONResponse({"tier": "info", "detail": "response has no security headers"})


# -- low ------------------------------------------------------------------- #


@app.get("/lab/low/cookie")
def low_cookie():
    response = JSONResponse({"tier": "low", "detail": "insecure cookie"})
    response.headers.append("set-cookie", "session=abc123; Path=/")
    return _secure(response)


# -- medium ---------------------------------------------------------------- #


@app.get("/lab/medium/redirect")
def medium_redirect(next: str = "/"):
    return _secure(RedirectResponse(url=next, status_code=302))


@app.get("/lab/medium/cors")
def medium_cors(request: Request):
    origin = request.headers.get("origin")
    response = JSONResponse({"tier": "medium", "detail": "reflected origin"})
    if origin:
        response.headers["access-control-allow-origin"] = origin
    return _secure(response)


@app.get("/lab/medium/hostheader")
def medium_hostheader(request: Request):
    host = request.headers.get("host", "")
    if host.startswith("vayavya-probe"):
        return _secure(RedirectResponse(url=f"http://{host}/login", status_code=302))
    return _json({"tier": "medium", "detail": "normal host"})


# -- high ------------------------------------------------------------------ #


@app.get("/lab/high/xss")
def high_xss(q: str = ""):
    return _secure(HTMLResponse(f"<html><body>Results: {q}</body></html>"))


@app.get("/lab/high/lfi")
def high_lfi(file: str = ""):
    if "passwd" in file or ".." in file:
        return _secure(
            PlainTextResponse("root:x:0:0:root:/root:/bin/bash\nroot:*:0:0::/root:/bin/sh\n")
        )
    return _secure(PlainTextResponse("file not found"))


@app.get("/lab/high/ssti")
def high_ssti(template: str = ""):
    if "{{7*7}}" in template:
        return _secure(HTMLResponse("vayavya49"))
    return _secure(HTMLResponse(escape(template)))


# -- critical -------------------------------------------------------------- #


@app.get("/lab/critical/sqli")
def critical_sqli(email: str = ""):
    if "'" in email:
        return _secure(
            PlainTextResponse(
                'sqlite3.OperationalError: unrecognized token: "\'"\n'
                "[SQL: SELECT * FROM users WHERE email = '...']",
                status_code=500,
            )
        )
    return _acceptable_ok()


def _acceptable_ok():
    return _secure(JSONResponse({"tier": "critical", "detail": "lookup ok"}))
