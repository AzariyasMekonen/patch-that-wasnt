#!/usr/bin/env python3
"""Static artifact server for Ticket #006."""
import pathlib
from flask import Flask, send_from_directory, Response

ROOT = pathlib.Path("/handout")
app = Flask(__name__)


@app.get("/")
def index():
    rows = "".join(
        f"<li><a href='/artifacts/{p.name}'>{p.name}</a></li>"
        for p in sorted((ROOT / "artifacts").glob("*")))
    return Response(
        "<h1>Ticket #006 — web-farm persistence incident (2026-10-12)</h1>"
        "<ul>" + rows + "</ul><p>host-fs slice, stat dump, access log, packet "
        "capture — bring your own tshark.</p>")


@app.get("/artifacts/<path:name>")
def art(name):
    return send_from_directory(ROOT / "artifacts", name)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8083)
