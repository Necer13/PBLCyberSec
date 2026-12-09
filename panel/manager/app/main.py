import asyncio
import json
import os
from pathlib import Path
from typing import Literal
import docker
from docker.errors import NotFound, APIError
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel
from datetime import datetime
import httpx
import websockets

from threading import Lock

SCAN_LOCK = Lock()
ACTIVE_SCANS: dict[str, dict] = {}

app = FastAPI(title="DAST Lab Controller")
client = docker.DockerClient(base_url="unix:///var/run/docker.sock")

REPORTS_DIR = Path(os.getenv("REPORTS_DIR", "/reports"))
STATIC_DIR = Path(__file__).parent / "static"

# Domyślne testy przypisane do grup narzędzi/skanerów (gdy kontener jest włączony)
GROUP_TESTS: dict[str, list[dict]] = {}


class RunTestRequest(BaseModel):
    scanner_container: str
    target_group: str
    test_id: str


def _containers_in_group(group: str):
    return client.containers.list(
        all=True,
        filters={"label": ["dast.managed=true", f"dast.group={group}"]},
    )


def _build_groups_list():
    containers = client.containers.list(all=True, filters={"label": "dast.managed=true"})
    groups: dict[str, dict] = {}

    for c in containers:
        group = c.labels.get("dast.group", c.name)
        role = c.labels.get("dast.role", "tool")
        target_url = c.labels.get("dast.target_url")

        entry = groups.setdefault(
            group,
            {
                "group": group,
                "role": role,
                "target_url": target_url,
                "containers": [],
            },
        )
        if target_url and not entry["target_url"]:
            entry["target_url"] = target_url

        entry["containers"].append(
            {
                "id": c.short_id,
                "name": c.name,
                "image": c.image.tags[0] if c.image.tags else c.short_id,
                "status": c.status,
                "labels": c.labels,
            }
        )

    for entry in groups.values():
        statuses = {item["status"] for item in entry["containers"]}
        if statuses == {"running"}:
            entry["state"] = "running"
        elif "running" in statuses:
            entry["state"] = "partial"
        else:
            entry["state"] = "stopped"

    return sorted(groups.values(), key=lambda x: (x["role"], x["group"]))


def _tests_for_container(group: str, labels: dict) -> list[dict]:
    merged_by_id: dict[str, dict] = {
        t["id"]: dict(t) for t in GROUP_TESTS.get(group, [])
    }

    custom_cmd = labels.get("dast.test_cmd")
    if custom_cmd:
        try:
            cmd_list = json.loads(custom_cmd)
            if isinstance(cmd_list, list) and all(isinstance(x, str) for x in cmd_list):
                test_id = labels.get("dast.test_id", f"{group}-custom")
                merged_by_id[test_id] = {
                    "id": test_id,
                    "label": labels.get("dast.test_label", f"{group} — test z etykiety kontenera"),
                    "command_template": cmd_list,
                    "extension": labels.get("dast.test_ext", "txt"),
                }
        except json.JSONDecodeError:
            pass

    return list(merged_by_id.values())


@app.get("/", response_class=HTMLResponse)
def page_home():
    page = STATIC_DIR / "index.html"
    if not page.exists():
        raise HTTPException(status_code=500, detail="Missing index.html")
    return page.read_text(encoding="utf-8")


@app.get("/tests", response_class=HTMLResponse)
def page_tests():
    page = STATIC_DIR / "tests.html"
    if not page.exists():
        raise HTTPException(status_code=500, detail="Missing tests.html")
    return page.read_text(encoding="utf-8")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/groups")
def list_groups():
    return _build_groups_list()


@app.post("/groups/{group}/{action}")
def control_group(group: str, action: Literal["start", "stop"]):
    matched = _containers_in_group(group)
    if not matched:
        raise HTTPException(status_code=404, detail=f"Group '{group}' not found")

    results = []
    for c in matched:
        try:
            if action == "start" and c.status != "running":
                c.start()
            elif action == "stop" and c.status == "running":
                c.stop(timeout=10)
            c.reload()
            results.append({"name": c.name, "status": c.status})
        except APIError as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    return {"group": group, "action": action, "containers": results}


@app.get("/tests/running-options")
def get_running_test_options():
    groups = _build_groups_list()

    # Tylko włączone aplikacje docelowe (role == target i state == running)
    running_targets = [
        {
            "group": g["group"],
            "url": g["target_url"] or f"http://{g['group']}:80",
        }
        for g in groups
        if g["role"] == "target" and g["state"] == "running"
    ]

    # Tylko włączone kontenery narzędzi/skanerów (status == running)
    running_scanners = []
    for g in groups:
        if g["role"] == "target":
            continue
        for c in g["containers"]:
            if c["status"] == "running":
                tests = _tests_for_container(g["group"], c["labels"])
                running_scanners.append(
                    {
                        "container": c["name"],
                        "group": g["group"],
                        "tests": [
                            {"id": t["id"], "label": t["label"]} for t in tests
                        ],
                    }
                )

    return {
        "targets": running_targets,
        "scanners": running_scanners,
    }


@app.post("/tests/run")
def run_test(req: RunTestRequest):
    groups = _build_groups_list()

    target_entry = next(
        (g for g in groups if g["role"] == "target" and g["group"] == req.target_group),
        None,
    )
    if not target_entry or target_entry["state"] != "running":
        raise HTTPException(
            status_code=409,
            detail=f"Cel '{req.target_group}' nie jest uruchomiony. Włącz go na stronie głównej (/).",
        )

    try:
        scanner = client.containers.get(req.scanner_container)
    except NotFound:
        raise HTTPException(status_code=404, detail=f"Kontener '{req.scanner_container}' nie istnieje")

    if scanner.status != "running":
        raise HTTPException(
            status_code=409,
            detail=f"Narzędzie '{req.scanner_container}' nie jest uruchomione. Włącz je na stronie głównej (/).",
        )

    group_name = scanner.labels.get("dast.group", scanner.name)
    available_tests = _tests_for_container(group_name, scanner.labels)
    preset = next((t for t in available_tests if t["id"] == req.test_id), None)
    if not preset:
        raise HTTPException(
            status_code=400,
            detail=f"Test '{req.test_id}' nie jest dostępny dla kontenera '{req.scanner_container}'",
        )

    target_url = target_entry["target_url"] or f"http://{req.target_group}:80"
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    filename = f"{group_name}-{req.target_group}-{timestamp}.{preset['extension']}"
    out_path = str(REPORTS_DIR / filename)

    cmd = [
        part.format(target_url=target_url, out_path=out_path)
        for part in preset["command_template"]
    ]

    with SCAN_LOCK:
        if req.scanner_container in ACTIVE_SCANS:
            raise HTTPException(
                status_code=409,
                detail="Ten skaner już wykonuje test",
            )
        ACTIVE_SCANS[req.scanner_container] = {
            "target_group": req.target_group,
            "test_id": req.test_id,
            "filename": filename,
        }

    try:
        exit_code, output = scanner.exec_run(cmd)
    finally:
        with SCAN_LOCK:
            ACTIVE_SCANS.pop(req.scanner_container, None)

    return {
        "exit_code": exit_code,
        "test_label": preset["label"],
        "target_group": req.target_group,
        "scanner_container": scanner.name,
        "report_path": out_path,
        "logs_tail": output.decode("utf-8", errors="replace")[-4000:],
    }


@app.get("/reports")
def list_reports():
    if not REPORTS_DIR.exists():
        return []
    files = []
    for f in sorted(REPORTS_DIR.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if f.is_file():
            files.append({"name": f.name, "size_bytes": f.stat().st_size})
    return files


@app.get("/reports/{filename}")
def get_report(filename: str):
    safe_name = os.path.basename(filename)
    target = REPORTS_DIR / safe_name
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(target, media_type="text/plain")


EXCLUDED_HEADERS = {
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
}

@app.api_route("/zap", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_zap_root():
    return RedirectResponse(url="/zap/", status_code=307)

@app.api_route("/zap/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_zap(request: Request, path: str = ""):
    target_path = f"/zap/{path}" if path else "/zap/"
    url = f"http://scanner-zap:8080{target_path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"

    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in {"host", "accept-encoding"}
    }
    body = await request.body()

    try:
        async with httpx.AsyncClient(timeout=30.0) as client_http:
            upstream = await client_http.request(
                method=request.method,
                url=url,
                headers=headers,
                content=body,
                follow_redirects=False,
            )
        resp_headers = {}
        for k, v in upstream.headers.items():
            if k.lower() in EXCLUDED_HEADERS:
                continue
            if k.lower() == "location" and v.startswith("http://scanner-zap:8080"):
                v = v.removeprefix("http://scanner-zap:8080") or "/zap/"
            resp_headers[k] = v
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=resp_headers,
        )
    except httpx.RequestError:
        return JSONResponse(
            status_code=503,
            content={"detail": "Kontener ZAP (scanner-zap) jest wyłączony lub jeszcze startuje."},
        )


@app.websocket("/zap/{path:path}")
async def proxy_zap_ws(websocket: WebSocket, path: str = ""):
    target_path = f"/zap/{path}" if path else "/zap/"
    ws_url = f"ws://scanner-zap:8080{target_path}"
    if websocket.url.query:
        ws_url = f"{ws_url}?{websocket.url.query}"

    proto_header = websocket.headers.get("sec-websocket-protocol")
    subprotocols = [p.strip() for p in proto_header.split(",") if p.strip()] if proto_header else None
    origin = websocket.headers.get("origin")

    try:
        async with websockets.connect(
            ws_url,
            subprotocols=subprotocols,
            origin=origin,
            max_size=None,
        ) as upstream_ws:
            await websocket.accept(subprotocol=upstream_ws.subprotocol)

            async def client_to_upstream():
                while True:
                    msg = await websocket.receive()
                    if msg["type"] == "websocket.disconnect":
                        break
                    if msg.get("text") is not None:
                        await upstream_ws.send(msg["text"])
                    elif msg.get("bytes") is not None:
                        await upstream_ws.send(msg["bytes"])

            async def upstream_to_client():
                async for msg in upstream_ws:
                    if isinstance(msg, bytes):
                        await websocket.send_bytes(msg)
                    else:
                        await websocket.send_text(msg)

            done, pending = await asyncio.wait(
                [
                    asyncio.create_task(client_to_upstream()),
                    asyncio.create_task(upstream_to_client()),
                ],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                if not task.cancelled():
                    task.exception()
    except (WebSocketDisconnect, websockets.exceptions.WebSocketException, OSError):
        try:
            await websocket.close(code=1011)
        except Exception:
            pass