import asyncio
import json
import os
import time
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
LAST_SCAN_LOGS: dict[str, dict] = {}
MAX_LOG_CHARS = 65536

app = FastAPI(title="DAST Lab Controller")
client = docker.DockerClient(base_url="unix:///var/run/docker.sock")

REPORTS_DIR = Path(os.getenv("REPORTS_DIR", "/reports"))
STATIC_DIR = Path(__file__).parent / "static"

# Domyślne testy przypisane do grup narzędzi/skanerów (gdy kontener jest włączony)
GROUP_TESTS: dict[str, list[dict]] = {
    "zap": [
        {
            "id": "zap-baseline",
            "label": "OWASP ZAP — Baseline Scan (spider + pasywny)",
            "command_template": [
                "sh",
                "-c",
                "mkdir -p /zap/wrk && rm -f /zap/wrk/zap-report.html && zap-baseline.py -t \"$1\" -I -r zap-report.html; rc=$?; if [ -f /zap/wrk/zap-report.html ]; then cp -f /zap/wrk/zap-report.html \"$2\"; fi; exit $rc",
                "_",
                "{target_url}",
                "{out_path}",
            ],
            "extension": "html",
        },
        {
            "id": "zap-full-scan",
            "label": "OWASP ZAP — Full Active Scan (spider + ataki aktywne)",
            "command_template": [
                "sh",
                "-c",
                "mkdir -p /zap/wrk && rm -f /zap/wrk/zap-report.html && zap-full-scan.py -t \"$1\" -I -r zap-report.html; rc=$?; if [ -f /zap/wrk/zap-report.html ]; then cp -f /zap/wrk/zap-report.html \"$2\"; fi; exit $rc",
                "_",
                "{target_url}",
                "{out_path}",
            ],
            "extension": "html",
        },
        {
            "id": "zap-api-crapi",
            "label": "OWASP ZAP — API Scan (OpenAPI crAPI)",
            "command_template": [
                "sh",
                "-c",
                "mkdir -p /zap/wrk && rm -f /zap/wrk/zap-report.html && zap-api-scan.py -t /zap/specs/crapi-openapi-spec.json -f openapi -I -r zap-report.html; rc=$?; if [ -f /zap/wrk/zap-report.html ]; then cp -f /zap/wrk/zap-report.html \"$2\"; fi; exit $rc",
                "_",
                "{target_url}",
                "{out_path}",
            ],
            "extension": "html",
        },
    ]
}


class RunTestRequest(BaseModel):
    scanner_container: str
    target_group: str
    test_id: str
    auth_header: str | None = None


def _parse_auth_header(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    cleaned = raw.replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        return None
    if ":" in cleaned:
        name, value = cleaned.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or not value:
            return None
        return name, value
    if cleaned.lower().startswith("bearer "):
        return "Authorization", cleaned
    return "Cookie", cleaned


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
        public_url = c.labels.get("dast.public_url")
        config_url = c.labels.get("dast.config_url")
        config_label = c.labels.get("dast.config_label")

        entry = groups.setdefault(
            group,
            {
                "group": group,
                "role": role,
                "target_url": target_url,
                "public_url": public_url,
                "config_url": config_url,
                "config_label": config_label,
                "containers": [],
            },
        )
        if target_url and not entry["target_url"]:
            entry["target_url"] = target_url
        if public_url and not entry["public_url"]:
            entry["public_url"] = public_url
        if config_url and not entry["config_url"]:
            entry["config_url"] = config_url
        if config_label and not entry["config_label"]:
            entry["config_label"] = config_label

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


def _start_order(container) -> int:
    try:
        return int(container.labels.get("dast.start_order", "50"))
    except ValueError:
        return 50


def _set_group_state(group: str, action: Literal["start", "stop"]) -> list[dict]:
    matched = _containers_in_group(group)
    if not matched:
        raise HTTPException(status_code=404, detail=f"Group '{group}' not found")

    ordered = sorted(matched, key=_start_order, reverse=(action == "stop"))
    results = []
    prev_order = None
    for c in ordered:
        order = _start_order(c)
        if action == "start" and prev_order is not None and order != prev_order:
            time.sleep(2)
        prev_order = order
        try:
            if action == "start" and c.status != "running":
                c.start()
            elif action == "stop" and c.status == "running":
                c.stop(timeout=10)
            c.reload()
            results.append({"name": c.name, "status": c.status})
        except APIError as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    return results


@app.post("/groups/{group}/{action}")
def control_group(group: str, action: Literal["start", "stop"]):
    results = _set_group_state(group, action)
    return {"group": group, "action": action, "containers": results}


@app.post("/targets/{group}/solo")
def solo_target(group: str):
    groups = _build_groups_list()
    target_groups = [g for g in groups if g["role"] == "target"]
    selected = next((g for g in target_groups if g["group"] == group), None)
    if not selected:
        raise HTTPException(status_code=404, detail=f"Target group '{group}' not found")

    stopped = []
    for g in target_groups:
        if g["group"] != group and g["state"] != "stopped":
            stopped.append({"group": g["group"], "containers": _set_group_state(g["group"], "stop")})

    started = _set_group_state(group, "start")
    return {"active_target": group, "stopped_targets": stopped, "started": started}


def _get_active_scans_snapshot() -> list[dict]:
    now = time.time()
    with SCAN_LOCK:
        scans = []
        for item in ACTIVE_SCANS.values():
            entry = {k: v for k, v in item.items() if k not in ("started_ts", "logs")}
            entry["elapsed_seconds"] = max(0, int(now - item.get("started_ts", now)))
            scans.append(entry)
        return scans


@app.get("/tests/active")
def get_active_tests():
    return {"active_scans": _get_active_scans_snapshot()}


@app.get("/tests/active/{scanner_container}/logs")
def get_active_scan_logs(scanner_container: str):
    now = time.time()
    with SCAN_LOCK:
        active = ACTIVE_SCANS.get(scanner_container)
        if active:
            return {
                "running": True,
                "scanner_container": active["scanner_container"],
                "target_group": active["target_group"],
                "test_label": active["test_label"],
                "filename": active["filename"],
                "elapsed_seconds": max(0, int(now - active.get("started_ts", now))),
                "logs": active.get("logs", ""),
            }
        last = LAST_SCAN_LOGS.get(scanner_container)
        if last:
            return dict(last)
    raise HTTPException(status_code=404, detail=f"Brak logów dla '{scanner_container}'")


@app.get("/tests/running-options")
def get_running_test_options():
    groups = _build_groups_list()

    # Tylko włączone aplikacje docelowe (role == target i state == running)
    running_targets = [
        {
            "group": g["group"],
            "url": g["target_url"] or f"http://{g['group']}:80",
            "public_url": g.get("public_url"),
            "config_url": g.get("config_url"),
            "config_label": g.get("config_label"),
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
        "active_scans": _get_active_scans_snapshot(),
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
    auth_pair = _parse_auth_header(req.auth_header)
    auth_suffix = "-auth" if auth_pair else ""

    tool_dir = REPORTS_DIR / group_name
    tool_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    if preset["extension"] == "dir":
        rel_name = f"{group_name}/{group_name}-{req.target_group}{auth_suffix}-{timestamp}"
        out_target = REPORTS_DIR / rel_name
        out_target.mkdir(parents=True, exist_ok=True)
    else:
        rel_name = f"{group_name}/{group_name}-{req.target_group}{auth_suffix}-{timestamp}.{preset['extension']}"
        out_target = REPORTS_DIR / rel_name
    out_path = out_target.as_posix()

    cmd = [
        part.format(target_url=target_url, out_path=out_path)
        for part in preset["command_template"]
    ]
    exec_env: dict[str, str] = {"PYTHONUNBUFFERED": "1"}
    if auth_pair:
        hdr_name, hdr_val = auth_pair
        if group_name in ("nuclei", "wapiti"):
            cmd.extend(["-H", f"{hdr_name}: {hdr_val}"])
        elif group_name == "nikto" and hdr_name.lower() == "cookie":
            cmd.extend(["-Option", f"STATIC-COOKIE={hdr_val}"])
        elif group_name == "zap":
            exec_env["ZAP_AUTH_HEADER"] = hdr_name
            exec_env["ZAP_AUTH_HEADER_VALUE"] = hdr_val

    with SCAN_LOCK:
        if req.scanner_container in ACTIVE_SCANS:
            raise HTTPException(
                status_code=409,
                detail="Ten skaner już wykonuje test",
            )
        busy_target = next(
            (s for s in ACTIVE_SCANS.values() if s["target_group"] == req.target_group),
            None,
        )
        if busy_target:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Na aplikacji '{req.target_group}' trwa już test "
                    f"({busy_target['scanner_container']}: {busy_target['test_label']}). "
                    f"Poczekaj na jego zakończenie, aby skanery sobie nie przeszkadzały."
                ),
            )
        ACTIVE_SCANS[req.scanner_container] = {
            "scanner_container": req.scanner_container,
            "scanner_group": group_name,
            "target_group": req.target_group,
            "target_url": target_url,
            "test_id": req.test_id,
            "test_label": preset["label"],
            "filename": rel_name,
            "started_at": datetime.now().isoformat(timespec="seconds"),
            "started_ts": time.time(),
            "logs": "",
        }

    chunks: list[str] = []
    exit_code = 1
    try:
        exec_obj = client.api.exec_create(
            scanner.id,
            cmd,
            stdout=True,
            stderr=True,
            tty=False,
            environment=exec_env,
        )
        stream = client.api.exec_start(exec_obj["Id"], stream=True, demux=False)
        for raw in stream:
            text = raw.decode("utf-8", errors="replace")
            chunks.append(text)
            with SCAN_LOCK:
                if req.scanner_container in ACTIVE_SCANS:
                    buf = ACTIVE_SCANS[req.scanner_container]["logs"] + text
                    if len(buf) > MAX_LOG_CHARS:
                        buf = buf[-MAX_LOG_CHARS:]
                    ACTIVE_SCANS[req.scanner_container]["logs"] = buf
        inspect_res = client.api.exec_inspect(exec_obj["Id"])
        exit_code = inspect_res.get("ExitCode", 0)
    finally:
        now_finish = time.time()
        with SCAN_LOCK:
            finished_entry = ACTIVE_SCANS.pop(req.scanner_container, None)
            if finished_entry:
                LAST_SCAN_LOGS[req.scanner_container] = {
                    "running": False,
                    "scanner_container": finished_entry["scanner_container"],
                    "target_group": finished_entry["target_group"],
                    "test_label": finished_entry["test_label"],
                    "filename": finished_entry["filename"],
                    "elapsed_seconds": max(0, int(now_finish - finished_entry.get("started_ts", now_finish))),
                    "finished_at": datetime.now().isoformat(timespec="seconds"),
                    "logs": finished_entry.get("logs", ""),
                }

    full_output = "".join(chunks)
    return {
        "exit_code": exit_code,
        "test_label": preset["label"],
        "target_group": req.target_group,
        "scanner_container": scanner.name,
        "report_path": out_path,
        "logs_tail": full_output[-4000:],
    }


def _resolve_report_path(rel_path: str) -> Path:
    base = REPORTS_DIR.resolve()
    clean = rel_path.strip().lstrip("/")
    if not clean:
        raise HTTPException(status_code=400, detail="Brak ścieżki raportu")
    candidate = (base / clean).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        raise HTTPException(status_code=400, detail="Nieprawidłowa ścieżka raportu")
    if not candidate.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return candidate


def _file_node(file_path: Path, base: Path) -> dict:
    return {
        "type": "file",
        "name": file_path.name,
        "path": file_path.relative_to(base).as_posix(),
        "size_bytes": file_path.stat().st_size,
        "ext": file_path.suffix.lower(),
    }


def _dir_node(dir_path: Path, base: Path, sort_children_by_mtime: bool = False) -> dict:
    entries = list(dir_path.iterdir())
    dirs = [e for e in entries if e.is_dir()]
    files = [e for e in entries if e.is_file()]

    if sort_children_by_mtime:
        dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        files.sort(key=lambda p: (0 if p.name.lower() == "index.md" else 1, -p.stat().st_mtime, p.name.lower()))
    else:
        dirs.sort(key=lambda p: p.name.lower())
        files.sort(key=lambda p: (0 if p.name.lower() == "index.md" else 1, p.name.lower()))

    children = [_dir_node(d, base, sort_children_by_mtime=False) for d in dirs] + [
        _file_node(f, base) for f in files
    ]
    has_index = (dir_path / "index.md").is_file()
    return {
        "type": "dir",
        "name": dir_path.name,
        "path": dir_path.relative_to(base).as_posix(),
        "has_index_md": has_index,
        "children": children,
    }


def _build_reports_tree() -> list[dict]:
    if not REPORTS_DIR.exists():
        return []
    base = REPORTS_DIR.resolve()
    entries = list(base.iterdir())
    tool_order = {"zap": 0, "nuclei": 1, "nikto": 2, "wapiti": 3}

    dirs = sorted(
        (e for e in entries if e.is_dir()),
        key=lambda p: (tool_order.get(p.name.lower(), 50), p.name.lower()),
    )
    tree = [_dir_node(d, base, sort_children_by_mtime=True) for d in dirs]

    legacy_files = sorted(
        (e for e in entries if e.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if legacy_files:
        tree.append(
            {
                "type": "dir",
                "name": "starsze-raporty",
                "path": "__legacy__",
                "has_index_md": False,
                "children": [_file_node(f, base) for f in legacy_files],
            }
        )
    return tree


@app.get("/reports")
def list_reports():
    return {"tree": _build_reports_tree()}


@app.get("/reports/{rel_path:path}")
def get_report(rel_path: str):
    target = _resolve_report_path(rel_path)
    if target.is_dir():
        idx = target / "index.md"
        if idx.is_file():
            target = idx
        else:
            raise HTTPException(status_code=404, detail="Report file not found")
    suffix = target.suffix.lower()
    if suffix in (".html", ".htm"):
        media_type = "text/html"
    elif suffix == ".md":
        media_type = "text/markdown; charset=utf-8"
    elif suffix == ".json":
        media_type = "application/json"
    else:
        media_type = "text/plain; charset=utf-8"
    return FileResponse(target, media_type=media_type)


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
        response = Response(
            content=upstream.content,
            status_code=upstream.status_code,
        )
        for k, v in upstream.headers.multi_items():
            if k.lower() in EXCLUDED_HEADERS:
                continue
            if k.lower() == "location":
                for prefix in ("http://scanner-zap:8080", "http://127.0.0.1:8080", "http://localhost:8080"):
                    if v.startswith(prefix):
                        v = v.removeprefix(prefix) or "/zap/"
                        break
            response.headers.append(k, v)
        return response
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
    extra_hdrs = {}
    cookie = websocket.headers.get("cookie")
    if cookie:
        extra_hdrs["Cookie"] = cookie

    try:
        async with websockets.connect(
            ws_url,
            subprotocols=subprotocols,
            origin=origin,
            additional_headers=extra_hdrs or None,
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