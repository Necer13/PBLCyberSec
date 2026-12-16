#!/usr/bin/env bash
set -euo pipefail

PANEL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$PANEL_DIR/.." && pwd)"

usage() {
  cat <<EOF
Użycie:
  $(basename "$0") [up|start|down|stop|status|ps] [--target <all|none|juice-shop|crapi|dvwa|webgoat|pygoat>] [CRAPI_DIR]

Przykłady:
  $(basename "$0")
  $(basename "$0") up --target dvwa
  $(basename "$0") up --target crapi
  $(basename "$0") down --target crapi
  $(basename "$0") status
EOF
}

ACTION="up"
TARGET="all"
POSITIONAL=()

while [ $# -gt 0 ]; do
  case "$1" in
    up|start)
      ACTION="up"
      shift
      ;;
    down|stop)
      ACTION="down"
      shift
      ;;
    status|ps)
      ACTION="status"
      shift
      ;;
    --target|-t|-Target)
      TARGET="${2:?Brak wartości dla $1}"
      shift 2
      ;;
    --target=*)
      TARGET="${1#*=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

case "$TARGET" in
  all|none|juice-shop|crapi|dvwa|webgoat|pygoat) ;;
  *)
    echo "Błąd: nieznana wartość --target '$TARGET' (dozwolone: all, none, juice-shop, crapi, dvwa, webgoat, pygoat)." >&2
    exit 1
    ;;
esac

CRAPI_DIR="${POSITIONAL[0]:-${CRAPI_DIR:-$ROOT_DIR/crAPI-main}}"
CRAPI_DOCKER_DIR="$CRAPI_DIR/deploy/docker"
SPECS_DIR="$PANEL_DIR/api-specs"
REPORTS_DIR="$PANEL_DIR/reports"
BASE_SERVICES=(panel scanner-nuclei scanner-nikto scanner-zap scanner-wapiti scanner-strix)

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

CRAPI_CONTAINERS=(
  postgresdb
  mongodb
  chromadb
  mailhog
  api.mypremiumdealership.com
  crapi-identity
  crapi-community
  crapi-workshop
  crapi-chatbot
  crapi-web
)

detect_engine() {
  if command -v podman >/dev/null 2>&1; then
    echo "podman"
  elif command -v docker >/dev/null 2>&1; then
    echo "docker"
  else
    echo "Błąd: nie znaleziono ani 'podman', ani 'docker' w PATH." >&2
    exit 1
  fi
}

ENGINE="$(detect_engine)"

ensure_container_socket() {
  if [ "$ENGINE" = "podman" ]; then
    local sock="${PODMAN_SOCK:-$XDG_RUNTIME_DIR/podman/podman.sock}"
    if [ ! -S "$sock" ]; then
      if command -v systemctl >/dev/null 2>&1; then
        echo "Uruchamianie podman.socket..."
        systemctl --user start podman.socket || true
      fi
    fi
    if [ ! -S "$sock" ]; then
      echo "Uwaga: brak gniazda Podman pod '$sock'. Panel może nie móc sterować kontenerami." >&2
      echo "Uruchom ręcznie: systemctl --user enable --now podman.socket" >&2
    fi
    export PODMAN_SOCK="$sock"
  else
    export PODMAN_SOCK="${PODMAN_SOCK:-/var/run/docker.sock}"
  fi
}

ensure_dast_network() {
  if [ "$ENGINE" = "podman" ]; then
    podman network exists dast-net || podman network create dast-net >/dev/null
  else
    if ! docker network inspect dast-net >/dev/null 2>&1; then
      docker network create dast-net >/dev/null
    fi
  fi
}

sync_crapi_specs() {
  mkdir -p "$SPECS_DIR" "$REPORTS_DIR"
  if [ -d "$CRAPI_DIR" ]; then
    [ -f "$CRAPI_DIR/openapi-spec/crapi-openapi-spec.json" ] && \
      cp -f "$CRAPI_DIR/openapi-spec/crapi-openapi-spec.json" "$SPECS_DIR/"
    [ -f "$CRAPI_DIR/openapi-spec/crapi-openapi-spec-original.json" ] && \
      cp -f "$CRAPI_DIR/openapi-spec/crapi-openapi-spec-original.json" "$SPECS_DIR/"
    [ -f "$CRAPI_DIR/postman_collections/crAPI.postman_collection.json" ] && \
      cp -f "$CRAPI_DIR/postman_collections/crAPI.postman_collection.json" "$SPECS_DIR/"
  else
    echo "Uwaga: nie znaleziono katalogu crAPI pod '$CRAPI_DIR' - pomijam kopiowanie specyfikacji." >&2
  fi
}

cleanup_foreign_crapi_containers() {
  local name proj
  for name in "${CRAPI_CONTAINERS[@]}"; do
    if [ "$ENGINE" = "podman" ]; then
      if podman container exists "$name" >/dev/null 2>&1; then
        proj="$(podman inspect --format '{{index .Config.Labels "io.podman.compose.project"}}' "$name" 2>/dev/null || true)"
        if [ "$proj" != "crapi" ]; then
          echo "Usuwanie starego kontenera '$name' (projekt: '${proj:-brak}') przed startem crAPI..."
          podman rm -f "$name" >/dev/null
        fi
      fi
    else
      if [ -n "$(docker ps -aq -f "name=^${name}$" 2>/dev/null || true)" ]; then
        proj="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$name" 2>/dev/null || true)"
        if [ "$proj" != "crapi" ]; then
          echo "Usuwanie starego kontenera '$name' (projekt: '${proj:-brak}') przed startem crAPI..."
          docker rm -f "$name" >/dev/null
        fi
      fi
    fi
  done
}

run_crapi_up() {
  if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
    cleanup_foreign_crapi_containers
    echo "[2/2] Uruchamianie crAPI i podłączanie do sieci dast-net..."
    (cd "$CRAPI_DOCKER_DIR" && TLS_ENABLED=false "$ENGINE" compose -p crapi up -d)
  else
    echo "Błąd: nie znaleziono pliku '$CRAPI_DOCKER_DIR/docker-compose.yml'." >&2
    exit 1
  fi
}

case "$ACTION" in
  up)
    ensure_container_socket
    sync_crapi_specs
    ensure_dast_network

    case "$TARGET" in
      none)
        echo "[1/1] Uruchamianie panelu oraz skanerów (bez aplikacji docelowych)..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}")
        ;;
      juice-shop)
        echo "[1/1] Uruchamianie panelu, skanerów oraz samego Juice Shop..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}" target-juice-shop)
        ;;
      dvwa)
        echo "[1/1] Uruchamianie panelu, skanerów oraz samego DVWA..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}" target-dvwa-db target-dvwa)
        ;;
      webgoat)
        echo "[1/1] Uruchamianie panelu, skanerów oraz samego WebGoat..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}" target-webgoat)
        ;;
      pygoat)
        echo "[1/1] Uruchamianie panelu, skanerów oraz samego PyGoat..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}" target-pygoat)
        ;;
      crapi)
        echo "[1/2] Uruchamianie panelu oraz skanerów (bez innych celów)..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build "${BASE_SERVICES[@]}")
        run_crapi_up
        ;;
      all)
        echo "[1/2] Uruchamianie panelu, aplikacji webowych oraz skanerów..."
        (cd "$PANEL_DIR" && "$ENGINE" compose up -d --build)
        run_crapi_up
        ;;
    esac

    echo ""
    echo "Uruchomiono (silnik: $ENGINE, tryb celu: $TARGET):"
    echo "  Panel DAST:  http://127.0.0.1:8000"
    echo "  OWASP ZAP:   http://127.0.0.1:8000/zap/ (lub http://127.0.0.1:8080/zap/)"
    if [ "$TARGET" = "all" ] || [ "$TARGET" = "dvwa" ]; then
      echo "  DVWA:        http://127.0.0.1:4280"
    fi
    if [ "$TARGET" = "all" ] || [ "$TARGET" = "webgoat" ]; then
      echo "  WebGoat:     http://127.0.0.1:8081/WebGoat"
      echo "  WebWolf:     http://127.0.0.1:9090/WebWolf"
    fi
    if [ "$TARGET" = "all" ] || [ "$TARGET" = "pygoat" ]; then
      echo "  PyGoat:      http://127.0.0.1:8001"
    fi
    if [ "$TARGET" = "all" ] || [ "$TARGET" = "crapi" ]; then
      echo "  crAPI Web:   http://127.0.0.1:8888"
      echo "  MailHog:     http://127.0.0.1:8025"
    fi
    echo ""
    echo "Uwaga: ZAP (Webswing) oraz mikroserwisy crAPI potrzebują ok. 15-60s na pełny start."
    ;;

  down)
    case "$TARGET" in
      juice-shop)
        echo "Zatrzymywanie samego Juice Shop..."
        (cd "$PANEL_DIR" && "$ENGINE" compose stop target-juice-shop)
        ;;
      dvwa)
        echo "Zatrzymywanie samego DVWA..."
        (cd "$PANEL_DIR" && "$ENGINE" compose stop target-dvwa target-dvwa-db)
        ;;
      webgoat)
        echo "Zatrzymywanie samego WebGoat..."
        (cd "$PANEL_DIR" && "$ENGINE" compose stop target-webgoat)
        ;;
      pygoat)
        echo "Zatrzymywanie samego PyGoat..."
        (cd "$PANEL_DIR" && "$ENGINE" compose stop target-pygoat)
        ;;
      crapi)
        if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
          echo "Zatrzymywanie samego crAPI..."
          (cd "$CRAPI_DOCKER_DIR" && "$ENGINE" compose -p crapi down)
        fi
        ;;
      *)
        if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
          echo "[1/2] Zatrzymywanie crAPI..."
          (cd "$CRAPI_DOCKER_DIR" && "$ENGINE" compose -p crapi down)
        fi
        echo "[2/2] Zatrzymywanie panelu i skanerów..."
        (cd "$PANEL_DIR" && "$ENGINE" compose down)
        ;;
    esac
    ;;

  status)
    echo "=== Panel i skanery ($ENGINE) ==="
    (cd "$PANEL_DIR" && "$ENGINE" compose ps)
    if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
      echo ""
      echo "=== crAPI ($ENGINE) ==="
      (cd "$CRAPI_DOCKER_DIR" && "$ENGINE" compose -p crapi ps)
    fi
    ;;
esac
