#!/usr/bin/env bash
set -euo pipefail

PANEL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$PANEL_DIR/.." && pwd)"

ACTION="up"
if [ $# -gt 0 ]; then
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
  esac
fi

CRAPI_DIR="${1:-${CRAPI_DIR:-$ROOT_DIR/crAPI-main}}"
CRAPI_DOCKER_DIR="$CRAPI_DIR/deploy/docker"
SPECS_DIR="$PANEL_DIR/api-specs"
REPORTS_DIR="$PANEL_DIR/reports"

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

ensure_podman_socket() {
  local sock="$XDG_RUNTIME_DIR/podman/podman.sock"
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
    echo "Uwaga: nie znaleziono katalogu crAPI pod '$CRAPI_DIR' — pomijam kopiowanie specyfikacji." >&2
  fi
}

cleanup_foreign_crapi_containers() {
  local name proj
  for name in "${CRAPI_CONTAINERS[@]}"; do
    if podman container exists "$name" >/dev/null 2>&1; then
      proj="$(podman inspect --format '{{index .Config.Labels "io.podman.compose.project"}}' "$name" 2>/dev/null || true)"
      if [ "$proj" != "crapi" ]; then
        echo "Usuwanie starego kontenera '$name' (projekt: '${proj:-brak}') przed startem crAPI..."
        podman rm -f "$name" >/dev/null
      fi
    fi
  done
}

case "$ACTION" in
  up)
    ensure_podman_socket
    sync_crapi_specs

    echo "[1/2] Uruchamianie panelu, Juice Shop oraz skanerów..."
    (cd "$PANEL_DIR" && podman compose up -d --build)

    podman network exists dast-net || podman network create dast-net

    if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
      cleanup_foreign_crapi_containers
      echo "[2/2] Uruchamianie crAPI i podłączanie do sieci dast-net..."
      (cd "$CRAPI_DOCKER_DIR" && podman compose -p crapi up -d)
    else
      echo "Błąd: nie znaleziono pliku '$CRAPI_DOCKER_DIR/docker-compose.yml'." >&2
      exit 1
    fi

    echo ""
    echo "Wszystko uruchomione:"
    echo "  Panel DAST:  http://127.0.0.1:8000"
    echo "  OWASP ZAP:   http://127.0.0.1:8000/zap/ (lub http://127.0.0.1:8080/zap/)"
    echo "  crAPI Web:   http://127.0.0.1:8888"
    echo "  MailHog:     http://127.0.0.1:8025"
    echo ""
    echo "Uwaga: ZAP (Webswing) oraz mikroserwisy crAPI potrzebują ok. 15-60s na pełny start."
    ;;

  down)
    if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
      echo "[1/2] Zatrzymywanie crAPI..."
      (cd "$CRAPI_DOCKER_DIR" && podman compose -p crapi down)
    fi
    echo "[2/2] Zatrzymywanie panelu i skanerów..."
    (cd "$PANEL_DIR" && podman compose down)
    ;;

  status)
    echo "=== Panel i skanery ==="
    (cd "$PANEL_DIR" && podman compose ps)
    if [ -f "$CRAPI_DOCKER_DIR/docker-compose.yml" ]; then
      echo ""
      echo "=== crAPI ==="
      (cd "$CRAPI_DOCKER_DIR" && podman compose -p crapi ps)
    fi
    ;;
esac
