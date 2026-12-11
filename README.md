# PBLCyberSec

Lokalne środowisko laboratoryjne do automatycznego uruchamiania i porównywania klasycznych skanerów bezpieczeństwa (DAST) na celowo podatnych aplikacjach webowych oraz API.

Wszystkie kontenery pracują we wspólnej sieci `dast-net` i są zarządzane z jednego panelu WWW (`http://127.0.0.1:8000`).

---

## 1. Zawartość środowiska

### Aplikacje testowe (cele)
* **DVWA** (`dvwa`) — klasyczna aplikacja PHP/MySQL z poziomami zabezpieczeń (`low`, `medium`, `high`, `impossible`).
* **OWASP Juice Shop** (`juice-shop`) — aplikacja SPA (Angular + Node.js/Express + SQLite).
* **OWASP WebGoat** (`webgoat`) — aplikacja edukacyjna w Javie (Spring Boot) wraz z pomocniczym serwisem WebWolf.
* **OWASP crAPI** (`crapi`) — aplikacja mikroserwisowa REST API (Java, Python, Go, PostgreSQL, MongoDB, ChromaDB, MailHog).
* **OWASP PyGoat** (`pygoat`) — aplikacja w Pythonie (Django) z laboratoriami podzielonymi według OWASP Top 10 (aplikacja spoza katalogu bazowego).

### Narzędzia skanujące
* **OWASP ZAP** (`scanner-zap`) — `zap-baseline.py`, `zap-full-scan.py`, `zap-api-scan.py` (OpenAPI dla crAPI), raporty `.html`.
* **Nuclei** (`scanner-nuclei`) — skan szablonów (`cve,exposure,misconfig`) z eksportem katalogowym Markdown (`-me` -> `index.md` + podpliki `.md`).
* **Nikto** (`scanner-nikto`) — skan serwera WWW z raportem `.html`.
* **Wapiti** (`scanner-wapiti`) — skaner black-box w Pythonie z raportem `.json`.

---

## 2. Wymagania wstępne

* **Podman** (z włączoną maszyną na Windows: `podman machine start`) lub **Docker** wraz z obsługą polecenia `compose`.
* Windows PowerShell 5.1 / PowerShell 7+ (dla `start.ps1`) albo Bash / WSL / Linux (dla `start.sh`).

---

## 3. Uruchamianie i zatrzymywanie

### Windows (PowerShell)

W katalogu głównym repozytorium (`PBLCyberSec`):

```powershell
# Uruchomienie całego środowiska (panel + wszystkie aplikacje + skanery)
.\start.ps1

# Uruchomienie samego panelu i skanerów (aplikacje można włączyć później w panelu WWW)
.\start.ps1 -Target none

# Uruchomienie panelu i skanerów wraz z jedną wybraną aplikacją
.\start.ps1 -Target dvwa
.\start.ps1 -Target juice-shop
.\start.ps1 -Target webgoat
.\start.ps1 -Target pygoat
.\start.ps1 -Target crapi

# Sprawdzenie statusu kontenerów
.\start.ps1 status

# Zatrzymanie wybranej aplikacji lub całego środowiska
.\start.ps1 down -Target dvwa
.\start.ps1 down
```

### Linux / WSL (Bash)

```bash
# Nadanie uprawnień wykonywania (jednorazowo)
chmod +x start.sh panel/start.sh

# Uruchomienie całości lub tylko wybranej aplikacji
./start.sh
./start.sh up --target none
./start.sh up --target dvwa
./start.sh up --target juice-shop
./start.sh up --target webgoat
./start.sh up --target pygoat
./start.sh up --target crapi

# Sprawdzenie statusu oraz zatrzymanie
./start.sh status
./start.sh down --target dvwa
./start.sh down
```

Uwaga: Pierwsze pobranie obrazów oraz start mikroserwisów crAPI i kontenera ZAP może zająć kilkadziesiąt sekund.

---

## 4. Adresy lokalne

| Usługa | Adres główny | Strona konfiguracyjna / pomocnicza |
| :--- | :--- | :--- |
| **Panel DAST** | `http://127.0.0.1:8000` | `http://127.0.0.1:8000/tests` |
| **DVWA** | `http://127.0.0.1:4280` | `http://127.0.0.1:4280/setup.php` (Setup / Reset DB) |
| **OWASP Juice Shop** | `http://127.0.0.1:3000` | `http://127.0.0.1:3000/#/score-board` (Score Board) |
| **OWASP WebGoat** | `http://127.0.0.1:8081/WebGoat` | `http://127.0.0.1:9090/WebWolf` (WebWolf) |
| **OWASP crAPI** | `http://127.0.0.1:8888` | `http://127.0.0.1:8025` (MailHog) |
| **OWASP PyGoat** | `http://127.0.0.1:8001` | — |

---

## 5. Obsługa panelu WWW

### Zakładka „Kontenery (Start/Stop)” (`/`)
1. W sekcji **Aplikacje do testowania (cele)** oraz **Narzędzia / skanery** możesz ręcznie włączać i wyłączać wybrane grupy kontenerów.
2. Przycisk **Uruchom tylko tę** przy wybranej aplikacji zatrzymuje pozostałe cele i uruchamia wyłącznie wskazaną aplikację (wraz z jej bazami danych we właściwej kolejności).
3. Dla uruchomionych aplikacji widoczne są przyciski **Przejdź do strony** oraz linki do stron pomocniczych/konfiguracyjnych (np. `Setup / Reset DB` w DVWA w celu utworzenia bazy danych i zalogowania się przed skanem).

### Zakładka „Testy i raporty” (`/tests`)
1. Wybierz włączoną **aplikację docelową**, **narzędzie** oraz **test**.
2. **(Opcjonalnie) Nagłówek sesji / autoryzacji:**
   * Pole pozostawione puste uruchamia skan bez uwierzytelnienia.
   * Jeśli chcesz przeprowadzić skan uwierzytelniony (np. DVWA na poziomie `security=low`, WebGoat lub crAPI z tokenem JWT), zaloguj się w przeglądarce przez przycisk **Przejdź do strony** i wklej w pole:
     * samo ciasteczko, np. `PHPSESSID=...; security=low` (zostanie wysłane jako nagłówek `Cookie`),
     * albo pełny nagłówek, np. `Cookie: ...` lub `Authorization: Bearer ...`.
   * Wartość jest zapamiętywana w przeglądarce osobno dla każdej aplikacji, a wygenerowany raport otrzymuje dopisek `-auth` w nazwie.
3. Kliknij **Uruchom test**.
   * Panel blokuje równoległe uruchamianie dwóch skanów na tej samej aplikacji, aby narzędzia nie zakłócały sobie wyników.
   * W sekcji **Aktywne testy (na żywo)** widać aktualnie trwający skan, czas jego pracy oraz przycisk **Konsola na żywo**, który pokazuje bieżące wyjście skanera (podgląd utrzymuje się także po przejściu na zakładkę `/` i powrocie na `/tests`).
4. Wygenerowane raporty trafiają do `panel/reports/<narzędzie>/` i są widoczne w drzewie po lewej stronie:
   * raporty **Nuclei** renderują się z `index.md` wraz z klikalnymi linkami do poszczególnych znalezisk i przyciskiem powrotu do `index.md`,
   * raporty **ZAP** i **Nikto** (`.html`) wyświetlają się bezpośrednio w podglądzie lub w nowej karcie,
   * raporty **Wapiti** (`.json`) i starsze pliki `.jsonl` są prezentowane w formie czytelnej listy podatności (z możliwością przełączenia na widok surowy).

---

## 6. Zasady bezpieczeństwa

Środowisko zawiera celowo podatne aplikacje i powinno być uruchamiane wyłącznie lokalnie (`127.0.0.1`). Nie należy wystawiać portów kontenerów do sieci zewnętrznej ani używać skanerów przeciwko obcym adresom bez zgody ich właścicieli.
