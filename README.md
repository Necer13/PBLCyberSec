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
* **Strix AI** (`scanner-strix`) — autonomiczny agent pentestingowy oparty o LLM (`strix-agent`), obsługujący zarówno zewnętrzne API (bezpośrednio **Anthropic API** oraz **OpenRouter.ai**), jak i lokalne / własne serwery kompatybilne z OpenAI (**LM Studio**, **`llama-server` / `llama.cpp`**, **Ollama**, **vLLM**).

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
   * W sekcji **Aktywne testy (na żywo)** widać aktualnie trwający skan, czas jego pracy, przycisk **Konsola na żywo** (podgląd utrzymuje się także po przejściu na zakładkę `/` i powrocie na `/tests`) oraz przycisk **Zatrzymaj** (dostępny również w nagłówku konsoli na żywo), pozwalający bezpiecznie przerwać zawieszony lub zbyt długi skan i odblokować aplikację.
4. Wygenerowane raporty trafiają do `panel/reports/<narzędzie>/` i są widoczne w drzewie po lewej stronie:
   * raporty **Nuclei** renderują się z `index.md` wraz z klikalnymi linkami do poszczególnych znalezisk i przyciskiem powrotu do `index.md`,
   * raporty **ZAP** i **Nikto** (`.html`) wyświetlają się bezpośrednio w podglądzie lub w nowej karcie,
   * raporty **Wapiti** (`.json`) i starsze pliki `.jsonl` są prezentowane w formie czytelnej listy podatności (z możliwością przełączenia na widok surowy).

---

## 6. Konfiguracja narzędzia AI (Strix — zewnętrzne API oraz lokalne / własne AI)

### Bezpieczna konfiguracja zewnętrznego API (Anthropic / OpenRouter.ai)
Klucze API nie są przechowywane w repozytorium. Przed uruchomieniem środowiska utwórz lokalny plik `panel/.env` na podstawie szablonu:

```powershell
Copy-Item panel\.env.example panel\.env
```

Panel automatycznie rozpoznaje rodzaj klucza w `panel/.env` po jego prefiksie — nie musisz ograniczać się wyłącznie do OpenRouter.ai:

* **Bezpośredni klucz Anthropic API (`sk-ant-...`):**
  ```env
  STRIX_LLM=anthropic/claude-sonnet-4-20250514
  LLM_API_KEY=sk-ant-TWOJ_KLUCZ_ANTHROPIC
  ```
  (do szybszych lub tańszych testów sprawdzi się też np. `anthropic/claude-haiku-4-5`).
* **Klucz OpenRouter.ai (`sk-or-...`):**
  ```env
  STRIX_LLM=openrouter/anthropic/claude-sonnet-4
  LLM_API_KEY=sk-or-v1-TWOJ_KLUCZ_OPENROUTER
  ```

Plik `panel/.env` znajduje się w `.gitignore`, dzięki czemu nie zostanie przypadkowo wysłany na GitHuba. Po zapisaniu pliku uruchom (lub zrestartuj) panel przez `.\start.ps1` albo `./start.sh` — zmienna `LLM_API_KEY` zostanie automatycznie wczytana do kontenerów, a w zakładce `/tests` przy wyborze `scanner-strix` pojawi się status potwierdzający rozpoznany klucz (`Klucz Anthropic: OK` lub `Klucz OpenRouter: OK`).

### Przełączanie w trakcie działania na lokalne / własne AI (LM Studio, llama-server, Ollama, vLLM)
W zakładce **Testy i raporty** (`/tests`) po wybraniu skanera `scanner-strix` pojawia się sekcja **Model LLM dla Strix AI**, w której w dowolnym momencie (bez restartu kontenerów) możesz przełączyć **Tryb połączenia AI** na **Lokalne / własne AI**. W tym trybie panel automatycznie ignoruje klucz zewnętrznego API z `panel/.env` i nie zużywa płatnych tokenów.

Tryb lokalny / własny działa z **dowolnym serwerem udostępniającym API kompatybilne z OpenAI (`/v1`)** — nie tylko z **LM Studio**, lecz także z:
* **`llama-server`** (`llama.cpp` z CUDA/Vulkan/CPU, np. `http://192.168.x.x:1234/v1` lub `:8080/v1`),
* **Ollama** (`http://192.168.x.x:11434/v1`),
* **vLLM / SGLang** (`http://192.168.x.x:8000/v1`).

Serwer AI może działać zarówno na tym samym komputerze co kontenery, jak i na drugiej maszynie (np. z dedykowanym GPU) w sieci lokalnej (LAN).

#### Konfiguracja krok po kroku (na przykładzie LM Studio)
1. **Załaduj model z dużym oknem kontekstowym** wspierający wywoływanie narzędzi (*Tool Calling*, np. `google/gemma-4-e4b`, `Qwen3-4B` z rozszerzonym kontekstem lub inny model obsługujący co najmniej 64k–128k tokenów):
   * Sam prompt startowy Strixa wraz ze schematami narzędzi zajmuje ok. **58 000 tokenów**, dlatego modele o natywnym limicie 32k (np. `qwen/qwen2.5-coder-14b` z domyślnym limitem 32k w LM Studio) zakończą się błędem `exceed_context_size_error`.
   * Przed załadowaniem modelu ustaw **Context Length** na co najmniej **`65536`** (zalecane **`98304`–`131072`** dla zapasu na kolejne tury agenta), **Max Concurrent Predictions (slots)** na **`1`** (aby nie mnożyć zużycia pamięci RAM/VRAM na KV cache) oraz włącz **Flash Attention** (i opcjonalnie kwantyzację KV cache `Q8_0` / `Q4_0`).
   * Uwaga wydajnościowa: przy 58k tokenów przetwarzanie na samym CPU bywa zbyt wolne i może przekroczyć timeout Strixa — do pełnych skanów lokalnych zalecane jest uruchomienie serwera AI na maszynie z dedykowanym GPU (np. przez `llama-server`, Ollamę lub LM Studio w sieci LAN).
2. **Uruchom serwer API** (w LM Studio zakładka **Developer**, ikona `>_`):
   * w **Server Settings** włącz opcję **Serve on Local Network**,
   * pozostaw opcję **Require Authentication** wyłączoną,
   * kliknij **Start Server** (domyślny port `1234`). Samo załadowanie modelu w czacie uruchamia jedynie wewnętrzny `llama-server` na losowym porcie (`127.0.0.1:xxxxx`), z którym Strix się nie połączy,
   * sprawdź adres IP serwera w sieci lokalnej (np. `http://192.168.x.x:1234`) i zweryfikuj go w przeglądarce pod `/v1/models` (dla innych narzędzi typu `llama-server` / Ollama uruchom je z nasłuchem na `0.0.0.0` i odpowiednim portem).
3. **Odblokuj port serwera (np. `1234`) w Zaporze Windows** (na komputerze z serwerem AI — wymagane, aby ruch z maszyny WSL2 Podmana lub innego hosta w LAN nie kończył się błędem `Connection timed out`):
   ```powershell
   # Uruchom w PowerShell jako Administrator:
   New-NetFirewallRule -DisplayName "LM Studio API 1234" -Direction Inbound -Protocol TCP -LocalPort 1234 -Action Allow -Profile Any
   ```
4. **Sprawdź łączność z wnętrza kontenera `scanner-strix`:**
   ```powershell
   podman exec scanner-strix curl -s http://192.168.x.x:1234/v1/models
   ```
   Poprawna odpowiedź to JSON z listą załadowanych modeli (kod `200 OK`).
5. **Ustaw połączenie w panelu `/tests` (lub w `panel/.env`):**
   * **Tryb połączenia AI:** `Lokalne / własne AI — LM Studio / llama-server (LAN)`
   * **Adres serwera lokalnego / własnego:** `http://192.168.x.x:1234/v1` (zalecany adres IP w sieci lokalnej — w Podmanie na Windows/WSL2 adres `host.containers.internal` często kieruje do VM Linuxa zamiast do Windowsa i zwraca `Connection refused`).
   * **Model:** dokładne `id` modelu z odpowiedzi `/v1/models` (np. `google/gemma-4-e4b`). Panel automatycznie dopisuje wymagany przez LiteLLM prefiks `openai/`, nawet jeśli nazwa modelu zawiera ukośnik `/`.

Uwaga: Przy pierwszym uruchomieniu skanu Strix automatycznie pobierze z GHCR swój obraz sandboxowy (`ghcr.io/usestrix/strix-sandbox`) przez udostępniony socket Podmana — może to potrwać kilka minut. W razie przebudowania samego kontenera Strix lub panelu po zmianach użyj:

```powershell
podman compose -f panel\compose.yml up -d --build --force-recreate scanner-strix dast-manager
```

### Nadpisanie konfiguracji przy uruchamianiu z linii poleceń
Jeśli chcesz uruchomić środowisko od razu z innymi zmiennymi (np. z innym kluczem lub darmowym modelem OpenRouter) bez edycji `panel/.env`, ustaw zmienne w powłoce przed startem:

**PowerShell:**
```powershell
$env:STRIX_LLM = "openrouter/meta-llama/llama-3.3-70b-instruct:free"
$env:LLM_API_KEY = "sk-or-v1-INNY_KLUCZ"
.\start.ps1 -Target dvwa
```

**Bash / WSL:**
```bash
STRIX_LLM="openrouter/meta-llama/llama-3.3-70b-instruct:free" LLM_API_KEY="sk-or-v1-INNY_KLUCZ" ./start.sh up --target dvwa
```

Po każdym skanie Strix w katalogu `panel/reports/strix/<nazwa-skanu>/` zapisywany jest również plik `run-meta.md` zawierający użytego dostawcę, model, czas trwania oraz kod wyjścia (do zestawienia w raporcie porównawczym).

---

## 7. Zasady bezpieczeństwa

Środowisko zawiera celowo podatne aplikacje i powinno być uruchamiane wyłącznie lokalnie (`127.0.0.1`). Nie należy wystawiać portów kontenerów do sieci zewnętrznej ani używać skanerów przeciwko obcym adresom bez zgody ich właścicieli.
