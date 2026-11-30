# Raport podsumowujący z analizy skanów bezpieczeństwa — OWASP Juice Shop

Dokument zawiera ocenę jakościową i techniczną raportów dla aplikacji **OWASP Juice Shop** (`http://juice-shop:3000`) zgromadzonych w katalogu `docs/` (narzędzia **OWASP ZAP**, **Nikto**, **Nuclei**) oraz skonsolidowane podsumowanie realnych podatności.

---

## 1. Ocena jakości raportów („Czy raporty są OK?”)

| Narzędzie | Pliki w `docs/` | Ocena | Główne uwagi |
| :--- | :--- | :--- | :--- |
| **OWASP ZAP** | `zap/Juice-ZAP-Report.html`<br>`zap/Juice-ZAP-Report/` | **OK (brak `.json`)** | Skan uwierzytelniony (JWT admina `admin@juice-sh.op`), **1 060 endpointów**, **12 typów alertów** (nowe: podatne `DOMPurify 3.4.12` w `swagger-ui-bundle.js` oraz stack trace `500` na `/api`). Nadal **99% zapytań to `GET`** (brak pełnego OpenAPI); brak eksportu `.json`. |
| **Nikto** | `nikto/nikto_juiceshop_report.html` | **OK (brak `.json`)** | Czysty, pojedynczy raport (`7 799` żądań, `2` błędy, `60 s`, `81` znalezisk). Brak pliku `.json`. Około 70 z 81 trafień to *False Positive* przez fallback SPA (`200 OK`). |
| **Nuclei** | `nuclei/nuclei_juiceshop_report.txt`<br>`nuclei/nuclei_juiceshop_report.json`<br>`nuclei/nuclei_juiceshop_console.log` | **OK** | Kompletny, czysty skan (11 586 szablonów, 17 trafień). Wykrył m.in. `/metrics` oraz `/api-docs/swagger.json`. |

---

## 2. Szczegółowa weryfikacja techniczna i merytoryczna raportów

### 2.1. OWASP ZAP (`Juice-ZAP-Report.html`)
* **Stan techniczny i pokrycie:**
  * Poprawiona wersja raportu (`30 Nov 2026 12:41:03`, poprawna nazwa pliku bez myślnika na końcu).
  * Skan wykonany z uwierzytelnieniem (**nagłówek `Authorization: Bearer ...` dla konta `admin@juice-sh.op`**).
  * Zakres objął **1 060 endpointów** oraz **12 typów alertów**.
  * **Braki / ograniczenia:** nadal brak odpowiednika `.json`, a w `docs/zap/` pozostały stare pliki `Juice_ZAP-Report-.html` i `Juice_ZAP-Report-/`. Ze względu na brak pełnego pliku OpenAPI (adres `/api-docs/swagger.json` zwraca stronę HTML **Swagger UI**, a nie JSON) oraz architekturę SPA, **99% wykrytych endpointów to żądania `GET`** (`94% text/html`, `3% application/json`, `50%` odpowiedzi `4xx`).
* **Weryfikacja alertów (12 typów alertów):**
  * **True Positive — `SQL Injection` (High, Low):** `GET /rest/products/search?q='(` zwróciło `500 Internal Server Error` (znana podatność SQLite w Juice Shop).
  * **True Positive — `Vulnerable JS Library` (High, Medium):** `GET /api-docs/swagger-ui-bundle.js` zawiera podatną bibliotekę `DOMPurify 3.4.12` (zgłoszone CVE-2026-109345, CVE-2026-75838, CVE-2026-116802, CVE-2026-116803, CVE-2026-116804).
  * **True Positive — `Application Error Disclosure` (Low, Medium):** `GET /api` zwraca `500 Internal Server Error` z pełnym stack trace'em (`OWASP Juice Shop (Express ^4.22.1)` oraz ścieżki na serwerze, m.in. `/juice-shop/build/routes/angular.js`, `lib/utils.js`, `routes/verify.js`, `lib/insecurity.js`).
  * **True Positive — `Private IP Disclosure` (Low, Medium):** `GET /rest/admin/application-configuration` ujawnia adresy `192.168.99.100:3000` i `192.168.99.100:4200`.
  * **False Positive / szum:**
    * `Session ID in URL Rewrite` (Medium, High) dotyczy parametru `sid` używanego przez protokół `socket.io` (Engine.IO long-polling), a nie identyfikatora sesji uwierzytelnionej użytkownika.
    * `Timestamp Disclosure - Unix` (Low, Low) dla wartości `1970691216` w `/rest/products/search?q=`.

### 2.2. Nikto (`nikto_juiceshop_report.html`)
* **Stan techniczny:** Poprawny (pojedynczy, czysty raport wygenerowany `30 Nov 2026 12:26:52`–`12:27:52`, 7 799 żądań, 2 błędy, czas: 60 s, 81 znalezisk).
  * Brak analogicznego pliku `.json` (w katalogu `docs/nikto/` pozostał także zapasowy plik `nikto_juiceshop_report-old.html`).
* **Weryfikacja znalezisk (81 pozycji):**
  * **~70x False Positive (`HEAD 200 OK`):** Nikto zgłosił nieistniejące pliki zapasowe/certyfikaty (`/site.alz`, `/archive.pem`, `/database.cer`, `/.htpasswd` itp.). Wynika to z architektury SPA (Angular), która dla nierozpoznanych ścieżek zwraca `index.html` z kodem `200 OK` zamiast `404`.
  * **True Positive:** `Access-Control-Allow-Origin: *`, `/robots.txt` ujawniający `/ftp/`, dostępne `/ftp/` i `/public/`, nagłówek `x-recruiting: /#/jobs`, brakujące nagłówki `CSP`, `Referrer-Policy` i `Strict-Transport-Security`.

### 2.3. Nuclei (`nuclei_juiceshop_report.{txt,json}` i `nuclei_juiceshop_console.log`)
* **Stan techniczny:** Poprawny i kompletny (11 586 szablonów, czas: 3 min, 17 trafień: `1 medium`, `16 info`). W logu konsoli pominięto jedynie zamknięte porty `9780`, `5814`, `4040` z domyślnych szablonów wieloportowych.
* **Weryfikacja znalezisk:**
  * **Medium:** `prometheus-metrics` na `http://juice-shop:3000/metrics` — publiczny dostęp do metryk Prometheusa (26 560 B).
  * **Info (16 trafień):** m.in. `swagger-api` (`/api-docs/swagger.json`), `robots-txt-endpoint` (`/ftp`), `.well-known/security.txt`, detekcja OWASP Juice Shop, nagłówek `x-recruiting: /#/jobs` oraz 7 brakujących nagłówków bezpieczeństwa.

---

## 3. Skonsolidowana lista potwierdzonych podatności (bez duplikatów i False Positives)

1. **[High] SQL Injection** (`GET /rest/products/search?q=`)
   * **Źródło:** ZAP (`q='(` -> `500 Internal Server Error`).
2. **[High] Podatna biblioteka JS po stronie klienta (`DOMPurify 3.4.12`)** (`GET /api-docs/swagger-ui-bundle.js`)
   * **Źródło:** ZAP (`Vulnerable JS Library`, m.in. CVE-2026-109345, CVE-2026-75838, CVE-2026-116802..116804).
3. **[Medium] Publicznie dostępny endpoint metryk Prometheusa** (`GET /metrics`)
   * **Źródło:** Nuclei (`prometheus-metrics`, 26 560 B).
4. **[Medium] Zbyt permisywna polityka CORS** (`Access-Control-Allow-Origin: *`)
   * **Źródło:** ZAP, Nikto, Nuclei.
5. **[Low] Wyciek informacji o błędach serwera i stosie wywołań (Stack Trace)** (`GET /api`)
   * **Źródło:** ZAP (`Application Error Disclosure` — odpowiedź `500 Internal Server Error` ujawnia wersję `Express ^4.22.1` oraz ścieżki w `/juice-shop/build/...`).
6. **[Low / Info] Ujawnienie zasobów i konfiguracji**
   * `GET /rest/admin/application-configuration` ujawnia prywatne IP (`192.168.99.100:3000/4200` — ZAP).
   * `GET /api-docs` / `/api-docs/swagger.json` wystawia interfejs **Swagger UI** (Nuclei, ZAP).
   * `GET /robots.txt` wskazuje katalog `/ftp/`, a `/ftp/` oraz `/public/` są dostępne bezpośrednio (Nikto, Nuclei).
7. **[Low / Info] Brakujące nagłówki bezpieczeństwa HTTP**
   * Brak `Content-Security-Policy`, `Strict-Transport-Security`, `Referrer-Policy`, `COOP`, `CORP`, `COEP`, `X-Permitted-Cross-Domain-Policies` (Nuclei, Nikto, ZAP), a na wybranych endpointach (m.in. `/socket.io/`, `/rolldown-runtime-BoHGiXSq.js`) także brak `X-Frame-Options` i `X-Content-Type-Options` (ZAP).

---

## 4. Rekomendacje porządkowe przed oddaniem raportów

1. **Posprzątać stare i zapasowe pliki w `docs/`:**
   * Usunąć `docs/nikto/nikto_juiceshop_report-old.html`, `docs/zap/Juice_ZAP-Report-.html` oraz folder `docs/zap/Juice_ZAP-Report-/`.
2. **Opcjonalnie uzupełnić eksporty `.json` (dla pełnej spójności z raportami crAPI):**
   * Wyeksportować raport ZAP jako JSON (`Juice-ZAP-Report.json`) oraz wygenerować `nikto_juiceshop_report.json`. Jeśli wymagane jest też aktywne przetestowanie operacji `POST`/`PUT`/`DELETE` (koszyk, zamówienia, opinie), warto użyć `AJAX Spider` lub przeklikać sklep przez proxy ZAP (`8090`) przed `Active Scan`.
3. **W dokumentacji końcowej odfiltrować znane False Positives:**
   * Nie raportować jako realnych podatności masowych `HEAD 200` ze SPA (Nikto), `socket.io` `sid` jako *Session ID in URL Rewrite* ani `Timestamp Disclosure - Unix` (ZAP).
