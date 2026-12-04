# Raport Porównawczy i Ocena Poprawności Testów Bezpieczeństwa (DVWA)

**Data opracowania / aktualizacji:** 04.12.2026  
**Badany obiekt (Target):** Damn Vulnerable Web Application (DVWA) – `http://127.0.0.1:4280` (`http://localhost:4280`)  
**Środowisko docelowe:** Kontener Docker/Podman – Apache/2.4.71 (Debian), PHP 8.6.0 (oraz 8.5.12 w czasie skanu ZAP), MySQL/MariaDB  
**Analizowane raporty (wyłącznie aktualne skany uwierzytelnione na poziomie `security=low`):**
1. **OWASP ZAP 2.17.0** – `2026-11-26-ZAP-Report-dvwa.html` (26.11.2026)
2. **Nuclei v3.11.1** – `Nuclei raport/` (26.11.2026, tryb `-dast`)
3. **Nikto 2.5.0** – `raport_nikto_auth.html` (30.11.2026, `-C all` z `STATIC-COOKIE`)

---

## 1. Zestaw analizowanych raportów

W zestawieniu porównawczym uwzględniono wyłącznie najnowsze, uwierzytelnione przebiegi narzędzi na poziomie zabezpieczeń **`security=low`**:

* **OWASP ZAP:** `2026-11-26-ZAP-Report-dvwa.html` (~1,01 MB) wraz z zasobami w folderze `2026-11-26-ZAP-Report-dvwa/` – pełny skan z aktywną sesją `PHPSESSID` i `security=low`, oczyszczony z zewnętrznych domen.
* **Nuclei:** `nuclei_full/index.md` (+ 4 raporty `.md`: `linux-lfi-fuzz`, `reflected-xss`, `open-redirect`, `open-redirect-bypass`) – uwierzytelniony skan fuzzujący parametry GET (`-dast -l urls.txt`) na poziomie `security=low`.
* **Nikto:** `raport_nikto_auth.html` (~19,5 KB) – skan uwierzytelniony (48 s, **26 599 zapytań**, 19 znalezisk) z opcjami:  
  `-h http://127.0.0.1:4280 -C all -Option STATIC-COOKIE=security=low; PHPSESSID=293b91b86e1e9b9cbee2a748dc3abce4`.

---

## 2. Ocena poprawności przeprowadzenia testów (Walidacja Metodologiczna)

| Narzędzie | Status techniczny | Status metodologiczny | Wnioski z walidacji konfiguracji |
| :--- | :---: | :---: | :--- |
| **OWASP ZAP (`2026-11-26`)** | ✅ Poprawny | ✅ **Wzorowy (Uwierzytelniony DAST)** | Aktywna sesja `PHPSESSID` + `security=low`, wykluczony `logout.php`, zakres ograniczony ściśle do `localhost:4280`. Spider i Active Scan zbadały moduły `/vulnerabilities/*`, wykrywając 9 kategorii High (29 podatnych punktów). |
| **Nuclei (`nuclei_full`, `2026-11-26`)** | ✅ Poprawny | ✅ **Poprawny (Uwierzytelniony Fuzzing DAST)** | W stopce odpowiedzi HTML widnieje: `Username: admin`, `Security Level: low`, `SQLi DB: mysql`. Skaner przetestował listę endpointów z parametrami (`urls.txt`) w trybie `-dast`, potwierdzając **LFI (`/etc/passwd`)**, **Reflected XSS** oraz **Open Redirect** (0 False Positives). Brakuje jedynie fuzzingu formularzy `POST` (ograniczenie trybu listy URL GET). |
| **Nikto (`raport_nikto_auth.html`, `2026-11-30`)** | ✅ Poprawny | ⚠️ **Poprawny technicznie, ale ujawnił ograniczenie heurystyki (10 False Positives)** | Przekazanie aktywnego ciasteczka (`STATIC-COOKIE`) i flagi `-C all` (26 599 zapytań, 0 błędów) pozwoliło ominąć przekierowanie na `login.php`, ale przy nieistniejących ścieżkach WordPressa i D-Linka (`200 OK` / `mod_rewrite` w DVWA) heurystyka Nikto zgłosiła **10 fałszywych alarmów** o rzekomych backdoorach. |

### Szczegółowa obserwacja dotycząca raportu Nikto (`raport_nikto_auth.html`):
Spośród **19 znalezisk** w `raport_nikto_auth.html`:
* **9 wpisów to prawdziwe znaleziska serwerowe / konfiguracyjne** (otwarty moduł Apache `/server-status`, strona `/login.php`, wyciek `X-Powered-By: PHP/8.6.0`, brak `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, `X-Content-Type-Options` [2 wpisy] oraz `Strict-Transport-Security` – przy czym HSTS na porcie HTTP 4280 jest uwagą nieadekwatną do braku TLS).
* **10 wpisów to fałszywe alarmy (False Positives)** o rzekomych backdoorach:
  * `///etc/hosts` (*allows reading of any system file*)
  * 6 ścieżek WordPressa (`/wp-content/themes/twentyeleven/...`, `/wp-includes/Requests/Utility/content-post.php`, `/wp-includes/js/tinymce/themes/modern/Meuhy.php` – *A PHP backdoor file manager was found*)
  * `/assets/mobirise/css/meta.php?filesrc=` (*A PHP backdoor file manager was found*)
  * `/login.cgi?cli=aa%20aa%27cat%20/etc/hosts` (*Some D-Link router remote command execution*)
  * `/shell?cat+/etc/hosts` (*A backdoor was identified*)
* **Przyczyna:** Nikto sprawdza sygnatury głównie na podstawie kodu statusu HTTP (`200 OK`) zamiast weryfikacji treści odpowiedzi (tak jak robią to ZAP i Nuclei sprawdzające obecność `root:x:0:0`).

---

## 3. Zestawienie z listą znanych podatności aplikacji DVWA ("Klucz odpowiedzi" vs Wyniki narzędzi)

Klucz odpowiedzi dla DVWA stanowi zestaw modułów w katalogu **`/vulnerabilities/`**. Poniższa tabela zestawia **oczekiwane podatności DVWA** na poziomie `security=low` z wynikami najnowszego skanu każdego z trzech narzędzi.

### 3.1. Tabela pokrycia znanych modułów podatności DVWA (Ground Truth Matrix)

| Lp. | Moduł DVWA (Klucz odpowiedzi `/vulnerabilities/`) | Typ podatności i mechanizm w aplikacji | Czy w zasięgu automatów DAST? | OWASP ZAP (`2026-11-26`) | Nuclei (`nuclei_full`, `2026-11-26`) | Nikto (`raport_nikto_auth`, `2026-11-30`) | Wyjaśnienie wyniku (Dlaczego wykryto / nie wykryto?) |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | **`sqli`** (`/vulnerabilities/sqli/`) | **SQL Injection (Error / Union-based)** w parametrze GET `id` | ✅ Tak | ✅ **Wykryto** (*High: SQL Injection - MySQL*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wywołał i rozpoznał błąd składni MySQL (`You have an error in your SQL syntax`). **Nuclei** w trybie `-dast` nie dopasowało wyjątku z PHP 8.6. **Nikto** nie fuzzuje parametrów aplikacji. |
| 2 | **`sqli_blind`** (`/vulnerabilities/sqli_blind/`) | **SQL Injection (Blind)** – odpowiedź logiczna *User ID exists / MISSING* | ✅ Tak *(trudne)* | ⚠️ **Pominięto na `sqli_blind`** *(ZAP wykrył Boolean/Time SQLi na innych endpointach)* | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga precyzyjnego porównania odpowiedzi dla parametru `id` z `Submit=Submit` lub dedykowanego narzędzia **`sqlmap`**. |
| 3 | **`xss_r`** (`/vulnerabilities/xss_r/`) | **XSS (Reflected)** w parametrze GET `name` | ✅ Tak | ✅ **Wykryto** (*High: Cross Site Scripting Reflected*) | ✅ **Wykryto** (*Medium: `reflected-xss`*) | ❌ **Pominięto** | Oba skanery aplikacyjne (**ZAP** i **Nuclei DAST**) wstrzyknęły ładunki HTML/JS w parametr `name` i potwierdziły ich odbicie w odpowiedzi. |
| 4 | **`xss_s`** (`/vulnerabilities/xss_s/`) | **XSS (Stored)** – księga gości (formularz POST `txtName`, `mtxMessage`) | ✅ Tak | ✅ **Wykryto** (*High: XSS w `xss_s` + SQLi w `txtName`*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wypełnił formularz POST księgi gości i wykrył podatność. **Nuclei** testowało adresy z `urls.txt` metodą GET, więc nie wysłało formularza POST. |
| 5 | **`xss_d`** (`/vulnerabilities/xss_d/`) | **XSS (DOM-based)** – parametr `default=English` przetwarzany w JS po stronie przeglądarki | ⚠️ Tylko z silnikiem JS (Browser/DOM) | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Ładunek jest wykonywany przez JavaScript w drzewie DOM przeglądarki, a nie odbijany w surowym kodzie HTML z serwera. |
| 6 | **`exec`** (`/vulnerabilities/exec/`) | **Command Injection (RCE)** – formularz POST `ip` (polecenie `ping`) | ✅ Tak (wymaga POST) | ✅ **Wykryto** (*High: Remote OS Command Injection* + *Time Based*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** sparsował formularz POST, wstrzyknął `ZAP&cat /etc/passwd&` (odczytując `root:x:0:0`) oraz `ZAP&sleep 15&`. **Nuclei** nie parsuje automatycznie formularzy POST z HTML. |
| 7 | **`fi`** (`/vulnerabilities/fi/`) | **File Inclusion (LFI / RFI)** w parametrze GET `?page=include.php` | ✅ Tak | ✅ **Wykryto LFI i RFI** (*High: Path Traversal* + *Remote File Inclusion*) | ✅ **Wykryto LFI** (*High: `linux-lfi-fuzz`*) | ❌ **Pominięto** | Zarówno **ZAP**, jak i **Nuclei DAST** odczytały plik `/etc/passwd` przez parametr `page`. **ZAP** wykrył dodatkowo **RFI**, ładując `http://www.google.com/`. |
| 8 | **`open_redirect`** (`/vulnerabilities/open_redirect/`) | **Open HTTP Redirect** w `/source/low.php?redirect=...` | ✅ Tak | ✅ **Wykryto** (*High: External Redirect*) | ✅ **Wykryto** (*Medium: `open-redirect` + `bypass`*) | ❌ **Pominięto** | Oba narzędzia (**ZAP** i **Nuclei DAST**) wykryły otwarte przekierowanie `302 Found` na zewnętrzną domenę (`owasp.org` / `oast.me`). |
| 9 | **`csp`** (`/vulnerabilities/csp/`) | **CSP Bypass** – celowo osłabiony nagłówek Content-Security-Policy | ✅ Tak (analiza nagłówków) | ✅ **Wykryto** (*Medium: 3 alerty CSP Wildcard / unsafe-inline / No Fallback*) | ❌ **Pominięto** | ⚠️ *(Tylko brak CSP na `/`)* | **ZAP** wszedł na podstronę `/vulnerabilities/csp/` i wypunktował luki w dyrektywach nagłówka CSP. |
| 10 | **`csrf`** (`/vulnerabilities/csrf/`) | **Cross-Site Request Forgery (CSRF)** – zmiana hasła bez tokenu CSRF | ⚠️ Częściowo | ⚠️ **Efekt uboczny / Info** *(ZAP zmienił hasło admina podczas skanu!)* | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wykrył brak tokenów CSRF w aplikacji (*Absence of Anti-CSRF Tokens*), a podczas fuzzingu `/csrf/` faktycznie zmienił hasło konta `admin`. |
| 11 | **`weak_id`** (`/vulnerabilities/weak_id/`) | **Weak Session IDs** – przewidywalne ciasteczko `dvwaSession` | ⚠️ Częściowo | ✅ **Wykryto częściowo** (*Medium: Absence of Anti-CSRF* + *Low: Cookie No HttpOnly / SameSite*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wykrył brak zabezpieczeń formularza i słabe flagi ciasteczek na `/weak_id/`, choć ocena losowości samego ciągu wymaga ręcznej analizy. |
| 12 | **`brute`** (`/vulnerabilities/brute/`) | **Brute Force** – brak limitu prób logowania | ❌ Poza zasięgiem DAST | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga dedykowanego ataku słownikowego (np. Hydra / ZAP Fuzzer). |
| 13 | **`upload`** (`/vulnerabilities/upload/`) | **Unrestricted File Upload** – wgrywanie pliku `.php` | ❌ Poza zasięgiem DAST | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Automatyczne skanery DAST nie generują i nie wykonują samoczynnie webshelli PHP w formularzach `multipart/form-data`. |
| 14 | **`captcha`** (`/vulnerabilities/captcha/`) | **Insecure CAPTCHA** – obejście kroku `step=2` | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Podatność logiczna wielokrokowa – poza zasięgiem skanerów wzorcowych. |
| 15 | **`javascript`** (`/vulnerabilities/javascript/`) | **JavaScript Attacks** – walidacja tokenu MD5/ROT13 w JS | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga inżynierii wstecznej kodu JS po stronie klienta. |
| 16 | **`authbypass`** / **`bac`** | **Authorisation Bypass / Broken Access Control** | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Skaner działający na jednej sesji (`admin`) nie wykrywa naruszeń uprawnień między rolami. |
| 17 | **`cryptography`** (`/vulnerabilities/cryptography/`) | **Cryptography** – błędy implementacji ECB / Padding Oracle | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga kryptoanalizy tokenów / szyfrogramów. |
| 18 | **`api`** (`/vulnerabilities/api/`) | **API Vulnerabilities** – wewnętrzne endpointy REST | ⚠️ Wymaga importu OpenAPI | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Bez zaimportowania specyfikacji OpenAPI klasyczny Spider nie testuje wewnętrznych wywołań API. |

---

## 4. Zbiorcza Tabela Porównawcza Narzędzi (tylko najnowsze raporty)

| Kryterium porównawcze | OWASP ZAP 2.17.0 (`2026-11-26`) | Nuclei v3.11.1 (`nuclei_full`, `2026-11-26`) | Nikto 2.5.0 (`raport_nikto_auth.html`, `2026-11-30`) |
| :--- | :---: | :---: | :---: |
| **Architektura narzędzia** | DAST (Spider + Active Fuzzing GET/POST) | Skaner szablonowy YAML (tryb `-dast` na liście `urls.txt`) | Skaner serwera WWW i nagłówków (`-C all` + `STATIC-COOKIE`) |
| **1. Wykryte podatności z listy modułów DVWA (na 10 w zasięgu DAST)** | **8 / 10 modułów (80%)**<br>(`sqli`, `xss_r`, `xss_s`, `exec`, `fi` [LFI+RFI], `open_redirect`, `csp`, `weak_id`/`csrf`) | **3 / 10 modułów (30%)**<br>(`xss_r`, `fi` [LFI], `open_redirect` [2 warianty]) | **0 / 10 modułów (0%)**<br>*(narzędzie serwerowe – nie bada logiki formularzy)* |
| **2. Niewykryte z listy modułów DVWA (w zasięgu DAST)** | **2 moduły** (`sqli_blind`, `xss_d`) + 8 logicznych poza zasięgiem | **7 modułów** (`sqli`, `sqli_blind`, `xss_s`, `xss_d`, `exec`, `csp`, `weak_id`) + 8 logicznych | **Wszystkie moduły aplikacyjne** (zgodnie z przeznaczeniem narzędzia) |
| **3. Prawdziwe zgłoszenia spoza listy modułów (Konfiguracja, Serwer, Nagłówki)** | **14 typów alertów**<br>• *Parameter Tampering* w `security.php` (błędy PHP 8.5)<br>• Brak nagłówków `CSP`, `X-Frame-Options`, `X-Content-Type-Options`<br>• Wyciek `Apache/2.4.69` i `PHP/8.5.12`<br>• `HTTP Only Site` | **0** *(w skanie `-dast` uruchomiono wyłącznie szablony podatności aplikacyjnych)* | **8 prawdziwych wpisów**<br>• **Otwarty moduł Apache `/server-status`**<br>• Strona logowania `/login.php`<br>• Wyciek `PHP/8.6.0`<br>• Brakujące nagłówki (`CSP`, `X-Content-Type-Options` [2 wpisy], `Permissions-Policy`, `Referrer-Policy`) |
| **4. Fałszywe alarmy (False Positives)** | **3**<br>• *XSLT Injection* na `instructions.php`<br>• *Error / Debug Disclosure* w `README.ar.md`<br>• *Buffer Overflow* na `info.php` | **0 (100% precyzji)**<br>Wszystkie 4 wykrycia (`linux-lfi-fuzz`, `reflected-xss`, `open-redirect`, `open-redirect-bypass`) to potwierdzone True Positives. | **11**<br>• **10 fałszywych trafień backdoorów** (WordPress, D-Link, `///etc/hosts`) wywołanych kodami `200 OK`<br>• 1x brak `HSTS` na nieszyfrowanym HTTP |
| **5. Czas działania** | **~15–25 minut** (Spider + pełny Active Scan) | **~1 minuta** | **48 sekund** (26 599 żądań) |
| **6. Zużycie zasobów i problemy z uruchomieniem** | • Wysokie zużycie pamięci RAM (**95%** w sekcji *Insights*)<br>• Wymaga wykluczenia `logout.php`, `setup.php` i `security.php` oraz ręcznego ustawienia ciasteczek (`Replacer`). | • Bardzo niskie zużycie zasobów.<br>• Brak wbudowanego Spidera i brak automatycznego parsowania formularzy POST z HTML – wymaga dostarczenia listy `urls.txt` i flagi `-dast`. | • Niskie zużycie zasobów, uruchomienie w kontenerze Podmana (`--network=host`).<br>• Flaga `-C all` w połączeniu z aktywną sesją generuje szum i fałszywe alarmy o backdoorach. |

---

## 5. Wnioski Końcowe

1. **OWASP ZAP (`2026-11-26`)** uzyskał najwyższą skuteczność w badaniu logiki i parametrów DVWA (**8/10 modułów w zasięgu DAST**), ponieważ jako jedyny z badanej trójki posiada wbudowanego Spidera i potrafi automatycznie fuzzować zarówno parametry `GET`, jak i formularze `POST` (dzięki czemu wykrył m.in. `Command Injection` w `/exec/` oraz `Stored XSS` w `/xss_s/`).
2. **Nuclei (`nuclei_full`, `2026-11-26`)** w trybie `-dast` z listą `urls.txt` osiągnęło **100% precyzji (0 fałszywych alarmów)** i potwierdziło krytyczne luki w parametrach `GET` (**LFI z odczytem `/etc/passwd`**, **Reflected XSS**, **Open Redirect** oraz **Open Redirect Bypass**). Jego ograniczeniem w tym trybie był brak automatycznego wysyłania formularzy `POST`.
3. **Nikto (`raport_nikto_auth.html`, `2026-11-30`)** potwierdziło swoją rolę jako skaner warstwy serwera WWW (wykrycie `/server-status` i pełny audyt brakujących nagłówków HTTP), jednocześnie pokazując słabość heurystyki opartej wyłącznie na kodach odpowiedzi `200 OK` przy agresywnej opcji `-C all` z aktywną sesją (10 fałszywych alarmów o backdoorach).
