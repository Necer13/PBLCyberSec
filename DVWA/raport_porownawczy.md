# Raport Porównawczy i Ocena Poprawności Testów Bezpieczeństwa (DVWA)

**Data opracowania / aktualizacji:** 30.11.2026  
**Badany obiekt (Target):** Damn Vulnerable Web Application (DVWA) – `http://127.0.0.1:4280` (`http://localhost:4280`)  
**Środowisko docelowe:** Kontener Docker/Podman – Apache/2.4.69–2.4.71 (Debian), PHP 8.5.12–8.6.0, MySQL/MariaDB  
**Analizowane narzędzia klasyczne (DAST):**
1. **OWASP ZAP 2.17.0** (raport pierwotny `2026-11-18` oraz raport uwierzytelniony `2026-11-26`)
2. **Nuclei v3.11.1** (skan szablonów podstawowych `raporty/nuclei/` oraz skan fuzzujący DAST `raporty/nuclei_full/`)
3. **Nikto 2.6.1 / 2.5.0** (skan podstawowy `raporty/raport_nikto.html.htm` oraz skan uwierzytelniony z `-C all` `raporty/raport_nikto_auth.html`)

---

## 1. Inwentaryzacja plików w folderze `raporty/`

W katalogu `raporty` oraz jego podfolderach znajduje się komplet **6 zestawów raportów** (po dwa warianty dla każdego z trzech narzędzi – przed i po pełnej konfiguracji sesji/zakresu):

### A. OWASP ZAP
* `raporty/2026-11-26-ZAP-Report-dvwa.html` (~1,01 MB) + folder zasobów `2026-11-26-ZAP-Report-dvwa/` – **właściwy, pełny raport ze skanu uwierzytelnionego (`security=low`)**, oczyszczony z zewnętrznych domen.
* `raporty/2026-11-18-ZAP-Report-DVWA.html` (~873 KB) + folder zasobów `2026-11-18-ZAP-Report-DVWA/` – skan kontrolny na poziomie `security=impossible` (dobry punkt odniesienia do pomiaru fałszywych alarmów, zgodnie z zaleceniami z *Katalogu aplikacji testowych*).

### B. Nuclei
* `raporty/nuclei/index.md` (+ 6 raportów `.md`) – skan podstawowy szablonów HTTP na głównym adresie URL (`dvwa-setup`, `phpinfo-files`, `apache-detect`, `php-detect`, `robots-txt`, `waf-detect`).
* `raporty/nuclei_full/index.md` (+ 4 raporty `.md`) – uwierzytelniony skan fuzzujący parametry GET (`-dast -l urls.txt`) na poziomie `security=low` (`linux-lfi-fuzz`, `reflected-xss`, `open-redirect`, `open-redirect-bypass`).

### C. Nikto
* `raporty/raport_nikto.html.htm` (~9,5 KB) – szybki skan podstawowy (15 s, 7971 zapytań, 10 znalezisk) bez ciasteczka sesji.
* `raporty/raport_nikto_auth.html` (~19,5 KB) – rozszerzony skan uwierzytelniony (48 s, **26 599 zapytań**, 19 znalezisk) uruchomiony z parametrami:  
  `-h http://127.0.0.1:4280 -C all -Option STATIC-COOKIE=security=low; PHPSESSID=293b91b86e1e9b9cbee2a748dc3abce4`.

---

## 2. Ocena poprawności przeprowadzenia testów (Walidacja Metodologiczna)

| Narzędzie / Wariant skanu | Status techniczny | Status metodologiczny | Wnioski z walidacji konfiguracji |
| :--- | :---: | :---: | :--- |
| **OWASP ZAP (`2026-11-26`, `security=low`)** | ✅ Poprawny | ✅ **Wzorowy (Uwierzytelniony DAST)** | Aktywna sesja `PHPSESSID` + `security=low`, wykluczony `logout.php`, zakres ograniczony ściśle do `localhost:4280`. Spider i Active Scan zbadały wszystkie moduły `/vulnerabilities/*`, wykrywając 9 kategorii High (29 podatnych punktów). |
| **OWASP ZAP (`2026-11-18`, `security=impossible`)** | ✅ Poprawny | ⚠️ **Skan kontrolny / Błędny zakres** | Wykonany bez logowania do modułów i na poziomie `security=impossible`. Wykorzystany jako **test kontrolny na False Positives** (wykazał 4 fałszywe alarmy ZAP-a na stronie logowania i plikach dokumentacji `.md`). |
| **Nuclei (`nuclei` + `nuclei_full`)** | ✅ Poprawny | ✅ **Wzorowy (Szablony HTTP + Fuzzing DAST)** | Połączenie skanu bazowego (wykrycie `/setup.php` oraz `/phpinfo.php`) ze skanem `-dast` na liście `urls.txt` z ciasteczkiem `security=low` (potwierdzone w kodzie odpowiedzi: `Username: admin, Security Level: low`). 100% trafności w trybie DAST (0 False Positives). |
| **Nikto (`raport_nikto.html.htm` – bez sesji)** | ✅ Poprawny | ✅ **Poprawny (Audyt warstwy serwera)** | W 15 sekund bezbłędnie zidentyfikował otwarty moduł Apache `/server-status`, wersje oprogramowania oraz 7 brakujących nagłówków bezpieczeństwa HTTP. |
| **Nikto (`raport_nikto_auth.html` – z sesją i `-C all`)** | ✅ Poprawny | ⚠️ **Poprawny technicznie, ale ujawnił ograniczenie heurystyki Nikto (10 False Positives!)** | Przekazanie aktywnego ciasteczka (`STATIC-COOKIE`) i flagi `-C all` (26 599 zapytań) wywołało bardzo ciekawe zjawisko: gdy Nikto pytało o nieistniejące backdoory WordPressa i D-Linka (np. `/wp-content/.../server.php?filesrc=/etc/hosts` lub `///etc/hosts`), Apache/DVWA dla zalogowanej sesji nie zwracał przekierowania do `login.php`, co zmyliło heurystykę Nikto i wygenerowało **10 fałszywych alarmów** o rzekomych backdoorach! |

### Ważna obserwacja badawcza dotycząca nowego raportu Nikto (`raport_nikto_auth.html`):
Porównanie obu raportów Nikto (`raport_nikto.html.htm` vs `raport_nikto_auth.html`) dostarcza świetnego wniosku na obronę projektu:
* W pierwszym skanie (7971 zapytań, 10 znalezisk) Nikto zgłosiło wyłącznie prawdziwe problemy konfiguracyjne serwera Apache i nagłówków HTTP.
* W drugim skanie z `-C all` i aktywnym ciasteczkiem sesji (26 599 zapytań, 19 znalezisk) pojawiło się **10 nowych wpisów**, z których wszystkie są **fałszywymi alarmami (False Positives)**:
  * `///etc/hosts` (*allows reading of any system file*)
  * 6 ścieżek WordPressa (`/wp-content/themes/twentyeleven/...`, `/wp-includes/Requests/Utility/content-post.php`, `/wp-includes/js/tinymce/themes/modern/Meuhy.php` – *A PHP backdoor file manager was found*)
  * `/assets/mobirise/css/meta.php?filesrc=` (*A PHP backdoor file manager was found*)
  * `/login.cgi?cli=aa%20aa%27cat%20/etc/hosts` (*Some D-Link router remote command execution*)
  * `/shell?cat+/etc/hosts` (*A backdoor was identified*)
* **Dlaczego Nikto się pomyliło?** Nikto przy opcji `-C all` sprawdza tysiące sygnatur po kodzie odpowiedzi HTTP (`200 OK`) i rozmiarze/wzorcu strony. Z aktywnym ciasteczkiem sesji DVWA niektóre zapytania lub reguły `mod_rewrite` (włączone w DVWA dla potrzeb laboratorium `/vulnerabilities/api/`) zwracają kod `200 OK` zamiast `404 Not Found`. Nikto nie weryfikuje rzeczywistej zawartości pliku `/etc/hosts` tak rygorystycznie jak Nuclei czy ZAP, przez co każdy kod `200 OK` na tych ścieżkach traktuje jako wykryty backdoor.

---

## 3. Zestawienie z listą znanych podatności aplikacji DVWA ("Klucz odpowiedzi" vs Wyniki narzędzi)

Zgodnie z dokumentem *Założenia projektu* (wymagania na ocenę 4.0) oraz *Katalogiem aplikacji testowych* (Rozdział 4: DVWA), klucz odpowiedzi dla DVWA stanowi **19 modułów w katalogu `/vulnerabilities/`**.

Poniższa tabela zestawia **pełną listę znanych podatności DVWA ( czego można się było spodziewać po aplikacji)** z tym, **co faktycznie wykryły poszczególne narzędzia** na poziomie `security=low`, wraz z wyjaśnieniem przyczyn niewykrycia niektórych modułów.

### 3.1. Tabela pokrycia znanych modułów podatności DVWA (Ground Truth Matrix)

| Lp. | Moduł DVWA (Klucz odpowiedzi z `/vulnerabilities/`) | Typ podatności i mechanizm w aplikacji |Czy w zasięgu automatów DAST? | OWASP ZAP (`2026-11-26`) | Nuclei (`nuclei` + `nuclei_full`) | Nikto (`standard` + `auth`) | Wyjaśnienie wyniku (Dlaczego wykryto / nie wykryto?) |
| :-: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | **`sqli`** (`/vulnerabilities/sqli/`) | **SQL Injection (Error / Union-based)** w parametrze GET `id` | ✅ Tak | ✅ **Wykryto** (*High: SQL Injection - MySQL*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wywołał i rozpoznał błąd składni MySQL (`You have an error in your SQL syntax`). **Nuclei** w domyślnym profilu `-dast` nie dopasowało nowego formatu wyjątku z PHP 8.6. **Nikto** nie fuzzuje parametrów aplikacji. |
| 2 | **`sqli_blind`** (`/vulnerabilities/sqli_blind/`) | **SQL Injection (Blind)** – brak błędów SQL, odpowiedź tylko *User ID exists / MISSING* | ✅ Tak *(trudne)* | ⚠️ **Pominięto na `sqli_blind`** *(wykryto Time/Boolean SQLi na innych stronach)* | ❌ **Pominięto** | ❌ **Pominięto** | Na `sqli_blind` ZAP i Nuclei nie wykryły różnicy, gdyż wymaga to precyzyjnego sparowania z parametrem `Submit=Submit` lub dedykowanego narzędzia **`sqlmap`**. |
| 3 | **`xss_r`** (`/vulnerabilities/xss_r/`) | **XSS (Reflected)** w parametrze GET `name` | ✅ Tak | ✅ **Wykryto** (*High: Cross Site Scripting Reflected*) | ✅ **Wykryto** (*Medium: `reflected-xss`*) | ❌ **Pominięto** | Oba skanery aplikacyjne (**ZAP** i **Nuclei DAST**) bezbłędnie wstrzyknęły znaczniki HTML/JS w parametr `name` i potwierdziły ich odbicie w odpowiedzi. |
| 4 | **`xss_s`** (`/vulnerabilities/xss_s/`) | **XSS (Stored)** – księga gości (formularz POST `txtName`, `mtxMessage`) | ✅ Tak | ✅ **Wykryto** (*High: XSS w `xss_s` + SQLi w `txtName`*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wypełnił formularz POST księgi gości i wykrył podatność. **Nuclei** testowało adresy z `urls.txt` metodą GET, więc nie wysłało formularza POST. |
| 5 | **`xss_d`** (`/vulnerabilities/xss_d/`) | **XSS (DOM-based)** – parametr `default=English` przetwarzany w JS po stronie przeglądarki | ⚠️ Tylko z silnikiem JS (Browser/DOM) | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Ładunek w `xss_d` jest wykonywany przez JavaScript w drzewie DOM przeglądarki, a nie odbijany w surowym kodzie HTML z serwera. Klasyczny Active Scan (bez DOM XSS Browser Scan) tego nie widzi. |
| 6 | **`exec`** (`/vulnerabilities/exec/`) | **Command Injection (RCE)** – formularz POST `ip` (polecenie `ping`) | ✅ Tak (wymaga POST) | ✅ **Wykryto** (*High: Remote OS Command Injection* + *Time Based*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** sparsował formularz POST, wstrzyknął `ZAP&cat /etc/passwd&` (odczytując `root:x:0:0`) oraz `ZAP&sleep 15&`. **Nuclei** nie parsuje automatycznie formularzy POST z HTML. |
| 7 | **`fi`** (`/vulnerabilities/fi/`) | **File Inclusion (LFI / RFI)** w parametrze GET `?page=include.php` | ✅ Tak | ✅ **Wykryto LFI i RFI** (*High: Path Traversal* + *Remote File Inclusion*) | ✅ **Wykryto LFI** (*High: `linux-lfi-fuzz`*) | ❌ **Pominięto** | Zarówno **ZAP**, jak i **Nuclei DAST** odczytały plik `/etc/passwd` przez parametr `page`. Ponadto **ZAP** wykrył również **RFI**, ładując `http://www.google.com/`. |
| 8 | **`open_redirect`** (`/vulnerabilities/open_redirect/`) | **Open HTTP Redirect** w `/source/low.php?redirect=...` | ✅ Tak | ✅ **Wykryto** (*High: External Redirect*) | ✅ **Wykryto** (*Medium: `open-redirect` + `bypass`*) | ❌ **Pominięto** | Oba narzędzia (**ZAP** i **Nuclei DAST**) wykryły otwarte przekierowanie `302 Found` na zewnętrzną domenę (`owasp.org` / `oast.me`). |
| 9 | **`csp`** (`/vulnerabilities/csp/`) | **CSP Bypass** – celowo błędnie skonfigurowany nagłówek Content-Security-Policy | ✅ Tak (analiza nagłówków) | ✅ **Wykryto** (*Medium: 3 alerty CSP Wildcard / unsafe-inline / No Fallback*) | ❌ **Pominięto** | ⚠️ *(Tylko brak CSP na `/`)* | **ZAP** jako jedyny wszedł na podstronę `/vulnerabilities/csp/` i precyzyjnie wypunktował luki w dyrektywach nagłówka CSP pozwalające na jego obejście. |
| 10 | **`csrf`** (`/vulnerabilities/csrf/`) | **Cross-Site Request Forgery (CSRF)** – zmiana hasła metodą GET bez tokenu CSRF | ⚠️ Częściowo (jak opisano w Katalogu) | ⚠️ **Efekt uboczny / Info** *(ZAP zmienił hasło admina podczas skanu!)* | ❌ **Pominięto** | ❌ **Pominięto** | W *Katalogu aplikacji testowych* wskazano CSRF jako moduł poza zasięgiem prostych skanerów. **ZAP** wykrył brak tokenów CSRF w aplikacji (*Absence of Anti-CSRF Tokens*), a podczas fuzzingu `/csrf/` faktycznie zmienił hasło konta `admin`! |
| 11 | **`weak_id`** (`/vulnerabilities/weak_id/`) | **Weak Session IDs** – przewidywalne ciasteczko `dvwaSession` (inkrementacja / czas Unix) | ⚠️ Częściowo | ✅ **Wykryto częściowo** (*Medium: Absence of Anti-CSRF* + *Low: Cookie No HttpOnly / SameSite*) | ❌ **Pominięto** | ❌ **Pominięto** | **ZAP** wykrył brak zabezpieczeń formularza i słabe flagi ciasteczek na `/weak_id/`, choć ocena losowości samego ciągu wymaga ręcznej analizy w module *Token Generator*. |
| 12 | **`brute`** (`/vulnerabilities/brute/`) | **Brute Force** – formularz logowania bez blokady konta (Rate Limiting) | ❌ Poza zasięgiem DAST | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Zgodnie z *Katalogiem aplikacji testowych* (str. 6), łamanie haseł wymaga dedykowanego ataku słownikowego (np. Hydra / ZAP Fuzzer), którego automatyczny skaner sam nie wykonuje. |
| 13 | **`upload`** (`/vulnerabilities/upload/`) | **Unrestricted File Upload** – wgrywanie pliku `.php` zamiast obrazka | ❌ Poza zasięgiem DAST | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Automatyczne skanery DAST nie generują i nie wykonują samoczynnie webshelli PHP w formularzach `multipart/form-data`. |
| 14 | **`captcha`** (`/vulnerabilities/captcha/`) | **Insecure CAPTCHA** – dwuetapowy proces zmiany hasła z pominięciem weryfikacji `step=2` | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Podatność logiczna wielokrokowa (manipulacja parametrem `step=1` $\rightarrow$ `step=2`) – poza zasięgiem skanerów wzorcowych. |
| 15 | **`javascript`** (`/vulnerabilities/javascript/`) | **JavaScript Attacks** – walidacja tokenu MD5/ROT13 zaszyta w kodzie JS po stronie klienta | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga inżynierii wstecznej skryptu JS i obliczenia hasha dla słowa `success`. |
| 16 | **`authbypass`** / **`bac`** | **Authorisation Bypass / Broken Access Control** – dostęp do danych o niższym poziomie uprawnień | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Skaner działający na jednej sesji (`admin`) nie wie, które zasoby powinny być ukryte dla zwykłego użytkownika (wymaga porównania dwóch ról). |
| 17 | **`cryptography`** (`/vulnerabilities/cryptography/`) | **Cryptography** – błędy implementacji szyfrowania ECB / Padding Oracle | ❌ Podatność logiczna | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Wymaga kryptoanalizy tokenów sesyjnych / szyfrogramów. |
| 18 | **`api`** (`/vulnerabilities/api/`) | **API Vulnerabilities** – wewnętrzne endpointy REST wymagające specyfikacji OpenAPI | ⚠️ Wymaga importu OpenAPI | ❌ **Pominięto** | ❌ **Pominięto** | ❌ **Pominięto** | Endpointy API wywoływane są dynamicznie przez JS; bez zaimportowania pliku definicji OpenAPI klasyczny Spider ich nie testuje. |

---

## 4. Podsumowanie Klasyfikacji Wyników (Wymagane na ocenę 4.0)

Zgodnie z punktem 5.3 i 6 dokumentu *Założenia projektu*, wyniki każdego narzędzia zostały podzielone na cztery kategorie względem klucza odpowiedzi DVWA:
1. **Wykryte podatności z listy (True Positives – z klucza `/vulnerabilities/*`)**
2. **Niewykryte podatności z listy (False Negatives – pominięte moduły DVWA)**
3. **Zgłoszenia spoza listy (True Positives – realne błędy konfiguracji aplikacji/serwera poza katalogiem `/vulnerabilities/*`)**
4. **Fałszywe alarmy (False Positives – błędne trafienia narzędzia)**

### 4.1. Zbiorcza Tabela Porównawcza Narzędzi na aplikacji DVWA

| Kryterium porównawcze | OWASP ZAP 2.17.0 (Skan właściwy `security=low`) | Nuclei v3.11.1 (`nuclei` + `nuclei_full -dast`) | Nikto 2.6.1 / 2.5.0 (`standard` / `auth -C all`) |
| :--- | :---: | :---: | :---: |
| **1. Wykryte podatności z listy modułów DVWA (na 10 modułów w zasięgu DAST)** | **8 / 10 modułów (80%)**<br>(`sqli`, `xss_r`, `xss_s`, `exec`, `fi` [LFI+RFI], `open_redirect`, `csp`, `weak_id`/`csrf`) | **3 / 10 modułów (30%)**<br>(`xss_r`, `fi` [LFI], `open_redirect` [2 warianty]) | **0 / 10 modułów (0%)**<br>*(narzędzie serwerowe – nie bada logiki formularzy)* |
| **2. Niewykryte z listy modułów DVWA (w zasięgu DAST)** | **2 moduły**<br>(`sqli_blind`, `xss_d`) + 8 modułów logicznych poza zasięgiem DAST | **7 modułów**<br>(`sqli`, `sqli_blind`, `xss_s`, `xss_d`, `exec`, `csp`, `weak_id`) + 8 logicznych | **Wszystkie moduły aplikacyjne**<br>(zgodnie z charakterystyką narzędzia w *Katalogu*) |
| **3. Prawdziwe zgłoszenia spoza listy modułów (Konfiguracja, Serwer, Nagłówki)** | **14 typów alertów**<br>• *Parameter Tampering* w `security.php` (wyciek błędów PHP 8.5)<br>• Brak nagłówków `CSP`, `X-Frame-Options`, `X-Content-Type-Options`<br>• Wyciek wersji `Apache/2.4` i `PHP/8.x`<br>• `HTTP Only Site` | **5 znalezisk**<br>• **Krytyczna ekspozycja `/setup.php`** (`dvwa-setup` - **High**)<br>• **Ekspozycja `/phpinfo.php`** (**Low**)<br>• Plik `/robots.txt`<br>• Detekcja wersji `Apache` i `PHP` | **9 znalezisk**<br>• **Otwarty moduł Apache `/server-status`**<br>• Strona logowania `/login.php`<br>• Wyciek `Apache` i `PHP`<br>• Kompleksowy audyt brakujących nagłówków (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Permissions-Policy`, `Referrer-Policy`) |
| **4. Fałszywe alarmy (False Positives)** | **3 w nowym skanie / 4 w skanie `impossible`**<br>• *SQLi* na `login.php` (w skanie `impossible`)<br>• *XSLT Injection* na `instructions.php`<br>• *Error / Debug Disclosure* w arabskim pliku dokumentacji `README.ar.md`<br>• *Buffer Overflow* na `info.php` | **1 (bardzo niski poziom FP)**<br>• `waf-detect: apachegeneric` (Info) w skanie podstawowym.<br>• **0 False Positives** w skanie `-dast`! | **1 w skanie zwykłym / 11 w skanie `-C all`**<br>• Brak nagłówka `HSTS` na porcie nieszyfrowanym HTTP<br>• W skanie `-C all` z sesją: **10 fałszywych trafień backdoorów** (WordPress, D-Link, `///etc/hosts`) z powodu kodów `200 OK` |
| **5. Czas działania** | **~15–25 minut** (Spider + pełny Active Scan) | **~1–2 minuty** (oba przebiegi łącznie) | **15 sekund** (standard) / **48 sekund** (`-C all`) |
| **6. Zużycie zasobów i problemy z uruchomieniem** | • Wysokie zużycie pamięci RAM (**95–96%** w sekcji *Insights*)<br>• Wymaga wykluczenia `logout.php`, `setup.php` i `security.php` oraz ręcznego podania ciasteczek (`Replacer`), inaczej skaner sam się wylogowuje lub zmienia hasło przez moduł CSRF. | • Bardzo niskie zużycie zasobów, błyskawiczna praca.<br>• Brak wbudowanego Spidera – wymaga podania listy endpointów z parametrami (`-l urls.txt`) oraz flagi `-dast`, a także nie parsuje formularzy POST z HTML. | • Bardzo niskie zużycie zasobów, proste uruchomienie w kontenerze Podmana (`--network=host`).<br>• Zbyt agresywne flagi (`-C all` z sesją) powodują wysyp fałszywych alarmów opartych na kodach odpowiedzi HTTP. |

---

## 5. Wnioski Końcowe do Obrony Projektu

1. **Zgodność wyników z teorią (*Katalog aplikacji testowych* oraz *Katalog narzędzi klasycznych*):**
   * Eksperyment w pełni potwierdził założenia z dokumentacji projektowej: DVWA jako klasyczna aplikacja wielostronicowa w PHP jest idealnym celem dla dynamicznych skanerów aplikacyjnych (DAST), **ale tylko pod warunkiem prawidłowego przekazania sesji (`PHPSESSID`), ustawienia ciasteczka `security=low` oraz zablokowania ścieżki `logout.php`**.
   * Bez tych zabiegów (jak pokazał pierwszy skan ZAP z 18.11) nawet najbardziej zaawansowany skaner bada wyłącznie ekran logowania i dokumentację, zwracając jedynie szum i fałszywe alarmy.

2. **Dlaczego nawet poprawnie skonfigurowany skaner DAST nie wykrywa 100% modułów DVWA?**
   * Spośród 18–19 modułów DVWA aż **8–9 modułów to podatności logiczne, kryptograficzne lub wielokrokowe** (`Brute Force`, `Insecure CAPTCHA`, `File Upload`, `JavaScript Attacks`, `Authorisation Bypass`, `Cryptography`, `API`), które wymagają zrozumienia kontekstu biznesowego, złamania hasha, wgrania webshella lub porównania uprawnień dwóch różnych kont. Automatyczny fuzzer DAST z definicji nie szuka tego typu błędów.
   * Z kolei w grupie **10 modułów technicznych będących w zasięgu DAST**, **OWASP ZAP wykrył aż 80% z nich (8/10)**, w tym pełne wykonanie poleceń systemowych (RCE z odczytem `/etc/passwd`), LFI, RFI, SQL Injection, Reflected/Stored XSS, Open Redirect oraz błędy CSP.

3. **Komplementarność badanej trójki narzędzi (ZAP + Nuclei + Nikto):**
   * **OWASP ZAP** wygrał bezapelacyjnie w kategorii **głębokiego testowania logiki i parametrów aplikacji** (zarówno GET, jak i POST).
   * **Nuclei** okazało się najprecyzyjniejszym narzędziem (niemal zero fałszywych alarmów), które jako jedyne wykryło **krytyczną lukę ekspozycji instalatora `/setup.php` (`dvwa-setup`)** pozwalającą na zresetowanie bazy bez logowania oraz plik `/phpinfo.php`, a po włączeniu trybu `-dast` potwierdziło też **LFI, XSS i Open Redirect**.
   * **Nikto** w zaledwie 15 sekund wykonało najdokładniejszy **audyt konfiguracji serwera Apache**, jako jedyne wykrywając otwarty moduł diagnostyczny **`/server-status`** oraz komplet brakujących nagłówków przeglądarkowych (`Permissions-Policy`, `Referrer-Policy`). Jednocześnie test z flagą `-C all` udowodnił, że narzędzia oparte na prostym sprawdzaniu ścieżek słownikowych i kodów `200 OK` są podatne na fałszywe alarmy o backdoorach, gdy aplikacja przechwytuje adresy URL.
