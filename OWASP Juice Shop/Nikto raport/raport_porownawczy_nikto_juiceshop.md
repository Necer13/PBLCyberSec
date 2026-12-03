# Raport Porównawczy — Nikto vs Oczekiwane Podatności OWASP Juice Shop

**Data opracowania:** 03.12.2026  
**Badany obiekt (Target):** OWASP Juice Shop (`http://juice-shop:3000` / `http://10.89.2.3:3000`)  
**Analizowany raport surowy:** [nikto_juiceshop_report.html](file:///c:/Studia/magisterskie/pbl/PBLCyberSec/OWASP%20Juice%20Shop/Nikto%20raport/nikto_juiceshop_report.html)  
**Narzędzie:** Nikto 2.5.0  
**Czas skanowania:** 60 sekund (`2026-11-30 12:26:52` – `12:27:52`)  
**Statystyki skanu:** 7 799 żądań, 2 błędy, **81 zgłoszeń (findings)**

---

## 1. Ocena techniczna i metodologiczna skanu

| Kryterium | Ocena | Szczegóły |
| :--- | :---: | :--- |
| **Poprawność uruchomienia** | ✅ **OK** | Skan zakończył się poprawnie w 60 s (7 799 żądań, tylko 2 błędy sieciowe), generując czytelny raport HTML. |
| **Dopasowanie narzędzia do celu** | ⚠️ **Ograniczone** | Zgodnie z *Katalogiem narzędzi klasycznych*, **Nikto** jest skanerem serwera WWW i znanych ścieżek/nagłówków, a nie crawlerem SPA ani fuzzerem API REST. |
| **Wpływ architektury SPA (Angular)** | ❌ **Bardzo duży szum (FP)** | Dla nieistniejących ścieżek Angular zwraca główny plik `index.html` z kodem **`200 OK`** zamiast `404 Not Found`. Spowodowało to aż **71 fałszywych alarmów** spośród 81 zgłoszeń (**87,7% False Positives**). |
| **Pokrycie listy wyzwań Juice Shop** | ⚠️ **Minimalne** | Z ponad 100 wyzwań Juice Shop (`/api/Challenges/`) Nikto dotknęło jedynie **obszaru ujawnienia zasobów (`/ftp/`, `/robots.txt`)** oraz błędnej konfiguracji nagłówków/CORS. Wszystkie podatności w `/rest/` i `/api/` pozostały poza jego zasięgiem. |

---

## 2. Klasyfikacja wszystkich 81 zgłoszeń z raportu Nikto

Analiza surowego raportu [nikto_juiceshop_report.html](file:///c:/Studia/magisterskie/pbl/PBLCyberSec/OWASP%20Juice%20Shop/Nikto%20raport/nikto_juiceshop_report.html) pozwala podzielić 81 wpisów na następujące grupy:

### A. Prawdziwe znaleziska (True Positives – 9 wpisów)

1. **Publicznie dostępny katalog `/ftp/` oraz wskazanie go w `/robots.txt`** (3 wpisy):
   * `GET /robots.txt`: *contains 1 entry which should be manually viewed.*
   * `GET /ftp/` (z `/robots.txt`): *Entry '/ftp/' is returned a non-forbidden or redirect HTTP code (200).*
   * `GET /ftp/`: *This might be interesting.*
   * **Znaczenie w Juice Shop:** Katalog `/ftp/` zawiera wrażliwe pliki testowe aplikacji (m.in. `acquisitions.md`, `package.json.bak`, `coupons_2013.md.bak`), które odpowiadają wyzwaniom z kategorii **Sensitive Data Exposure** (np. *Confidential Document*, *Forgotten Sales Backup*, *Forgotten Developer Backup*).
2. **Dostępny katalog `/public/`** (1 wpis):
   * `GET /public/`: *This might be interesting.* (ekspozycja zasobów publicznych serwera).
3. **Zbyt permisywna polityka CORS** (1 wpis):
   * `GET /`: *Retrieved access-control-allow-origin header: `*`.* (dowolna domena może odpytywać API).
4. **Brakujące lub przestarzałe nagłówki bezpieczeństwa HTTP** (3 wpisy):
   * `GET /`: *Suggested security header missing: `content-security-policy`.*
   * `GET /`: *Suggested security header missing: `referrer-policy`.*
   * `GET /`: *`X-Frame-Options` header is deprecated and was replaced with the Content-Security-Policy HTTP header with the frame-ancestors directive instead.*
5. **Niestandardowy nagłówek aplikacyjny `x-recruiting`** (1 wpis):
   * `GET /`: *Uncommon header(s) 'x-recruiting' found, with contents: `/#/jobs`.* (celowy nagłówek informacyjny Juice Shop).

### B. Fałszywe alarmy (False Positives – 72 wpisy, 88,9% wszystkich zgłoszeń)

1. **70x nieistniejące pliki kopii zapasowych i certyfikatów (`HEAD` $\rightarrow$ `200 OK`):**
   * Przykłady: `/database.pem`, `/archive.alz`, `/backup.tar.lzma`, `/backup.jks`, `/dump.jks`, `/10.89.2.3.cer`, `/juice-shop.jks`, `/dump.war`, `/archive.tgz` itd.
   * **Przyczyna:** Aplikacja SPA (Angular) przechwytuje nieznane ścieżki i zamiast `404 Not Found` serwuje stronę główną z kodem `200 OK`. Nikto traktuje kod `200` na zapytaniu `HEAD` jako potwierdzenie istnienia pliku.
2. **1x `GET /.htpasswd` (*Contains authorization information*):**
   * **Przyczyna:** Ten sam mechanizm fallbacku SPA (`200 OK` zwracający `index.html` zamiast pliku `.htpasswd`, który w aplikacji Node.js/Express nie istnieje).
3. **1x `GET /` – brak `strict-transport-security` (HSTS):**
   * **Przyczyna:** Skan przeprowadzono lokalnie po nieszyfrowanym protokole HTTP (`http://10.89.2.3:3000`), gdzie nagłówek HSTS nie ma zastosowania.

---

## 3. Porównanie: Oczekiwane podatności OWASP Juice Shop vs Wyniki Nikto

Zgodnie z *Katalogiem aplikacji testowych* (Rozdział 3) OWASP Juice Shop zawiera ponad 100 udokumentowanych wyzwań (`/api/Challenges/`), z czego tylko część ma charakter techniczny osiągalny dla skanerów automatycznych, a pozostałe to zadania logiczne, łamigłówki i błędy biznesowe.

Poniższa tabela zestawia **główne kategorie podatności oczekiwane w Juice Shop** z faktycznym wynikiem narzędzia **Nikto**:

| Kategoria podatności w Juice Shop | Przykładowe oczekiwane podatności / zasoby | Czy w zasięgu Nikto? | Wynik Nikto | Wyjaśnienie rozbieżności |
| :--- | :--- | :---: | :---: | :--- |
| **Sensitive Data Exposure / Security Misconfiguration** | Odsłonięty katalog `/ftp/`, `/robots.txt`, `/metrics` (Prometheus), `/api-docs`, `/rest/admin/application-configuration` | ✅ **Częściowo** | ✅ **Wykryto częściowo** (`/ftp/`, `/robots.txt`, `/public/`, `CORS: *`, brak `CSP`/`Referrer-Policy`) | Nikto wykryło `/robots.txt` i `/ftp/`, ale **pominęło** `/metrics` oraz `/api-docs/swagger.json` (wykryte przez Nuclei/ZAP), ponieważ nie ma ich w domyślnym słowniku Nikto. |
| **SQL Injection** | `GET /rest/products/search?q='(`, logowanie `POST /rest/user/login` | ❌ **Nie** | ❌ **Pominięto** | Nikto nie skanuje parametrów zapytań REST API ani formularzy logowania JSON. |
| **Cross-Site Scripting (XSS – DOM / Reflected / Stored)** | Wyszukiwarka `/#/search?q=...`, opinie produktów, śledzenie zamówień | ❌ **Nie** | ❌ **Pominięto** | Interfejs jest budowany po stronie klienta w Angularze (SPA). Nikto nie wykonuje JavaScriptu (brak silnika przeglądarki / AJAX Spidera) i nie testuje pól tekstowych. |
| **Vulnerable & Outdated Components** | Podatna biblioteka `DOMPurify` w `/api-docs/swagger-ui-bundle.js`, stare zależności Node.js | ❌ **Nie** | ❌ **Pominięto** | Nikto nie analizuje wersji bibliotek JS po stronie klienta ani drzewa zależności `package.json` (od tego jest ZAP / SCA np. Trivy). |
| **Verbose Errors / Stack Trace** | Błąd `500` na `GET /api` ujawniający Express i ścieżki serwera | ⚠️ **Rzadko** | ❌ **Pominięto** | Nikto nie odpytało specyficznego endpointu `/api` w sposób wywołujący błąd parsera/routera Express. |
| **Broken Access Control / IDOR / JWT** | Dostęp do cudzych koszyków (`/rest/basket/:id`), manipulacja rolą przy rejestracji, słaby klucz JWT, panel `/#/administration` | ❌ **Nie** | ❌ **Pominięto** | Wymaga zalogowanej sesji JWT, znajomości endpointów `/rest/` i `/api/` oraz rozumienia logiki uprawnień. |
| **Podatności logiczne i łamigłówki** | Ujemna cena/ilość w koszyku, *Score Board* (`/#/score-board`), *Zero Stars*, *Payback Time* | ❌ **Nie** | ❌ **Pominięto** | Zgodnie z *Katalogiem aplikacji testowych*, błędy biznesowe i łamigłówki są całkowicie poza zasięgiem klasycznych skanerów wzorcowych. |

---

## 4. Zestawienie zbiorcze (wymagane do oceny porównawczej)

| Metryka | Wartość dla Nikto 2.5.0 na OWASP Juice Shop |
| :--- | :--- |
| **Łączna liczba zgłoszeń** | **81** |
| **True Positives (z listy oczekiwanych / zasobów Juice Shop)** | **4** (`/ftp/` z `robots.txt`, `/ftp/`, `/robots.txt`, `x-recruiting: /#/jobs`) |
| **True Positives (spoza listy wyzwań – konfiguracja HTTP/CORS)** | **5** (`CORS: *`, `/public/`, brak `CSP`, brak `Referrer-Policy`, przestarzały `X-Frame-Options`) |
| **False Positives (fałszywe alarmy)** | **72** (70x nieistniejące backupy `HEAD 200`, 1x `/.htpasswd`, 1x HSTS na HTTP) |
| **Precyzja (Precision)** | **11,1%** (9 TP / 81 wszystkich zgłoszeń) |
| **Główne luki pominięte (False Negatives)** | Wszystkie podatności warstwy API i SPA: SQLi (`/rest/products/search`), XSS (DOM/Stored), podatny `DOMPurify`, otwarte `/metrics` Prometheusa, `/api-docs`, stack trace na `/api` oraz cały zbiór wyzwań logicznych/IDOR. |

---

## 5. Wnioski końcowe

1. **Wynik „Nikto prawie nic nie znalazło w Juice Shop” jest w pełni oczekiwany i poprawny metodologicznie:**  
   Zgodnie z *Założeniami projektu* oraz *Katalogiem aplikacji testowych*, aplikacje typu **SPA + REST API** są jednym z najtrudniejszych celów dla klasycznych skanerów serwerowych. Nikto nie obsługuje JavaScriptu, nie rozumie routingu Angulara (`/#/`) i nie otrzymuje specyfikacji OpenAPI do badania ścieżek `/rest/` i `/api/`.
2. **Kluczowy problem pomiarowy — fallback `200 OK` w SPA:**  
   Najważniejszą obserwacją z raportu Nikto jest **88,9% fałszywych alarmów**, wynikających wyłącznie z tego, że Angular dla każdego nieznanego adresu zwraca `index.html` z kodem `200 OK`. Pokazuje to, dlaczego w nowoczesnych aplikacjach SPA wyniki skanerów opartych o słowniki ścieżek i kody statusu HTTP wymagają ręcznej weryfikacji.
3. **Realna wartość dodana Nikto na Juice Shop:**  
   Mimo ograniczeń w warstwie aplikacyjnej, w ciągu 60 sekund Nikto poprawnie zidentyfikowało realne problemy konfiguracyjne na poziomie serwera WWW: otwarty katalog **`/ftp/`** (ujawniony przez `/robots.txt`), zbyt permisywny nagłówek **`Access-Control-Allow-Origin: *`** oraz brakujące nagłówki bezpieczeństwa (`CSP`, `Referrer-Policy`).
