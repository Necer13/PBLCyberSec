# Analiza porównawcza: skan Nuclei vs. wyzwania OWASP Juice Shop


## 1. Zestawienie wszystkich wykryć Nuclei

| Szablon (`template-id`) | Adres| Szczegóły / Matcher |
| :--- | :---: | :--- |
| `prometheus-metrics` |`http://juice-shop:3000/metrics` | Publiczna ekspozycja metryk aplikacji |
| `swagger-api` |`http://juice-shop:3000/api-docs/swagger.json` | Publiczna specyfikacja OpenAPI |
| `owasp-juice-shop-detect` |`http://juice-shop:3000` | Identyfikacja OWASP Juice Shop |
| `robots-txt` | `http://juice-shop:3000/robots.txt` | Dostępny plik `robots.txt` |
| `robots-txt-endpoint` | `http://juice-shop:3000/robots.txt` | Wyodrębniona ścieżka: `/ftp` |
| `security-txt` |`http://juice-shop:3000/.well-known/security.txt` | Kontakt: `mailto:donotreply@owasp-juice.shop` |
| `x-recruiting-header` | `http://juice-shop:3000` | Nagłówek `X-Recruiting: /#/jobs` |
| `tech-detect` | `http://juice-shop:3000` | Wykryto: `google-font-api` |
| `fingerprinthub-web-fingerprints` |`http://juice-shop:3000` | Dopasowanie: `qm-system` |
| `addeventlistener-detect` | `http://juice-shop:3000` | Wykryto użycie `addEventListener` |
| `http-missing-security-headers` | `http://juice-shop:3000` | Brak 6 nagłówków bezpieczeństwa HTTP (szczegóły w sekcji 3.3) |

---

## 2. Porównanie z juice

Narzędzie wykryło tylko 1 z 75 pozycji. Powodem tego jest połączenie ograniczeń samego skanera opartego na szablonach HTTP oraz specyfiki wyzwań z pliku YAML:

- Wiele wyzwań wymaga konkretnego przepływu, wielu kroków lub modyfikacji stanu po stronie API i interfejsu, czego standardowe dopasowania z szablonów Nuclei nie realizują.

- Część pozycji wymaga wiedzy zewnętrznej lub analizy zasobów i kodu aplikacji.

- Wiele wyzwań ma w YAML flagę disabledEnv: [Docker, Heroku], przez co w określonych środowiskach nie są dostępne lub nie działają w standardowy sposób. Tutaj: docker.

## 3. Wnioski

Narzędzie nuclei służy do technicznej analizy aplikacji i jej poprawności, nie logicznej spójności aplikacji. Narzędzie sprawdza endpointy i odpowiedzi api.