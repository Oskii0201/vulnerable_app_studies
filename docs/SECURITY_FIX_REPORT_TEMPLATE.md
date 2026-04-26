# Security Fix Report — szablon

Wypełnij po stronie naprawczej. Jedna sekcja per podatność z [VULNERABILITIES.md](VULNERABILITIES.md).

---

## Metadane

- **Aplikacja:** vulnerable-app (projekt 2)
- **Autor raportu:**
- **Data:**
- **Wersja przed (commit):**
- **Wersja po (commit):**

---

## Tabela podsumowująca

| # | Podatność | OWASP | Status | Walidacja | PR / commit |
|---|-----------|-------|--------|-----------|-------------|
| 1 | SQL Injection w logowaniu | A03 | ☐ otwarta / ☐ naprawiona | ☐ | |
| 2 | SQL Injection w wyszukiwarce | A03 | | ☐ | |
| 3 | Hasła plain text | A02 | | ☐ | |
| 4 | Mass Assignment is_admin | A04 | | ☐ | |
| 5 | Stored XSS w komentarzach | A03 | | ☐ | |
| 6 | Stored XSS w treści postu | A03 | | ☐ | |
| 7 | Reflected XSS w wyszukiwarce | A03 | | ☐ | |
| 8 | IDOR + ujawnione hasło | A01 | | ☐ | |
| 9 | Brak autoryzacji adminowej | A01 | | ☐ | |
| 10 | Insecure file upload | A04/A05 | | ☐ | |
| 11 | Path Traversal | A01/A03 | | ☐ | |
| 12 | Brak CSRF | A01 | | ☐ | |
| 13 | Słaba konfiguracja sesji | A07/A05 | | ☐ | |
| 14 | Brak nagłówków bezpieczeństwa | A05 | | ☐ | |
| 15 | Verbose errors | A05/A09 | | ☐ | |
| 16 | Brak rate limitingu | A07 | | ☐ | |
| 17 | Brak walidacji wejścia | A04 | | ☐ | |

---

## Sekcja per podatność (skopiuj 17×)

### #X — Tytuł podatności

**OWASP Top 10 2021:**
**CWE:**
**Plik(i):**

#### 1. Jaka luka
Krótki opis problemu.

#### 2. Jak została wykorzystana
Payload / kroki ataku (link do REPRODUCTION.md sekcji #X).

#### 3. Jak została usunięta
- Zmiany w kodzie:
- Użyte biblioteki / mechanizmy (np. `bcrypt`, `helmet`, `express-rate-limit`):
- Diff (commit hash lub patch):

```diff
- stary kod
+ nowy kod
```

#### 4. Jak zweryfikowano poprawkę
- Powtórzenie ataku z REPRODUCTION.md → wynik (np. `400 Bad Request`, brak XSS, brak dostępu).
- Dodany test (jeśli jest): plik + komenda uruchomienia.
- Screenshot / output:

#### 5. Pozostałe ryzyko / uwagi
Co jeszcze można poprawić, czego ten fix nie pokrywa.

---

## Podsumowanie

- Liczba naprawionych podatności:  / 17
- Pozostałe otwarte (z uzasadnieniem):
- Czas pracy:
- Wnioski / czego się nauczyłem(am):
