# Projekt 2 — Naprawa podatnej aplikacji po audycie

Celowo podatna aplikacja webowa ("tablica ogłoszeń") do hardeningu w ramach
zadania nr 2 z zestawienia projektów 2026.

## Stack

- Node.js 18+
- Express 4
- better-sqlite3 (baza w pliku `vulnerable/app.db`)
- EJS (widoki)
- multer (upload plików)

## Struktura

```
vulnerable/   — celowo dziurawa aplikacja (do utwardzenia)
docs/         — lista podatności, kroki reprodukcji, szablon raportu
```

## Uruchomienie

```bash
cd vulnerable
npm install
npm run seed     # zasiej testowych userów i posty
npm start        # http://localhost:3000
```

Konta testowe (po `npm run seed`):

- `admin` / `admin123` (admin)
- `alice` / `password1`
- `bob` / `qwerty`

## Co dalej

1. Przeczytaj [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md) — pełna lista podatności z mapowaniem na OWASP Top 10 2021.
2. Powtórz ataki według [docs/REPRODUCTION.md](docs/REPRODUCTION.md) — żeby zobaczyć każdą podatność na żywo.
3. Naprawiaj po kolei i wypełniaj [docs/SECURITY_FIX_REPORT_TEMPLATE.md](docs/SECURITY_FIX_REPORT_TEMPLATE.md).
