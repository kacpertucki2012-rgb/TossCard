# TossCard na Vercel (demo, wirtualne środki)

1. Wgraj folder na GitHub albo uruchom `npx vercel` w tym folderze.
2. W projekcie Vercel: Storage -> Marketplace -> Neon (Postgres) -> Connect. To ustawia zmienną DATABASE_URL.
3. Konto administratora, wybierz jedno:
   - nic nie ustawiaj: pierwsze zarejestrowane konto zostaje adminem (zarejestruj się od razu po wdrożeniu),
   - albo ustaw ADMIN_USER (domyślnie vbsv) i ADMIN_PASSWORD, a konto powstanie samo przy pierwszym wywołaniu API.
4. Zrób Redeploy. Admin: Ustawienia -> Panel admina -> dopisywanie waluty do portfeli (z logiem).
Tabele tworzą się automatycznie. Brak prawdziwych płatności.
