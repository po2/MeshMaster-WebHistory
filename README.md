# Mesh Master - Web History

MeshCentral plugin za praćenje posjećenih web stranica na odabranim Windows računalima, u odabranom razdoblju.
Samostalan plugin: radi i bez Mesh Mastera, a može se instalirati uz njega i uz Mesh Master - Serial Numbers.

> **Samo za administratore servera.** Plugin ne obavještava korisnike računala. Prije upotrebe provjerite da je praćenje
> u skladu s pravilnikom tvrtke i propisima (GDPR, radno pravo).

## Što prikuplja

- **Povijest preglednika** Chrome, Edge i Firefox, za sve Windows korisnike na računalu i sve profile preglednika:
  vrijeme posjete, Windows korisnik, preglednik, profil, adresa (URL) i naslov stranice.
  Bez stranica unutar okvira (reklame i slično) i bez ponovnih učitavanja.
- **DNS upiti Windowsa** (po želji): domene koje računalo otvara, i izvan preglednika (ostali programi, privatni/incognito prozori),
  s brojem upita, vremenom prvog i zadnjeg upita i programom koji je pitao.
  Za razdoblje praćenja uključuje se zapisnik *Microsoft-Windows-DNS-Client/Operational* (i povećava na 50 MB);
  na kraju se vraća kako je bio.

Stranice otvorene u privatnom (incognito) prozoru ne ostaju u povijesti preglednika; njihove domene vide se samo u DNS upitima.

## Kako radi

1. Na stranici **Posjećene web stranice** (ikona globusa u lijevom izborniku) kliknite **Novo praćenje**.
   Odaberite računala (grupa, pretraga, kvačice), razdoblje **od – do** (najdulje 90 dana), koliko često se čita (zadano svakih 15 minuta)
   i treba li i DNS upite.
2. Na svakom računalu plugin napravi mapu `C:\ProgramData\MeshMaster\webhistory` i zakazani zadatak **\MeshMaster WebHistory**
   koji se pokreće kao SYSTEM. Mapa i `C:\ProgramData\MeshMaster` iznad nje smiju pripadati samo SYSTEM-u ili Administratorima,
   ne smiju biti poveznice i samo oni imaju prava na njih; ako to nije tako (npr. mapu je unaprijed napravio običan korisnik),
   praćenje se ne pokreće i javlja se zašto.
   Zadatak u svakom krugu kopira baze povijesti preglednika (preglednik ih drži otvorene) i čita samo nove posjete
   (SQLite koji je dio Windowsa, `winsqlite3.dll` iz System32). Baze su u profilima korisnika, pa se čitaju kao nepouzdane:
   bez funkcija iz sheme, bez zapisivanja i samo ako su tablice prave tablice. Ništa se ne instalira.
3. Podaci čekaju na računalu dok ih server ne preuzme: server ih kopira svakih nekoliko minuta dok je računalo online,
   te još jednom na kraju razdoblja. Računalo koje je bilo offline pošalje sve kad se spoji.
   Ako je računalo offline kad se praćenje pokreće, pokrenut će se kad se spoji.
4. Na kraju razdoblja zadatak se sam briše, a DNS zapisnik se vraća kako je bio (ako je prije bio isključen, i očisti se).
   Kad server preuzme sve, podaci se brišu i s računala. **Zaustavi** to radi odmah, a podaci na serveru ostaju.
   **Obriši** zaustavlja praćenje i briše podatke na serveru i na računalu.
   Plugin briše samo svoj zadatak: ako u Task Scheduleru postoji tuđi zadatak istog imena, ne dira ga i javlja to.

Početak razdoblja može biti i do 30 dana unatrag: tada se iz povijesti preglednika čitaju i posjete od tog trenutka
(DNS upiti tek od pokretanja).

## Pregled podataka

- **Praćenje**: računala, stanje (aktivno, čeka da se računalo spoji, završeno, greška), razdoblje, zadnje čitanje na računalu,
  zadnji dohvat na server, broj zapisa, tko je pokrenuo, pročitani preglednici. Gumbi **Prikaži**, **Dohvati**, **Zaustavi**, **Obriši**.
- **Posjete**: sve posjete, najnovije prve.
- **Domene**: broj posjeta (iz povijesti preglednika) i DNS upita po domeni, računala, korisnici, prvi i zadnji put.
  Klik na domenu prikazuje njezine posjete.
- **DNS upiti**: domene iz DNS zapisnika, broj upita i program.

Filtri: računalo, Windows korisnik, preglednik, razdoblje i pretraga (sve riječi, u adresi i naslovu). **Preuzmi CSV** (za Excel)
daje sve retke koji odgovaraju filtrima.

Pokretanje, zaustavljanje, brisanje i svaki pregled podataka zapisuju se u **događaje uređaja** (kao „Run commands“):
pregled najviše jednom u 15 minuta po korisniku i računalu, a svako preuzimanje CSV-a uvijek.

## Čuvanje podataka

- Na serveru: `meshcentral-data/meshmaster-webhistory.json` (računala i stanje) i `meshcentral-data/meshmaster-webhistory/` (podaci).
  Podaci stariji od **30 dana** (prema vremenu posjete) brišu se automatski.
- Na računalu: podaci se čuvaju dok ih server ne preuzme (najdulje 35 dana); nakon zadnjeg dohvata brišu se.
- Server sprema samo poznata polja, provjerenog oblika i ograničene duljine, najviše 200 MB po računalu.

## Uvjeti

- Windows 10 / 11 ili Windows Server 2016 i noviji (za povijest preglednika treba `winsqlite3.dll`). Računala s drugim sustavima
  ne nude se za odabir.
- Administrator servera vidi i pokreće praćenje samo na računalima na kojima smije pokretati naredbe (grupa uređaja ili prava na uređaj).

## Instalacija

1. **My Server → Plugins → Download plugin**, upišite:
   `https://raw.githubusercontent.com/po2/MeshMaster-WebHistory/main/config.json`
2. **Install**, zatim ponovno pokrenite MeshCentral (`sudo systemctl restart meshcentral`) da agenti dobiju novi core.
3. Osvježite MeshCentral u pregledniku (F5). U lijevom izborniku pojavljuje se ikona globusa (samo administratorima servera).

## Testovi

```bash
npm test
```

Testovi PowerShell dijela pokreću se u `pwsh` na Linuxu na pravim SQLite bazama sa shemom preglednika
(potrebni su `pwsh`, `python3` i `libsqlite3`; inače se preskaču). Dijelovi koji postoje samo na Windowsima (profili korisnika,
DNS zapisnik, Task Scheduler) u tim su testovima zamijenjeni.
