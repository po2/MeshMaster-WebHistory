# Promjene

## 0.1.1

Sigurnosni ispravci.

- **Mapa na računalu:** `C:\ProgramData\MeshMaster` i `webhistory` smiju pripadati samo SYSTEM-u ili Administratorima, ne smiju biti poveznice (junction / simbolička veza) i samo oni imaju prava na njih. Prije je običan korisnik mogao unaprijed napraviti mapu `C:\ProgramData\MeshMaster` i podmetnuti skriptu koju zadatak pokreće kao SYSTEM. Ako mapa nije ispravna, praćenje se ne pokreće i javlja se zašto. Brisanje mape nikad ne slijedi poveznice.
- **Baze preglednika** čitaju se kao nepouzdane (SQLite: bez funkcija iz sheme, ništa se ne zapisuje, provjera stranica), samo ako su tablice prave tablice, a `winsqlite3.dll` se učitava s punom putanjom iz System32.
- **Prava po računalu:** administrator servera vidi, zaustavlja i briše samo računala na kojima smije pokretati naredbe (grupa uređaja ili prava na uređaj).
- **Ništa ne ostaje na računalu:** nakon zadnjeg dohvata (kraj razdoblja ili Zaustavi) podaci se brišu i s računala, ali tek kad ih server ima sve. Ako je DNS zapisnik prije bio isključen, na kraju se i očisti.
- **Podaci s računala se provjeravaju:** server sprema samo poznata polja, provjerenog oblika i ograničene duljine, najviše 200 MB po računalu.

## 0.1.0

Prva verzija.

- Praćenje posjećenih web stranica na odabranim Windows računalima u odabranom razdoblju (od – do, najdulje 90 dana). Računala se biraju kao na stranici Speedtest u Mesh Masteru (grupa, pretraga, kvačice).
- Povijest preglednika Chrome, Edge i Firefox svih Windows korisnika na računalu: vrijeme, korisnik, preglednik, profil, adresa i naslov stranice.
- DNS upiti Windowsa (po želji): domene koje računalo otvara, i izvan preglednika, s brojem upita i programom. Za razdoblje praćenja uključuje se zapisnik „DNS Client“, a na kraju se vraća kako je bio.
- Na računalu zakazani zadatak (kao SYSTEM) čita nove podatke svakih 15 minuta (može i 5 min – 4 h). Podaci čekaju na računalu dok ih server ne preuzme. Na kraju razdoblja zadatak se sam briše. Ručno: Zaustavi i Obriši.
- Na serveru se podaci čuvaju 30 dana, a zatim se automatski brišu.
- Stranica s karticama Praćenje, Posjete, Domene i DNS upiti: filtri po računalu, korisniku, pregledniku i razdoblju, pretraga, klik na domenu, CSV za Excel.
- Samo za administratore servera. Pokretanje, zaustavljanje, brisanje i svaki pregled podataka zapisuju se u događaje uređaja.
- Izgled prati MeshCentral: odabranu temu, svijetli/tamni način i vlastiti CSS, u novom i u klasičnom sučelju.
