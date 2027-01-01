# Promjene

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
