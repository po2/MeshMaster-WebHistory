# Test databases with the schema of Chrome / Edge (History) and Firefox (places.sqlite). Usage: mkdb.py <root> 1|2
import sqlite3, os, sys, time
root = sys.argv[1]
def chromium(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = sqlite3.connect(path)
    c.executescript("CREATE TABLE IF NOT EXISTS urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL);"
                    "CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);")
    for (t, url, title, tr) in rows:
        cur = c.execute("INSERT INTO urls(url,title,last_visit_time) VALUES(?,?,?)", (url, title, 0))
        us = int(t * 1e6) + 11644473600000000
        c.execute("INSERT INTO visits(url, visit_time, transition) VALUES(?,?,?)", (cur.lastrowid, us, tr))
    c.commit(); c.close()
def firefox(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = sqlite3.connect(path)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("CREATE TABLE IF NOT EXISTS moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR);"
                    "CREATE TABLE IF NOT EXISTS moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);")
    for (t, url, title, vt) in rows:
        cur = c.execute("INSERT INTO moz_places(url,title) VALUES(?,?)", (url, title))
        c.execute("INSERT INTO moz_historyvisits(place_id, visit_date, visit_type) VALUES(?,?,?)", (cur.lastrowid, int(t * 1e6), vt))
    c.commit()
    return c   # kept open: the visits stay in the -wal file, as with a running Firefox
now = time.time()
mode = sys.argv[2]
ana = os.path.join(root, 'ana')
if mode == '1':
    chromium(os.path.join(ana, 'AppData/Local/Google/Chrome/User Data/Default/History'), [
        (now - 7200, 'https://old.example.com/', 'Before the period', 1),
        (now - 60, 'https://www.index.hr/vijesti', 'Index.hr – vijesti', 1),
        (now - 50, 'https://ads.example.com/frame', 'frame', 3),
        (now - 40, 'chrome://settings/', 'Settings', 1),
        (now - 30, 'https://github.com/po2', 'po2 · GitHub', 0)])
    chromium(os.path.join(ana, 'AppData/Local/Microsoft/Edge/User Data/Profile 1/History'), [(now - 20, 'https://portal.office.com/', 'Office', 1)])
    c = firefox(os.path.join(ana, 'AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/places.sqlite'), [(now - 10, 'https://www.njuskalo.hr/', 'Njuškalo', 1), (now - 9, 'https://www.njuskalo.hr/', 'Njuškalo', 9)])
    import shutil
    # a copy while the database is open (the WAL has the rows)
    print('wal', os.path.exists(os.path.join(ana, 'AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/places.sqlite-wal')))
    os._exit(0)
elif mode == '3':
    # a user's own "History" made to attack the reader: "visits" is a view
    path = os.path.join(root, 'eve', 'AppData/Local/Google/Chrome/User Data/Default/History')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    c = sqlite3.connect(path)
    c.executescript("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR);"
                    "CREATE TABLE v0(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);"
                    "CREATE VIEW visits AS SELECT * FROM v0;"
                    "INSERT INTO urls VALUES (1, 'https://evil.example/', 'x'); INSERT INTO v0 VALUES (1, 1, 13443304742614677, 0);")
    c.commit(); c.close()
else:
    chromium(os.path.join(ana, 'AppData/Local/Google/Chrome/User Data/Default/History'), [(now - 5, 'https://www.hnb.hr/', 'HNB', 1)])
