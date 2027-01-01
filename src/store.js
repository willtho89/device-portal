export function createStore(db) {
  db.exec(`PRAGMA journal_mode=WAL;
 CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,doc TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS retired_requests(hash TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS retired_peers(hash TEXT PRIMARY KEY);
 CREATE TABLE IF NOT EXISTS audit(at TEXT,actor TEXT,event TEXT,target TEXT);
 CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY,hash TEXT UNIQUE,device TEXT,scope TEXT,expires INTEGER,revoked INTEGER DEFAULT 0);
 CREATE TABLE IF NOT EXISTS paused(kind TEXT PRIMARY KEY);`);
  const sql = (s) => db.prepare(s);
  const audit = (r, event, target = "") =>
    sql("INSERT INTO audit VALUES(datetime('now'),?,?,?)").run(
      r.user.owner,
      event,
      target,
    );
  const get = (id) =>
    JSON.parse(
      sql("SELECT doc FROM devices WHERE id=?").get(id)?.doc ?? "null",
    );
  const save = (d) =>
    sql(
      "INSERT INTO devices VALUES(?,?) ON CONFLICT(id) DO UPDATE SET doc=excluded.doc",
    ).run(d.id, JSON.stringify(d));
  const paused = (k) => !!sql("SELECT kind FROM paused WHERE kind=?").get(k);
  return { sql, audit, get, save, paused };
}
