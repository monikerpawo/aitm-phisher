#!/usr/bin/env python3
"""Merge the pre-rename capture DB into the live one (rehearsable).

Both files share a schema. Sessions/captures/snapshots are keyed by text ids, so
INSERT OR IGNORE both dedupes and makes a re-run safe. Existing rows in the live
DB win; a null upn/ip is filled from the old row when the same id is in both.
request_log is skipped on purpose: it is a rolling view, its ids are integers and
old rows would fight the live sequence.
"""

import sqlite3
import sys

live_path, old_path = sys.argv[1], sys.argv[2]
live = sqlite3.connect(live_path)
old = sqlite3.connect(old_path)
live.execute("attach database ? as src", (old_path,))

tables = ["identities", "sessions", "snapshots", "captures"]

# Identities first: sessions reference identity_id.
for t in tables:
    cols = [r[1] for r in live.execute(f"pragma table_info({t})")]
    collist = ",".join(f'"{c}"' for c in cols)
    before = live.execute(f"select count(*) from main.{t}").fetchone()[0]
    live.execute(
        f"insert or ignore into main.{t} ({collist}) select {collist} from src.{t}"
    )
    after = live.execute(f"select count(*) from main.{t}").fetchone()[0]
    print(f"{t}: +{after - before} (now {after})")

# Fill contact fields the live row lost track of for ids present in both.
live.execute("""
  update main.sessions set
    upn = coalesce(upn, (select s.upn from src.sessions s where s.id = sessions.id)),
    ip  = coalesce(ip,  (select s.ip  from src.sessions s where s.id = sessions.id))
  where exists (select 1 from src.sessions s where s.id = sessions.id)
""")
print(
    "filled missing upn/ip on the",
    live.execute(
        "select count(*) from src.sessions s join main.sessions m on m.id = s.id"
    ).fetchone()[0],
    "session(s) present in both",
)

# Meta: keep the live install's own values (secret, lures, burn state).
meta_cols = [r[1] for r in live.execute("pragma table_info(meta)")]
live.execute(
    f"insert or ignore into main.meta ({','.join(meta_cols)}) select {','.join(meta_cols)} from src.meta"
)

live.commit()
print("--- result ---")
print("sessions:", live.execute("select count(*) from main.sessions").fetchone()[0])
print("snapshots:", live.execute("select count(*) from main.snapshots").fetchone()[0])
print("captures:", live.execute("select count(*) from main.captures").fetchone()[0])
print(
    "sessions with a snapshot:",
    live.execute("select count(distinct session_id) from main.snapshots").fetchone()[0],
)
live.execute("detach database src")
