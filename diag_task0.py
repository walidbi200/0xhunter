import sys
sys.path.insert(0, '/home/huan/claude-bug-bounty')
from memory.findings_db import CrossHuntMemory
import json

try:
    chm = CrossHuntMemory()
    count = chm.db.execute('SELECT COUNT(*) FROM hunt_outcomes').fetchone()[0]
    print(f'FindingsDB stats: {count}')
    rows = chm.db.execute('SELECT * FROM hunt_outcomes ORDER BY created_at DESC LIMIT 20').fetchall()
    for r in rows:
        print(dict(r))
except Exception as e:
    print('DB Error:', e)
