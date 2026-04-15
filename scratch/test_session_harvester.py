import sys; sys.path.insert(0, '.')
from tools.session_harvester import SessionHarvester
h = SessionHarvester('https://forum.1win.com')
methods = [m for m in dir(h) if not m.startswith('_')]
print('Methods:', methods)
print('SessionHarvester: OK')
