#!/bin/bash
echo "=== Check Python environment ==="
python3 --version
python3 -c "import agent; print('agent.py imports OK')" 2>&1 | head -5

echo "=== Check tool stubs ==="
python3 -c "
import sys
sys.path.insert(0, '.')
from agent import _h
h = _h()
stubs = []
real  = []
for fn in ['run_js_analysis','run_secret_hunt','run_api_fuzz',
           'run_cors_check','run_cms_exploit','run_rce_scan',
           'run_sqlmap_targeted','run_jwt_audit']:
    f = getattr(h, fn, None)
    if f is None:
        stubs.append(fn + ' (missing)')
    else:
        import inspect
        src = inspect.getsource(f)
        if 'return False' in src and len(src) < 150:
            stubs.append(fn + ' (silent stub)')
        else:
            real.append(fn)
print('STUBS:', stubs)
print('REAL:', real)
"

echo "=== Check current loop detector ==="
python3 -c "
import agent
d = agent.LoopDetector()
# Simulate read_recon_summary breaking the window
for i in range(6):
    d.record('run_sqlmap_targeted', {})
    warn, brk = d.record('read_recon_summary', {})
    if i == 4:
        print(f'After 5 sqlmap + interleaved reads: warn={warn} break={brk}')
"

echo "=== Check nuclei tag detection ==="
python3 -c "
import re
obs = '[cors-misconfig:arbitrary-origin] [http] [medium] https://www.1win.com/'
match = re.search(r'\[(critical|high|medium|low|info)\]', obs.lower())
print('Nuclei tag detected:', match.group(1) if match else 'NONE — this is the bug')
"

echo "=== Check OpenRouter config ==="
python3 -c "
import os
from pathlib import Path
env = {}
for line in Path('.env').read_text().splitlines():
    if '=' in line and not line.startswith('#'):
        k,_,v = line.partition('=')
        env[k.strip()] = v.strip()
print('OPENROUTER_API_KEY:', 'SET' if env.get('OPENROUTER_API_KEY') else 'MISSING')
print('BRAIN_PROVIDER:', env.get('BRAIN_PROVIDER', 'NOT SET'))
print('ANTHROPIC_BASE_URL:', env.get('ANTHROPIC_BASE_URL', 'NOT SET'))
print('ANTHROPIC_API_KEY (for Claude Code):', 'SET' if env.get('ANTHROPIC_API_KEY') else 'MISSING')
"
