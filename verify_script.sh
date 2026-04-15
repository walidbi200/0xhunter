#!/bin/bash
echo "=== Step 1: Check Path Alignment ==="
python3 -c "
from agent import _h, ToolDispatcher, HuntMemory
import tempfile, os
h = _h()
session_dir = h._resolve_recon_dir('forum.1win.com')
from tools.parallel_runner import ParallelHunt
ph = ParallelHunt(domain='forum.1win.com', recon_dir=session_dir)
print('Paths aligned:', str(ph.recon_dir) == session_dir)
"

echo "=== Step 2: Check Call Cap ==="
python3 -c "
tool_results = {'run_recon': 'findings', '_calls_run_recon': 1}
name = 'run_recon'
RECON_TOOLS = {'run_recon', 'read_recon_summary', 'read_findings_summary'}
MAX_CALLS = 1 if name in RECON_TOOLS else 2
call_count = tool_results.get(f'_calls_{name}', 0)
blocked = call_count >= MAX_CALLS
print(f'run_recon blocked on 2nd call: {blocked}')
"

echo '=== Step 3: nuclei_results.txt ==='
find . -path '*/forum.1win.com*/nuclei_results.txt' -exec cat {} \; 2>/dev/null
echo '=== Step 3: nmap.txt ==='
find . -path '*/forum.1win.com*/nmap.txt' -exec cat {} \; 2>/dev/null | head -20

echo "=== Step 4: Quick Test Run ==="
python3 agent.py --target forum.1win.com --scope-lock --skip-recon --max-steps 5 2>&1 | grep -E "\[Agent\]|\[Observation\]|SKIPPED|FINISH|findings"
