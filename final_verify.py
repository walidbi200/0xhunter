import sys
import os
import subprocess
from pathlib import Path

def run_test():
    sys.path.insert(0, '/home/huan/claude-bug-bounty')
    
    # 1. Quick wins module compiles
    try:
        import py_compile
        py_compile.compile('/home/huan/claude-bug-bounty/tools/quick_wins.py')
        print('quick_wins: OK')
    except Exception as e:
        print(f'quick_wins: FAIL ({e})')

    # 2. orchestration.py checks
    try:
        src = Path('/home/huan/claude-bug-bounty/orchestration.py').read_text()
        assert 'subprocess.run' in src or 'curl' in src, 'validate_agent still no HTTP calls'
        assert 'evidence_pattern' in src, 'evidence checking missing'
        print('validate_agent HTTP: OK')
    except Exception as e:
        print(f'validate_agent HTTP: FAIL ({e})')

    # 3. confidence_scorer checks
    try:
        from tools.confidence_scorer import score_finding
        r = score_finding('actuator endpoint exposed without auth')
        assert r['confidence_score'] >= 0.4, f'Fast path not working: {r}'
        print('confidence_scorer fast-path: OK')
    except Exception as e:
        print(f'confidence_scorer fast-path: FAIL ({e})')

    # 4. campaign.py checks
    try:
        src = Path('/home/huan/claude-bug-bounty/campaign.py').read_text()
        assert 'rate' in src.lower() and ('limit' in src.lower() or 'sleep' in src.lower()), 'No rate limiting'
        print('campaign rate limit: OK')
    except Exception as e:
        print(f'campaign rate limit: FAIL ({e})')

    # 5. .env checks
    try:
        env_src = Path('/home/huan/claude-bug-bounty/.env').read_text()
        if 'H1_USERNAME' in env_src:
            print('.env H1_USERNAME: OK')
        else:
            print('.env H1_USERNAME: MISSING')
    except Exception as e:
        print(f'.env H1_USERNAME: FAIL ({e})')

if __name__ == '__main__':
    run_test()
