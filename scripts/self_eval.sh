#!/bin/bash
# 0xHunter Basic Self-Evaluation Test Suite
# Tests basic integration and dependencies for all major modules.

echo -e "\n[\033[1;36m*\033[0m] Starting 0xHunter Self-Evaluation...\n"

# Verify PYTHONPATH
export PYTHONPATH=$(pwd)

# Test 1: Confidence Scorer (LLM gating logic)
echo -n "Testing Confidence Scorer... "
TEST_JSON='{"subdomain": "test.com", "finding_type": "Reflected XSS", "tool": "nuclei", "description": "Found script tag reflection"}'
SCORE=$(python3 -c "
import sys, json
from tools.confidence_scorer import score_finding
score = score_finding(json.loads('$TEST_JSON'))
print(score)
")
if [[ "$SCORE" =~ ^[0-9\.]+$ ]]; then
    echo -e "\033[1;32mPASS\033[0m (Score: $SCORE)"
else
    echo -e "\033[1;31mFAIL\033[0m"
    echo "$SCORE"
fi

# Test 2: CrossHuntMemory Database
echo -n "Testing CrossHuntMemory... "
python3 -c "
from memory.findings_db import CrossHuntMemory
try:
    chm = CrossHuntMemory()
    chm.format_prior_art_prompt('example.com')
    print('PASS')
except Exception as e:
    print('FAIL:', str(e))
" | grep "PASS" >/dev/null && echo -e "\033[1;32mPASS\033[0m" || echo -e "\033[1;31mFAIL (DB Error)\033[0m"

# Test 3: WAF Detector
echo -n "Testing WAF Detector... "
python3 -c "
from tools.waf_detect import detect_waf
res = detect_waf({'x-sucuri': '1'}, 'blocked')
if res == 'sucuri':
    print('PASS')
else:
    print('FAIL')
" | grep "PASS" >/dev/null && echo -e "\033[1;32mPASS\033[0m" || echo -e "\033[1;31mFAIL\033[0m"

# Test 4: Module Compilations
echo -n "Testing Module Compilation... "
python3 -m py_compile tools/genai_hunter.py tools/graphql_hunter.py tools/websocket_hunter.py campaign.py orchestration.py agent.py && echo -e "\033[1;32mPASS\033[0m" || echo -e "\033[1;31mFAIL\033[0m"

echo -e "\n[\033[1;36m*\033[0m] Self-Evaluation Complete."
