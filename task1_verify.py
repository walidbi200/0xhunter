import sys; sys.path.insert(0, '/home/huan/claude-bug-bounty')
from orchestration import SubAgentDispatcher, HuntPlan, build_default_objectives
plan = HuntPlan('test.com', ['test.com'], [])
plan.objectives = build_default_objectives('test.com')
d = SubAgentDispatcher(plan, [])
import unittest.mock as m

# Mock _call_model on the dispatcher itself
with m.patch.object(d, '_call_model', return_value='{"endpoint": "https://httpbin.org/get", "method": "GET", "evidence_pattern": "httpbin", "vuln_class": "test"}'):
    ctx = {'objective': {'title': 't', 'description': 'd', 'acceptance_criteria': [], 'attempt_number': 1, 'max_attempts': 3}, 'prior_findings_summary': 'Test finding at httpbin', 'scope': {'target': 'httpbin.org', 'in_scope': ['httpbin.org'], 'out_of_scope': []}}
    result = d._run_validate_agent(ctx)
    print('Result:', result)
    assert result['status'] == 'PASSED', f"Expected PASSED, got {result}"
    print('TASK 1 VERIFY: PASS')
