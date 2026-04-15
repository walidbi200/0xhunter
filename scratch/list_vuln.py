import sys; sys.path.insert(0, '.')
from tools.payload_learner import PayloadLearner

p = PayloadLearner()
print('Available vuln classes:', p.list_available())
