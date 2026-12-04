"""Validate Wazuh routing with synthetic fixtures, not practical attack evidence."""
import datetime as dt
import json
from pathlib import Path
import re
import subprocess
root=Path(__file__).resolve().parent
compose=['docker','compose','-f',str(root.parent/'uav-wazuh/compose.yml')]
def docker(*args,stdin=None):
    r=subprocess.run(compose+list(args),input=stdin,capture_output=True,text=True,timeout=90)
    if r.returncode:raise RuntimeError(r.stderr[-1000:])
    return r.stdout+r.stderr
report={'checked_at_utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'input_kind':'synthetic fixtures to test rule routing only','cases':[]}
for prediction,expected in [('regular','100401'),('attack','100402')]:
    event={'uav_module':'module4_ml','ml_prediction':prediction,'run_id':'synthetic-rule-check',
        'model':'tslt_binary_capture_separated','ml_probability':.9 if prediction=='attack' else .1}
    result=docker('exec','-T','wazuh.manager','/var/ossec/bin/wazuh-logtest',stdin=json.dumps(event)+'\n')
    matched=re.search(r"id: ['\"](\d+)['\"]",result)
    actual=matched.group(1) if matched else None
    report['cases'].append({'prediction':prediction,'expected_rule':expected,'actual_rule':actual,
        'passed':actual==expected,'raw_output':result})
(root/'wazuh-ml-rule-check.json').write_text(json.dumps(report,indent=2))
print(json.dumps({'all_passed':all(c['passed'] for c in report['cases']),
    'cases':[{k:v for k,v in c.items() if k!='raw_output'} for c in report['cases']]},indent=2))
if not all(c['passed'] for c in report['cases']):raise SystemExit(1)
