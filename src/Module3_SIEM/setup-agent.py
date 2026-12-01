#!/usr/bin/env python3
"""Run with sudo on the Ubuntu UAV VM after the manager is verified online."""
import argparse
import datetime
import getpass
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--manager', default='192.0.2.1')
parser.add_argument('--source', type=Path, help='Real Zeek JSON conn.log to replay after configuration')
parser.add_argument('--enrollment-file', type=Path, help='Root-readable enrollment password file; never printed')
args = parser.parse_args()
if os.geteuid() != 0:
    parser.error('Use sudo to configure the installed Wazuh Agent.')
owner = pwd.getpwnam(os.environ.get('SUDO_USER', 'lab-user'))
home = Path(owner.pw_dir)
destination = home / 'team3_zeek_json/conn_wazuh.log'
config = Path('/var/ossec/etc/ossec.conf')
if not config.exists():
    raise SystemExit('Wazuh Agent is not installed.')
source_records = []
if args.source:
    for line in args.source.read_text().splitlines():
        if not line.strip(): continue
        record = json.loads(line)
        for old, new in [('id.orig_h','id_orig_h'),('id.orig_p','id_orig_p'),('id.resp_h','id_resp_h'),('id.resp_p','id_resp_p')]:
            if old in record: record[new] = record.pop(old)
        source_records.append(record)
    if not source_records: raise SystemExit('Zeek source contains no JSON records.')
for port in (1514,1515):
    with socket.create_connection((args.manager,port),timeout=6): pass
tree = ET.fromstring('<configuration>' + config.read_text() + '</configuration>')
client = tree.find('.//client')
if client is None: raise SystemExit('Agent client section is missing; no configuration changed.')
servers = client.findall('server')
if len(servers) != 1:
    raise SystemExit('Expected exactly one manager entry; inspect the existing agent configuration first.')
for key, value in [('address',args.manager),('port','1514'),('protocol','tcp')]:
    element = servers[0].find(key)
    if element is None: element = ET.SubElement(servers[0],key)
    element.text = value
main = tree.find('ossec_config')
locals_for_file = [x for x in tree.findall('.//localfile') if x.findtext('location') == str(destination)]
if not locals_for_file:
    local = ET.SubElement(main,'localfile')
    ET.SubElement(local,'location').text = str(destination)
    ET.SubElement(local,'log_format').text = 'json'
stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
backup = config.with_name('ossec.conf.phase3-' + stamp)
shutil.copy2(config,backup)
keys = Path('/var/ossec/etc/client.keys')
key_backup = keys.with_name('client.keys.phase3-' + stamp)
original_key_exists = keys.exists()
if original_key_exists: shutil.copy2(keys,key_backup)
password = args.enrollment_file.read_text().strip() if args.enrollment_file else getpass.getpass('UAV manager enrollment password (hidden): ')
if not password: raise SystemExit('Enrollment password is required; no configuration changed.')
destination.parent.mkdir(parents=True,exist_ok=True)
os.chown(destination.parent,owner.pw_uid,owner.pw_gid)
destination.touch(exist_ok=True)
os.chown(destination,owner.pw_uid,owner.pw_gid)
subprocess.run(['systemctl','stop','wazuh-agent'],check=True)
try:
    enrollment = subprocess.run(['/var/ossec/bin/agent-auth','-m',args.manager,'-A','UAV-Ubuntu','-P',password],capture_output=True,text=True)
    print((enrollment.stdout + enrollment.stderr).replace(password,'[redacted]'),flush=True)
    if enrollment.returncode:
        raise RuntimeError('Agent enrollment failed; see the redacted response above.')
    config.write_text('\n'.join(ET.tostring(x,encoding='unicode') for x in tree)+'\n')
    for binary in ('wazuh-agentd','wazuh-logcollector'):
        subprocess.run(['/var/ossec/bin/'+binary,'-t'],check=True)
    subprocess.run(['systemctl','restart','wazuh-agent'],check=True)
except Exception:
    shutil.copy2(backup,config)
    if key_backup.exists(): shutil.copy2(key_backup,keys)
    elif not original_key_exists: keys.unlink(missing_ok=True)
    subprocess.run(['systemctl','restart','wazuh-agent'],check=False)
    raise
del password
subprocess.run(['systemctl','is-active','wazuh-agent'],check=True)
state_path = Path('/var/ossec/var/run/wazuh-agentd.state')
for _ in range(60):
    if state_path.exists() and "status='connected'" in state_path.read_text(): break
    time.sleep(1)
else:
    raise RuntimeError('Agent service is running but has not confirmed connection; no source records were replayed.')
print('Agent connection state: connected',flush=True)
if source_records:
    time.sleep(3)
    with destination.open('a') as output:
        for record in source_records: output.write(json.dumps(record,separators=(',',':'))+'\n')
    print(f'Replayed {len(source_records)} records from the supplied real Zeek source.')
print(f'Manager: {args.manager}:1514; monitored JSON log: {destination}')
print(f'Configuration backup: {backup}')
subprocess.run(['ss','-tnp','dst',args.manager+':1514'],check=False)
print('Now verify agent UAV-Ubuntu and rule 100301 in the manager/indexer. This script alone does not prove an indexed alert.')
