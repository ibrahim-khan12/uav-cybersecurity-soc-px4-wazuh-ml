"""Run the deployed research model on finite batches of actual PX4 traffic.

This receive-only monitoring entry point executes no attack or flight commands.
Run with the Module 4 virtualenv and capture privileges after starting local SITL.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import time
from tslt_numpy import Predictor
from feature_adapter import extract

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--seconds',type=int,default=60)
args=parser.parse_args()
if not 1<=args.seconds<=3600:parser.error('--seconds must be between 1 and 3600')
if os.geteuid()!=0:raise SystemExit('Capture privileges required; use sudo.')
if subprocess.run(['pgrep','-x','px4'],capture_output=True).returncode:
    raise SystemExit('Start the local PX4/Gazebo simulator before monitoring.')
home=Path(pwd.getpwnam(os.environ.get('SUDO_USER') or pwd.getpwuid(os.getuid()).pw_name).pw_dir)
bundle=Path(__file__).resolve().parent
model=Predictor(bundle/'portable','binary_capture_separated')
tag=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out=home/'module4-monitor'/tag;out.mkdir(parents=True)
log=home/'module4-monitor/ml_predictions.jsonl'
end=time.monotonic()+args.seconds;batch=0
print('Receive-only ML monitoring on local PX4 traffic; no attack or flight commands.',flush=True)
print('Finite capture batches have gaps during feature extraction.',flush=True)
while time.monotonic()<end:
    batch+=1;stem=out/f'batch-{batch:04d}';pcap=stem.with_suffix('.pcap')
    with stem.with_suffix('.capture.txt').open('w') as err:
        p=subprocess.Popen(['tcpdump','-i','lo','-nn','-s','0','-U','-c','500','-w',str(pcap),
            'udp and (port 14550 or port 18570 or port 14561 or port 14562 or port 14551)'],
            stdout=subprocess.DEVNULL,stderr=err)
        try:p.wait(timeout=min(3,max(.1,end-time.monotonic())))
        except subprocess.TimeoutExpired:p.send_signal(signal.SIGINT);p.wait(timeout=5)
    if pcap.stat().st_size<=24:continue
    start=time.monotonic()
    try:
        features=extract(pcap,stem,model.features,bundle/'official_feature_extraction')
        probability=model.predict(features)[:,0]
    except (ValueError,KeyError) as exc:
        print('Batch not classified:',exc,flush=True);continue
    event={'uav_module':'module4_ml','run_id':tag,'case':'live-monitor','batch':batch,
        'model':'tslt_binary_capture_separated','model_sha256':model.spec['source_model_sha256'],
        'ml_prediction':'attack' if (probability>.5).any() else 'regular',
        'feature_rows':len(features),'attack_rows':int((probability>.5).sum()),
        'ml_probability':float(probability.mean()),
        'pcap_sha256':hashlib.sha256(pcap.read_bytes()).hexdigest(),
        'processing_seconds':time.monotonic()-start,
        'input_kind':'fresh PX4/Gazebo traffic; finite capture batch; ground truth unknown'}
    with log.open('a') as stream:stream.write(json.dumps(event)+'\n')
    print(json.dumps(event),flush=True)
print('Monitoring complete. Predictions require validation; they do not prove an attack.',flush=True)
