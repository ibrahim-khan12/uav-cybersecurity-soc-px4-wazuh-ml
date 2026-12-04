"""Bounded receive-only telemetry verification; no arm, flight or attack commands."""
from pathlib import Path
from datetime import datetime,timezone
import os,pwd,subprocess,socket,time,json,signal,hashlib,collections,shutil
owner=pwd.getpwnam(os.environ.get('SUDO_USER') or pwd.getpwuid(os.getuid()).pw_name);home=Path(owner.pw_dir)
venv=home/'uav-venv/bin/python3'
if Path(os.sys.prefix).resolve()!=(home/'uav-venv').resolve():
 os.execv(str(venv),[str(venv),str(Path(__file__).resolve())])
from pymavlink import mavutil
out=Path('/mnt/uav-check-results')/('telemetry-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'));out.mkdir(parents=True)
def run(a):return subprocess.run(a,capture_output=True,text=True,timeout=30)
if run(['pgrep','-x','px4']).returncode==0:raise SystemExit('An existing PX4 instance is running. Leave it unchanged and send the terminal output.')
env=os.environ.copy();env.update(HOME=str(home),USER=owner.pw_name,LOGNAME=owner.pw_name,HEADLESS='1',PX4_GZ_SIM_RENDER_ENGINE='ogre',MAKEFLAGS='-j1')
log=(out/'px4-console.log').open('w');sim=None;cap=None;connection=None
required=['HEARTBEAT','ATTITUDE','GPS_RAW_INT','GLOBAL_POSITION_INT','RAW_IMU']
counts=collections.Counter();examples={}
try:
 connection=mavutil.mavlink_connection('udpin:127.0.0.1:14550')
 sim=subprocess.Popen(['runuser','-u',owner.pw_name,'--','make','-j1','px4_sitl','gz_x500'],cwd=home/'PX4-Autopilot',env=env,stdin=subprocess.PIPE,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
 cap=subprocess.Popen(['tcpdump','-i','lo','-nn','-s','0','-U','-w',str(out/'fresh-telemetry.pcap'),'udp','and','(port','14550','or','port','18570',')'],stdout=subprocess.DEVNULL,stderr=(out/'tcpdump.log').open('w'))
 print('Starting PX4 headless. No arming or flight commands will be sent.',flush=True)
 end=time.monotonic()+150
 while time.monotonic()<end:
  msg=connection.recv_match(blocking=True,timeout=1)
  if msg and msg.get_type()=='HEARTBEAT':break
  if sim.poll() is not None:raise RuntimeError('PX4 stopped; see console log')
 else:raise RuntimeError('No PX4 heartbeat within 150 seconds')
 for name in required+['HIGHRES_IMU']:
  sim.stdin.write(('mavlink stream -u 18570 -s '+name+' -r 5\n').encode());sim.stdin.flush();time.sleep(.3)
 streamdir=home/'PX4-Autopilot/src/modules/mavlink/streams'
 (out/'available-stream-source-files.txt').write_text('\n'.join(p.name for p in sorted(streamdir.glob('*'))))
 with (out/'decoded-telemetry.jsonl').open('w') as f:
  end=time.monotonic()+30
  while time.monotonic()<end:
   msg=connection.recv_match(blocking=True,timeout=1)
   if not msg:continue
   name=msg.get_type();counts[name]+=1
   if name in required+['HIGHRES_IMU']:
    data={'received_utc':datetime.now(timezone.utc).isoformat(),'message_id':msg.get_msgId(),'type':name,'values':msg.to_dict()}
    f.write(json.dumps(data)+'\n');examples.setdefault(name,data)
 for name in required:print(name,counts[name],json.dumps(examples.get(name,{})),flush=True)
finally:
 if cap and cap.poll() is None:cap.send_signal(signal.SIGINT);cap.wait(timeout=10)
 if sim and sim.poll() is None:
  os.killpg(sim.pid,signal.SIGINT)
  try:sim.wait(timeout=10)
  except subprocess.TimeoutExpired:os.killpg(sim.pid,signal.SIGTERM)
 if connection:connection.close()
 log.close()
 summary={'checked_utc':datetime.now(timezone.utc).isoformat(),'required_counts':{n:counts[n] for n in required},'other_counts':dict(counts),'examples':examples,'flight_or_attack_commands_sent':False,'temporary_simulator_stopped':True}
 (out/'telemetry-verification.json').write_text(json.dumps(summary,indent=2))
 if (out/'fresh-telemetry.pcap').exists():summary['pcap_sha256']=hashlib.sha256((out/'fresh-telemetry.pcap').read_bytes()).hexdigest();(out/'telemetry-verification.json').write_text(json.dumps(summary,indent=2))
 print('Saved verification:',out,flush=True)
