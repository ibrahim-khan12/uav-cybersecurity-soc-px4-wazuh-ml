"""Recovered SOC recipe; not a byte-identical export of the original guest file.
The heartbeat print line is restored from the retained observed terminal output.
Receive-only MAVProxy-forwarded telemetry observer.
"""
from pymavlink import mavutil
master = mavutil.mavlink_connection("udpin:127.0.0.1:14551")
print("Listening for MAVLink telemetry...")
while True:
    msg = master.recv_match(blocking=True, timeout=5)
    if msg is None:
        print("Waiting for telemetry...")
        continue
    if msg.get_type() == "GLOBAL_POSITION_INT":
        print("\n--- UAV GPS TELEMETRY ---")
        print(f"Latitude:  {msg.lat / 1e7}")
        print(f"Longitude: {msg.lon / 1e7}")
        print(f"Altitude:  {msg.relative_alt / 1000:.2f} m")
    elif msg.get_type() == "HEARTBEAT":
        print("HEARTBEAT received")
