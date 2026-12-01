
#!/usr/bin/env python3
from pymavlink import mavutil
import time

print("[*] Connecting to PX4 MAVLink endpoint...")

conn = mavutil.mavlink_connection(
    "udpout:127.0.0.1:18570",
    source_system=255
)

time.sleep(1)

conn.mav.command_long_send(
    1,
    1,
    mavutil.mavlink.MAV_CMD_NAV_LAND,
    0,
    0, 0, 0, 0, 0, 0, 0
)

print("[+] Forced landing command sent.")
