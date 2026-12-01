"""Enrich genuine Zeek conn records with a conservative flow-average UDP rate."""
import math

THRESHOLD_PPS = 500
MIN_PACKETS = 500
MIN_DURATION_SECONDS = 1.0

def enrich(record):
    item = {k.replace('.', '_'): v for k, v in record.items()}
    count = int(item.get('orig_pkts', 0))
    duration = float(item.get('duration', 0))
    if count < 0 or not math.isfinite(duration) or duration < 0:
        raise ValueError('Invalid Zeek packet count or duration')
    eligible = count >= MIN_PACKETS and duration >= MIN_DURATION_SECONDS
    item['uav_rate_method'] = 'zeek_conn_orig_pkts_over_duration_v1'
    item['uav_rate_eligible'] = 'true' if eligible else 'false'
    item['uav_rate_pps_floor'] = math.floor(count / duration) if duration > 0 else 0
    item['uav_rate_threshold_pps'] = THRESHOLD_PPS
    return item
