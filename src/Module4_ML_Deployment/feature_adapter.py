"""Explicit compatibility adapter around the official ISOT feature extractor.

Original calculations and their quirks are retained. Changes: pandas numeric-only
aggregation, PX4 endpoint-port role selection on loopback, and 62-column ordering.
No timestamps are shifted and no measured feature is replaced by a scaler mean.
"""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import pandas as pd

PX4_PORTS = {18570, 14561}


def load_extractor(source):
    source = Path(source)
    sys.path.insert(0, str(source))
    text = (source/'Feature_extraction.py').read_text()
    text = text.replace(".drop(columns=['Drone_port','OUI','Var_Payload']).mean()",
                        ".drop(columns=['Drone_port','OUI','Var_Payload']).mean(numeric_only=True)")
    # Scapy timestamps use EDecimal; normalize numeric object columns explicitly.
    # Protocol_name is textual metadata excluded from the 62 trained features.
    text = text.replace("processed_df['OUI'] = processed_df['OUI'].apply(oui_hex_to_float)",
                        "processed_df['OUI'] = processed_df['OUI'].apply(oui_hex_to_float)\n        processed_df = processed_df.drop(columns=['Protocol_name']).apply(pd.to_numeric, errors='raise')")
    assert text.count('if sp[IP].src==self.ip:') == 2
    assert text.count('elif sp[IP].dst==self.ip:') == 2
    text = text.replace('if sp[IP].src==self.ip:', 'if src_port in (18570,14561):')
    text = text.replace('elif sp[IP].dst==self.ip:', 'elif dst_port in (18570,14561):')
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('isot_px4_adapter',loader=None))
    exec(compile(text,str(source/'Feature_extraction.py'),'exec'),module.__dict__)
    return module.Feature_extraction


def extract(pcap, csv_prefix, feature_names, official_source):
    extractor = load_extractor(official_source)()
    with contextlib.redirect_stdout(io.StringIO()):
        extractor.pcap_evaluation(str(pcap),str(csv_prefix))
    frame = pd.read_csv(str(csv_prefix)+'.csv')
    absent = set(feature_names)-set(frame.columns)
    if absent: raise ValueError('Required inputs missing: '+str(absent))
    result = frame[feature_names].copy()
    result.to_csv(str(csv_prefix)+'-model-input.csv',index=False)
    return result
