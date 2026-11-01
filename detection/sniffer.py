import os
import time
import math
import hmac
import hashlib
import json
import requests
from collections import defaultdict
from dotenv import load_dotenv
from scapy.all import sniff, IP, TCP, UDP, ICMP

load_dotenv()

MITIGATION_API_URL = os.getenv("MITIGATION_API_URL", "http://127.0.0.1:5000/alert")
TELEMETRY_URL = "http://127.0.0.1:5000/telemetry"
HMAC_SECRET = b"netaegis_hackathon_secret_key"

TIME_WINDOW = 2  # Evaluation window in seconds
ALPHA = 0.2

# Per-IP State Tracking
ip_ewma_state = defaultdict(lambda: {"pps": 40.0, "var": 10.0})
ip_packet_counts = defaultdict(int)
syn_counts = defaultdict(int)
ack_counts = defaultdict(int)
udp_counts = defaultdict(int)
icmp_counts = defaultdict(int)

window_start_time = time.time()
session = requests.Session()

def dispatch_authenticated_alert(attacker_ip: str, attack_type: str):
    payload_dict = {"ip": attacker_ip, "type": attack_type}
    raw_payload = json.dumps(payload_dict, separators=(',', ':')).encode('utf-8')
    signature = hmac.new(HMAC_SECRET, raw_payload, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "X-NetAegis-Signature": signature}
    
    try:
        print(f"[🚨 ANOMALY DETECTED] Vector: {attack_type} | IP: {attacker_ip}")
        session.post(MITIGATION_API_URL, data=raw_payload, headers=headers, timeout=1.0)
    except Exception as e:
        pass

def send_telemetry(ip, count):
    try:
        session.post(TELEMETRY_URL, json={"ip": ip, "pps": int(count / TIME_WINDOW)}, timeout=0.5)
    except Exception:
        pass

def evaluate_adaptive_baseline(current_pps: float, src_ip: str) -> bool:
    state = ip_ewma_state[src_ip]
    std_dev = math.sqrt(state["var"])
    dynamic_threshold = state["pps"] + (2.5 * std_dev)
    
    if current_pps > dynamic_threshold and current_pps > 45:
        return True
    
    diff = current_pps - state["pps"]
    state["pps"] += ALPHA * diff
    state["var"] += ALPHA * (diff**2 - state["var"])
    return False

def process_packet(packet):
    global window_start_time, ip_packet_counts, syn_counts, ack_counts, udp_counts, icmp_counts
    
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        ip_packet_counts[src_ip] += 1

        if packet.haslayer(TCP):
            if packet[TCP].flags == "S":
                syn_counts[src_ip] += 1
            elif packet[TCP].flags == "A":
                ack_counts[src_ip] += 1
        elif packet.haslayer(UDP):
            udp_counts[src_ip] += 1
        elif packet.haslayer(ICMP):
            icmp_counts[src_ip] += 1

    current_time = time.time()
    if current_time - window_start_time >= TIME_WINDOW:
        for ip, count in list(ip_packet_counts.items()):
            pps = count / TIME_WINDOW
            send_telemetry(ip, count)

            # 1. Multi-Vector Threshold Rules
            if syn_counts[ip] >= 10 and (ack_counts[ip] == 0 or (syn_counts[ip] / (ack_counts[ip] + 1)) > 2):
                dispatch_authenticated_alert(ip, "TCP SYN Flood (SYN/ACK Imbalance)")
            elif udp_counts[ip] >= 20:
                dispatch_authenticated_alert(ip, "UDP Amplification Flood")
            elif icmp_counts[ip] >= 10:
                dispatch_authenticated_alert(ip, "ICMP Ping Flood")
                
            # 2. Dynamic Spoofed Fallback (Catches single-packet random IP streams)
            elif syn_counts[ip] >= 1:
                dispatch_authenticated_alert(ip, "TCP SYN Flood (Spoofed Source Vector)")
                
            # 3. Statistical Baseline (EWMA Model)
            elif evaluate_adaptive_baseline(pps, ip):
                dispatch_authenticated_alert(ip, "Volumetric Flood (EWMA Anomaly)")

        # Reset rolling window counters
        ip_packet_counts.clear()
        syn_counts.clear()
        ack_counts.clear()
        udp_counts.clear()
        icmp_counts.clear()
        window_start_time = current_time

def start_sniffer():
    print("==========================================================")
    print("🛡️ NetAegis Hybrid Fast-Path & EWMA Detection Engine")
    print("==========================================================")
    sniff(prn=process_packet, store=False, filter="ip", iface="lo")

if __name__ == "__main__":
    start_sniffer()