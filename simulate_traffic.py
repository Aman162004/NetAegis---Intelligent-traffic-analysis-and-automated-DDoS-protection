import time
import random
from scapy.all import send, IP, TCP

TARGET_IP = "127.0.0.1"
TARGET_PORT = 5000

# Low-Rate Legitimate Clients (BYPASSED)
SAFE_IPS = ["192.168.1.10", "192.168.1.20"]

# High-Volume Malicious Botnet Nodes (BLOCKED)
ATTACKER_IPS = ["45.33.21.100", "185.220.101.5", "103.21.244.2"]

print("[+] Launching Multi-Node Traffic Simulation...")

try:
    while True:
        # 1. Normal Traffic Stream (1-2 PPS -> EWMA remains normal -> ALLOWED)
        for safe_ip in SAFE_IPS:
            pkt = IP(src=safe_ip, dst=TARGET_IP)/TCP(dport=TARGET_PORT, flags="S")
            send(pkt, count=1, verbose=False)

        # 2. Attack Burst (40 PPS -> Spikes Z-Score above 3.0 -> BLOCKED)
        attacker_ip = random.choice(ATTACKER_IPS)
        pkt = IP(src=attacker_ip, dst=TARGET_IP)/TCP(dport=TARGET_PORT, flags="S")
        send(pkt, count=40, verbose=False)

        time.sleep(1)
except KeyboardInterrupt:
    print("\n[!] Simulation stopped.")