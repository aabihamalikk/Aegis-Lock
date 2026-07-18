from scapy.all import IP, TCP, send
import time

print("Starting Simulated Port Scan Attack...")
target_ip = "127.0.0.1" # Apne hi system par attack simulate karein

for port in range(1, 20):
    # 'S' flag means SYN packet (used in scanning)
    packet = IP(dst=target_ip)/TCP(dport=port, flags="S")
    send(packet, verbose=False)
    print(f"Sent Suspicious Packet to port {port}")
    time.sleep(0.5)

print("Simulation Complete. Check your Traffic Analysis Dashboard!")