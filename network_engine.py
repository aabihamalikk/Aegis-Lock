import scapy.all as scapy
import threading, time, requests, json, socket, os, smtplib, subprocess
from datetime import datetime
from email.message import EmailMessage

# ============================================================
# 1. CONFIGURATION (Apni Details Yahan Dalein)
# ============================================================
SENDER_EMAIL = "abc@gmail.com"    # Email which will send alert 
APP_PASSWORD = "aaaa bbbb cccc dddd"     # Gmail 16-digit App Password
ADMIN_EMAIL  = "abcd@gmail.com"  # Admin email (email for receiving Alert)

# Global Variables for Dashboard
net_stats = {"status": "Initializing...", "latency": "0ms"}
packet_logs = []
audit_results = []

# ============================================================
# 2. EMAIL ALERT SYSTEM (Incident Response)
# ============================================================
def send_security_alert(subject, body):
    """Sends a professional security alert. Returns True if successful."""
    if "your_email" in SENDER_EMAIL or not SENDER_EMAIL:
        print(f"DEBUG: Email not configured. Alert: {subject}")
        return False
    try:
        msg = EmailMessage()
        msg.set_content(body)
        msg['Subject'] = f"🛡️ AegisLock Security Alert: {subject}"
        msg['From'] = SENDER_EMAIL
        msg['To'] = ADMIN_EMAIL
        
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
            smtp.login(SENDER_EMAIL, APP_PASSWORD)
            smtp.send_message(msg)
        print("✅ Alert Email sent successfully.")
        return True
    except Exception as e:
        print(f"❌ Email Failed: {e}")
        return False

# ============================================================
# 3. NETWORK HEALTH MONITOR (Requirement: Identify Issues)
# ============================================================
def monitor_health():
    """Identifies network issues based on real-time latency."""
    global net_stats
    while True:
        try:
            start = time.time()
            # Google ko ping karke connectivity check karna
            requests.get("https://www.google.com", timeout=3)
            ms = int((time.time() - start) * 1000)
            net_stats["latency"] = f"{ms}ms"
            
            if ms > 250:
                net_stats["status"] = "Network Issue (High Latency)"
            else:
                net_stats["status"] = "Stable (Connected)"
        except:
            net_stats["status"] = "Network Issue (Offline)"
            net_stats["latency"] = "N/A"
        time.sleep(5)

# ============================================================
# 4. DEEP PACKET INSPECTION (Patterns & Handshakes)
# ============================================================
def analyze_packets(packet):
    """Deeply inspects packets for Correct vs Wrong patterns."""
    global packet_logs
    try:
        if packet.haslayer(scapy.IP):
            src = packet[scapy.IP].src
            pattern = "Standard"
            detail = "IP Traffic"

            if packet.haslayer(scapy.TCP):
                payload = bytes(packet[scapy.TCP].payload)
                
                # A. TLS HANDSHAKE IDENTIFICATION (Professional Feature)
                # 0x16 is the TLS Handshake record type
                if len(payload) > 5 and payload[0] == 0x16:
                    pattern = "Handshake"
                    if payload[5] == 0x01: detail = "🤝 TLS: CLIENT HELLO"
                    elif payload[5] == 0x02: detail = "🤝 TLS: SERVER HELLO"
                    elif payload[5] == 0x0b: detail = "🤝 TLS: CERTIFICATE EXCHANGE"
                    else: detail = "🤝 TLS: Handshake Protocol"
                
                # B. ENCRYPTED TRAFFIC
                elif len(payload) > 5 and payload[0] == 0x17:
                    pattern = "Encrypted"
                    detail = "🔐 TLS: APPLICATION DATA"

                # C. WRONG PATTERN: SYN SCAN DETECTION
                elif packet[scapy.TCP].flags == "S":
                    pattern = "Suspicious"
                    detail = f"⚠️ SYN SCAN ATTEMPT FROM {src}"

            # D. CRITICAL: PLAINTEXT CREDENTIAL LEAK (Module A)
            if packet.haslayer(scapy.Raw):
                raw = str(packet[scapy.Raw].load).lower()
                if "user" in raw or "pass" in raw:
                    pattern = "CRITICAL"
                    detail = "🚨 ALERT: Credentials Found in Plaintext!"

            log_entry = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "ip": src,
                "pattern": pattern,
                "detail": detail
            }
            packet_logs.append(log_entry)
            if len(packet_logs) > 15: packet_logs.pop(0)
    except:
        pass

# ============================================================
# 5. ROGUE SERVICE AUDITOR & CLEANUP (Module B)
# ============================================================
def run_network_audit(target="127.0.0.1"):
    """Scans for Rogue services and compares with Policy."""
    global audit_results
    audit_results.clear()
    
    policy = {"authorized_ports": {}, "rogue_ports": {}}
    if os.path.exists('policy.json'):
        with open('policy.json', 'r') as f: policy = json.load(f)

    # Ports to probe
    check_ports = [21, 22, 23, 80, 443, 5000, 8000, 8443]
    
    for port in check_ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        if sock.connect_ex((target, port)) == 0:
            p_str = str(port)
            status = "UNKNOWN"
            risk = "Low"
            reason = "Undefined Service"

            if p_str in policy["authorized_ports"]:
                status = "AUTHORIZED"; risk = "None"; reason = policy["authorized_ports"][p_str]
            elif p_str in policy["rogue_ports"]:
                status = "ROGUE"; risk = "CRITICAL"; reason = policy["rogue_ports"][p_str]

            audit_results.append({
                "port": p_str,
                "service": "active-service",
                "status": status,
                "risk": risk,
                "reason": reason
            })
        sock.close()

def cleanup_rogue_service(port):
    """Finds and kills the process on the specified Rogue port (Module B)."""
    try:
        # Windows command to kill process by port
        cmd = f'for /f "tokens=5" %a in (\'netstat -aon ^| findstr :{port}\') do taskkill /f /pid %a'
        subprocess.run(cmd, shell=True)
        return True
    except:
        return False

# ============================================================
# 6. ENGINE INITIALIZER
# ============================================================
def start_network_engine():
    """Starts monitoring threads."""
    # Health Monitoring Thread
    threading.Thread(target=monitor_health, daemon=True).start()
    
    # Packet Sniffing Thread (Requires Administrator)
    try:
        # Load TLS support
        scapy.load_layer("tls")
        t = threading.Thread(target=lambda: scapy.sniff(prn=analyze_packets, store=0), daemon=True)
        t.start()
        print("Engine: Sniffer Started Successfully.")
    except Exception as e:
        print(f"Engine: Sniffer failed (Run as Admin). {e}")