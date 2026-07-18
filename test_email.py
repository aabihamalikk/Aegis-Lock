import smtplib
from email.message import EmailMessage

# --- DETAILS ---
SENDER = "abc@gmail.com"  # your email
PASS = "aaaa bbbb cccc dddd"     # 16-digit App Password
RECEIVER = "abcd@gmail.com" # your email again

msg = EmailMessage()
msg.set_content("AegisLock Test Email - If you see this, email is working!")
msg['Subject'] = "TEST ALERT"
msg['From'] = SENDER
msg['To'] = RECEIVER

try:
    print("Connecting to Gmail server...")
    # try Port 465 
    with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
        smtp.login(SENDER, PASS)
        smtp.send_message(msg)
    print("✅ SUCCESS: Email sent! Check your inbox (and Spam folder).")
except Exception as e:
    print(f"❌ ERROR: {e}")