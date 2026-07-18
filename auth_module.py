import json, os, time, bcrypt
from datetime import datetime
from network_engine import send_security_alert  # Email function import

MAX_FAILED_ATTEMPTS = 3
LOCKOUT_DURATION    = 60
USERS_FILE          = "data/users.json"
THREAT_LOG_FILE     = "data/threat_log.json"

# Role-Based Access Control (RBAC) Permissions
ROLE_PERMISSIONS = {
    "admin": ["upload", "download_own", "view_all", "delete", "view_users", "view_threats", "manage_users", "update_password"],
    "user":  ["upload", "download_own", "view_own", "update_password"]
}

# --- INTERNAL HELPERS ---
def _load_users():
    os.makedirs("data", exist_ok=True)
    if not os.path.exists(USERS_FILE): return {}
    with open(USERS_FILE, "r") as f: return json.load(f)

def _save_users(users):
    with open(USERS_FILE, "w") as f: json.dump(users, f, indent=2)

def _load_threat_log():
    if not os.path.exists(THREAT_LOG_FILE): return []
    with open(THREAT_LOG_FILE, "r") as f: return json.load(f)

def _save_threat_log(log):
    with open(THREAT_LOG_FILE, "w") as f: json.dump(log, f, indent=2)

def log_threat(event_type, username, detail=""):
    log = _load_threat_log()
    log.append({
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": event_type,
        "username": username,
        "detail": detail
    })
    _save_threat_log(log)

# --- CORE FUNCTIONS ---

def register_user(username, password, role="user"):
    users = _load_users()
    if username in users: return False, "Username already exists."
    if len(password) < 6: return False, "Password must be at least 6 chars."
    
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()
    users[username] = {
        "password_hash": hashed,
        "role": role,
        "failed_attempts": 0,
        "locked_until": None,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    _save_users(users)
    return True, f"User '{username}' registered successfully."

def login(username, password):
    """Handles authentication, brute-force locking, and email alerts."""
    users = _load_users()
    if username not in users:
        log_threat("LOGIN_FAIL", username, "Username not found")
        return False, None, "Invalid username or password."
    
    user = users[username]

    # Check if account is locked
    if user["locked_until"] and user["locked_until"] > time.time():
        remaining = int(user["locked_until"] - time.time())
        log_threat("LOGIN_BLOCKED", username, f"Blocked: {remaining}s left")
        return False, None, f"Account locked. Try again in {remaining} seconds."

    # Verify Password
    if bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
        user["failed_attempts"] = 0
        user["locked_until"] = None
        _save_users(users)
        log_threat("LOGIN_SUCCESS", username, f"Role: {user['role']}")
        return True, user["role"], f"Welcome, {username}!"
    else:
        # WRONG PASSWORD LOGIC
        user["failed_attempts"] += 1
        
        if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            user["locked_until"] = time.time() + LOCKOUT_DURATION
            _save_users(users)
            log_threat("BRUTE_FORCE", username, "Maximum failed attempts reached")
            
            # --- PROFESSOR REQUIREMENT: EMAIL ALERT TRIGGER ---
            alert_msg = f"Brute force attempt detected on account: {username} at {datetime.now()}"
            
            # Attempt to send email and check status
            email_sent = send_security_alert("Brute Force Detection", alert_msg)
            
            if email_sent:
                return False, None, "Too many failed attempts! Account locked and Admin notified via Email."
            else:
                # If email fails, notify on screen
                return False, None, "Too many failed attempts! Account locked. (⚠️ Alert Email Failed to Send)"
        
        _save_users(users)
        log_threat("LOGIN_FAIL", username, f"Attempt {user['failed_attempts']}/{MAX_FAILED_ATTEMPTS}")
        return False, None, f"Wrong password. {MAX_FAILED_ATTEMPTS - user['failed_attempts']} attempts left."

def update_password(username, old_password, new_password):
    users = _load_users()
    if username not in users: return False, "User not found."
    if not bcrypt.checkpw(old_password.encode(), users[username]["password_hash"].encode()):
        log_threat("PASSWORD_FAIL", username, "Wrong old password")
        return False, "Current password incorrect."
    
    users[username]["password_hash"] = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt(12)).decode()
    _save_users(users)
    log_threat("PASSWORD_CHANGED", username)
    return True, "Password updated successfully."

def has_permission(role, action):
    return action in ROLE_PERMISSIONS.get(role, [])

def get_all_users():
    users = _load_users()
    user_list = []
    for u, data in users.items():
        locked = data.get("locked_until") is not None and data["locked_until"] > time.time()
        user_list.append({
            "username": u,
            "role": data.get("role", "user"),
            "locked": locked,
            "created_at": data.get("created_at", "N/A")
        })
    return user_list

def get_threat_log():
    return _load_threat_log()

def unlock_user(username):
    users = _load_users()
    if username in users:
        users[username]["failed_attempts"] = 0
        users[username]["locked_until"] = None
        _save_users(users)
        log_threat("ADMIN_UNLOCK", username)
        return True, "User unlocked."
    return False, "User not found."

def delete_user(username):
    users = _load_users()
    if username in users:
        del users[username]
        _save_users(users)
        return True, "User deleted."
    return False, "User not found."