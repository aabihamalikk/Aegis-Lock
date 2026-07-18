import os, sys, json, time
from flask import Flask, render_template_string, request, jsonify, session, redirect
from werkzeug.utils import secure_filename

# Networking Engine Imports
import network_engine
from network_engine import (start_network_engine, net_stats, packet_logs, 
                            audit_results, run_network_audit, cleanup_rogue_service)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

from auth_module import (register_user, login, has_permission, get_all_users,
                         get_threat_log, unlock_user, delete_user, update_password)
from vault_manager import init_vault, vault_upload, vault_download, vault_list, vault_delete

app = Flask(__name__)
app.secret_key = "aegislock-ultimate-2024-pro"
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

init_vault()
from auth_module import _load_users
if not _load_users():
    register_user("admin", "admin123", "admin")

# --- START OF FULL DETAILED HTML ---
HTML = r"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>AegisLock - Advanced Multi-Layer Security</title>
<style>
/* ══ GLOBAL RESET ══ */
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#f0f2f8; --panel:#ffffff; --card:#ffffff; --border:#e0e4ef; 
  --accent:#1a56db; --success:#0ea56b; --danger:#d92d20; 
  --warning:#d97706; --text:#1a1a2e; --muted:#8b93a7; --surface:#fafbfd
}
body{background:var(--bg);color:var(--text);font-family:'Segoe UI', Tahoma, sans-serif;min-height:100vh}

/* ══ AUTHENTICATION STYLING (Login/Register) ══ */
.auth-wrap{display:flex;align-items:center;justify-content:center;min-height:100vh}
.auth-box{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:36px;width:420px;box-shadow:0 8px 32px rgba(0,0,0,0.08)}
.auth-logo{text-align:center;margin-bottom:22px}
.auth-logo .icon{font-size:44px; margin-bottom:10px; display:block}
.auth-logo h1{font-size:24px;font-weight:700;margin:8px 0 4px}
.auth-logo p{color:var(--muted);font-size:12px}

.tabs{display:flex;margin-bottom:20px;border-radius:8px;overflow:hidden;border:1px solid var(--border)}
.tab-btn{flex:1;padding:10px;border:none;cursor:pointer;font-size:14px;font-weight:600;transition:.2s}
.tab-btn.active{background:var(--accent);color:#fff;font-weight:700}
.tab-btn:not(.active){background:var(--surface);color:var(--muted)}

.fg{margin-bottom:13px}
.fg label{display:block;font-size:12px;color:var(--muted);margin-bottom:5px}
.fg input,.fg select{width:100%;padding:10px 12px;background:var(--surface);border:1px solid var(--border);border-radius:8px;color:var(--text);font-size:14px;outline:none}
.fg input:focus{border-color:var(--accent); box-shadow: 0 0 0 2px rgba(26, 86, 219, 0.1)}

.btn{display:block;width:100%;padding:11px;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;transition:.2s}
.btn-primary{background:var(--accent);color:#fff}
.btn-primary:hover{background:#164cc0}
.btn-danger{background:var(--danger);color:#fff}

.alert{padding:10px 14px;border-radius:8px;margin-bottom:14px;font-size:13px}
.alert-danger{background:#fef3f2;border:1px solid #fca5a5;color:#b91c1c}
.alert-success{background:#f0fdf6;border:1px solid #86efac;color:#166534}

/* ══ MAIN LAYOUT ══ */
.shell{display:flex;min-height:100vh}
.sidebar{width:240px;background:#fff;border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0}
.slogo{padding:24px 20px 18px;border-bottom:1px solid var(--border)}
.slogo h2{font-size:18px;font-weight:700; display:flex; align-items:center; gap:8px}
.slogo p{font-size:11px;color:var(--muted);margin-top:4px; font-weight:500}

.nav{padding:12px 0;flex:1}
.nav a{display:flex;align-items:center;gap:10px;padding:12px 20px;font-size:13px;color:var(--muted);border-left:4px solid transparent;text-decoration:none;transition:.15s}
.nav a:hover{color:var(--text);background:var(--bg)}
.nav a.active{color:var(--accent);background:#eef2ff;border-left-color:var(--accent);font-weight:600}

.sfooter{padding:15px 20px;border-top:1px solid var(--border)}
.logout-btn{width:100%;padding:10px;background:var(--surface);color:var(--muted);border:1px solid var(--border);border-radius:8px;cursor:pointer;font-size:12px; font-weight:600}

.main{flex:1;padding:30px 35px;overflow:auto;background:var(--bg)}
.ptitle{font-size:24px;font-weight:800;margin-bottom:5px; color:var(--text)}
.psub{font-size:13px;color:var(--muted);margin-bottom:24px}

/* ══ CONTENT BLOCKS ══ */
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px;margin-bottom:20px; box-shadow: 0 1px 3px rgba(0,0,0,0.02)}
.card0{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:0;margin-bottom:20px;overflow:hidden}

.sgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:15px;margin-bottom:20px}
.sc{background:#fff;border:1px solid var(--border);border-radius:10px;padding:18px;border-top:5px solid var(--accent)}
.sc .lbl{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px; font-weight:600}
.sc .val{font-size:24px;font-weight:800}

table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:14px 18px;color:var(--muted);font-size:11px;font-weight:700;background:var(--surface);border-bottom:1px solid var(--border);text-transform:uppercase}
td{padding:14px 18px;border-bottom:1px solid #f1f3f7;vertical-align:middle}

.badge{display:inline-block;padding:5px 12px;border-radius:20px;font-size:11px;font-weight:700}
.bok{background:#dcfce7; color:#15803d} /* Success */
.bk{background:#fee2e2; color:#b91c1c}  /* Danger */
.ba{background:#e0e7ff; color:#4338ca}  /* Blue Info */
.bwarn{background:#fef3c7; color:#b45309} /* Yellow Warning */

/* ══ DETAILED RESULT BOXES ══ */
.rbox{background:#1e293b; color:#e2e8f0; border-radius:10px; padding:20px; font-family:'Cascadia Code', 'Consolas', monospace; font-size:12px; line-height:1.7; white-space:pre-wrap; min-height:80px; border: 1px solid #334155}
.ok{color:#4ade80; font-weight:bold}
.inf{color:#60a5fa}
.err{color:#f87171; font-weight:bold}
.sec-label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:10px; font-weight:700}

.upload-zone{border:2px dashed var(--border);border-radius:12px;padding:40px;text-align:center;margin-bottom:18px;cursor:pointer; transition:.2s}
.upload-zone:hover{border-color:var(--accent); background:rgba(26, 86, 219, 0.02)}
.fname{color:var(--accent); font-weight:700; margin-top:10px; font-size:14px}

.spin{display:none;color:var(--accent);font-size:13px;font-weight:600;padding:10px 0}.spin.on{display:block}
</style>
</head>
<body>

{% if not session.get('user') %}
<!-- ══ AUTHENTICATION INTERFACE ══ -->
<div class="auth-wrap">
  <div class="auth-box">
    <div class="auth-logo"><div class="icon">🛡️</div><h1>AegisLock</h1><p>Secure Data Vault System</p></div>
    
    {% if error %}<div class="alert alert-danger">{{ error }}</div>{% endif %}
    {% if success %}<div class="alert alert-success">{{ success }}</div>{% endif %}
    
    <div class="tabs">
      <button class="tab-btn {% if tab != 'register' %}active{% endif %}" onclick="switchTab('login',this)">Login</button>
      <button class="tab-btn {% if tab == 'register' %}active{% endif %}" onclick="switchTab('register',this)">Register</button>
    </div>

    <form id="login-form" method="POST" action="/login" {% if tab=='register' %}style="display:none"{% endif %}>
      <div class="fg"><label>Username</label><input name="username" placeholder="Enter identity" autocomplete="off" required></div>
      <div class="fg"><label>Password</label><input type="password" name="password" placeholder="••••••••" required></div>
      <button class="btn btn-primary" type="submit">Access Vault</button>
    </form>

    <form id="register-form" method="POST" action="/register" {% if tab!='register' %}style="display:none"{% endif %}>
      <div class="fg"><label>Choose Username</label><input name="username" placeholder="Unique username" autocomplete="off" required></div>
      <div class="fg"><label>Set Password (min 6 characters)</label><input type="password" name="password" placeholder="••••••••" required></div>
      <div class="fg">
        <label>Account Role</label>
        <select name="role">
            <option value="user">Standard User</option>
            <option value="admin">System Administrator</option>
        </select>
      </div>
      <button class="btn btn-primary" type="submit">Create Security Profile</button>
    </form>
    <div style="text-align:center; margin-top:20px; font-size:10px; color:var(--muted); letter-spacing:1px">
        AES-256-CBC &bull; RSA-2048 &bull; BCRYPT &bull; SHA-256
    </div>
  </div>
</div>

{% else %}
<!-- ══ MAIN DASHBOARD SHELL ══ -->
<div class="shell">
  <div class="sidebar">
    <div class="slogo"><h2>🛡️ AegisLock</h2><p>{{ session.user }} &middot; <span style="text-transform:uppercase">{{ session.role }}</span></p></div>
    <nav class="nav">
      <a href="/?page=vault"    class="{{ 'active' if page=='vault' else '' }}">📁 &nbsp;Secure Vault</a>
      <a href="/?page=encrypt"  class="{{ 'active' if page=='encrypt' else '' }}">🔒 &nbsp;Encrypt & Upload</a>
      <a href="/?page=decrypt"  class="{{ 'active' if page=='decrypt' else '' }}">🔓 &nbsp;Verify & Decrypt</a>
      <a href="/?page=password" class="{{ 'active' if page=='password' else '' }}">🔑 &nbsp;Update Password</a>
      
      <!-- New SOC Features -->
      <a href="/?page=network"  class="{{ 'active' if page=='network' else '' }}">🌐 &nbsp;Network Health</a>
      <a href="/?page=traffic"  class="{{ 'active' if page=='traffic' else '' }}">📊 &nbsp;Traffic Analysis</a>
      <a href="/?page=auditor"  class="{{ 'active' if page=='auditor' else '' }}">🔍 &nbsp;Rogue Auditor</a>

      {% if session.role == 'admin' %}
      <a href="/?page=users"    class="{{ 'active' if page=='users' else '' }}">👥 &nbsp;User Management</a>
      <a href="/?page=threats"  class="{{ 'active' if page=='threats' else '' }}">⚠️ &nbsp;Threat Log (IDS)</a>
      {% endif %}
    </nav>
    <div class="sfooter">
      <form method="POST" action="/logout"><button class="logout-btn" type="submit">Logout Session</button></form>
    </div>
  </div>

  <div class="main">
    <!-- ══ VAULT PAGE ══ -->
    {% if page == 'vault' %}
      <div class="ptitle">Encrypted Vault</div>
      <div class="psub">Cloud-synchronized secure file storage with AES-256</div>
      <div class="sgrid">
        <div class="sc"><div class="lbl">Total Files</div><div class="val">{{ files|length }}</div></div>
        <div class="sc"><div class="lbl">Security Policy</div><div class="val" style="font-size:14px; color:var(--success)">Active (Enforced)</div></div>
      </div>
      <div class="card0">
        <table>
          <thead><tr><th>Filename</th><th>Owner</th><th>SHA-256 Hash</th><th>Status</th></tr></thead>
          <tbody>
          {% for f in files %}
          <tr>
            <td><strong>{{ f.filename }}</strong></td>
            <td><span class="badge ba">{{ f.uploaded_by }}</span></td>
            <td><code>{{ f.hash }}...</code></td>
            <td>{% if f.is_own %}<span class="badge bok">Can Decrypt</span>{% else %}<span class="badge bk">Locked</span>{% endif %}</td>
          </tr>
          {% else %}
          <tr><td colspan="4" style="text-align:center; padding:40px; color:var(--muted)">No encrypted files found in the vault.</td></tr>
          {% endfor %}
          </tbody>
        </table>
      </div>

    <!-- ══ ENCRYPT PAGE ══ -->
    {% elif page == 'encrypt' %}
      <div class="ptitle">Encrypt & Upload</div>
      <div class="psub">AES-256-CBC Encryption + RSA-2048 Digital Signing</div>
      <div class="card">
        <div class="upload-zone" onclick="document.getElementById('fileInput').click()">
          <p style="font-size:14px">Drop file here or <strong>click to browse</strong></p>
          <div class="fname" id="fname-display">No file selected</div>
        </div>
        <input type="file" id="fileInput" onchange="document.getElementById('fname-display').textContent=this.files[0].name">
        <button class="btn btn-primary" onclick="doEncrypt()" id="enc-btn">Initiate Encryption & Storage</button>
        <div class="spin" id="enc-spin">⚙️ Computing Hashes & Generating RSA Signature...</div>
      </div>
      <div class="card">
        <div class="sec-label">Detailed Cryptographic Output</div>
        <div class="rbox" id="enc-result">Ready for input...</div>
      </div>

    <!-- ══ DECRYPT PAGE ══ -->
    {% elif page == 'decrypt' %}
      <div class="ptitle">Verify & Decrypt</div>
      <div class="psub">RSA Signature Verification & SHA-256 Integrity Check</div>
      <div class="card">
        {% set own_files = files|selectattr('is_own')|list %}
        {% if own_files %}
          <select id="dec-file" style="width:100%; padding:12px; margin-bottom:15px; border-radius:10px; border:1px solid var(--border)">
            <option value="">Select an encrypted file from your vault</option>
            {% for f in own_files %}<option value="{{ f.file_key }}">{{ f.filename }}</option>{% endfor %}
          </select>
          <button class="btn btn-primary" onclick="doDecrypt()">Verify & Decrypt File</button>
          <div class="spin" id="dec-spin">⚙️ Verifying Signature & Recomputing Integrity Hash...</div>
        {% else %}<p style="padding:20px; color:var(--muted)">You do not have any files to decrypt.</p>{% endif %}
      </div>
      <div class="card">
        <div class="sec-label">Integrity Verification Results</div>
        <div class="rbox" id="dec-result">Waiting for selection...</div>
      </div>

    <!-- ══ PASSWORD UPDATE PAGE ══ -->
    {% elif page == 'password' %}
      <div class="ptitle">Update Password</div>
      <div class="psub">Change your authentication credentials</div>
      <div class="card" style="max-width:440px">
        <form method="POST" action="/update_password">
          <div class="fg"><label>Current Vault Password</label><input type="password" name="old_password" required></div>
          <div class="fg"><label>New Secure Password</label><input type="password" name="new_password" required></div>
          <div class="fg"><label>Confirm New Password</label><input type="password" name="confirm_password" required></div>
          <button class="btn btn-primary" type="submit">Update Password</button>
        </form>
      </div>
      <div class="card" style="max-width:440px">
          <div class="sec-label">Security Protocol Info</div>
          <div style="font-size:13px; color:var(--muted); line-height:2">
            🛡️ Passwords are never stored in plain text.<br>
            🛡️ Hashing Algorithm: <strong>bcrypt</strong> (Blowfish Block Cipher).<br>
            🛡️ Work Factor (Cost): <strong>12</strong> (Brute-force resistant).<br>
            🛡️ Password changes are recorded in the system audit trail.
          </div>
      </div>
      <!-- ══ NETWORK HEALTH PAGE ══ -->
    {% elif page == 'network' %}
      <div class="ptitle">Network Health Monitoring</div>
      <div class="psub">Real-time identification of connectivity and latency issues</div>
      <div class="sgrid">
        <div class="sc" style="border-top-color: {{ 'var(--success)' if 'Stable' in net.status else 'var(--danger)' }}">
          <div class="lbl">Current Connectivity</div><div class="val">{{ net.status }}</div>
        </div>
        <div class="sc"><div class="lbl">Ping Latency</div><div class="val">{{ net.latency }}</div></div>
      </div>
      <div class="card">
          <p style="font-size:12px; color:var(--muted); line-height:1.6">
            🛡️ <strong>Detection Logic:</strong> System probes Google DNS (8.8.8.8) every 5 seconds.<br>
            🛡️ <strong>Threshold:</strong> Latency > 250ms is automatically flagged as a "Network Issue".
          </p>
      </div>

    <!-- ══ TRAFFIC ANALYSIS PAGE (DPI / Handshakes) ══ -->
    {% elif page == 'traffic' %}
      <div class="ptitle">Deep Packet Inspection (DPI)</div>
      <div class="psub">Identifying Standard vs Suspicious network patterns & TLS Handshakes</div>
      <div class="card0">
        <table>
          <thead>
            <tr><th>Timestamp</th><th>Source IP</th><th>Classification</th><th>Deep Packet Detail</th></tr>
          </thead>
          <tbody>
          {% for l in net_logs|reverse %}
          <tr>
            <td style="color:var(--muted)">{{ l.time }}</td>
            <td><code>{{ l.ip }}</code></td>
            <td>
                {% if l.pattern == 'Handshake' %}
                <span class="badge" style="background:#e0e7ff; color:#4338ca; border:1px solid #c7d2fe">🤝 TLS Handshake</span>
                {% elif l.pattern == 'Encrypted' %}
                <span class="badge" style="background:#dcfce7; color:#15803d; border:1px solid #bbf7d0">🔐 Encrypted</span>
                {% elif l.pattern == 'Suspicious' %}
                <span class="badge bk">⚠️ Suspicious</span>
                {% elif l.pattern == 'CRITICAL' %}
                <span class="badge bk" style="animation: pulse 1s infinite">🚨 CRITICAL</span>
                {% else %}
                <span class="badge" style="background:#f1f5f9; color:#475569; border:1px solid #e2e8f0">📄 Standard</span>
                {% endif %}
            </td>
            <td style="font-family:monospace; font-size:12px;">{{ l.detail }}</td>
          </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>

    <!-- ══ NETWORK AUDITOR PAGE (With Cleanup) ══ -->
    {% elif page == 'auditor' %}
      <div class="ptitle">Rogue Service Auditor & IPS</div>
      <div class="psub">Active port scanning vs Security Policy (policy.json)</div>
      <div class="card">
        <a href="/run_audit" class="btn btn-primary" style="text-decoration:none; text-align:center; width:220px">Run Security Audit</a>
      </div>
      <div class="card0">
        <table>
          <thead>
            <tr><th>Port</th><th>Service</th><th>Policy Status</th><th>Risk</th><th>Mitigation (IPS)</th></tr>
          </thead>
          <tbody>
          {% for a in audit_data %}
          <tr>
            <td><strong>{{ a.port }}</strong></td>
            <td>{{ a.service }}</td>
            <td><span class="badge {{ 'bok' if a.status=='AUTHORIZED' else 'bk' }}">{{ a.status }}</span></td>
            <td><b style="color:{{ 'red' if a.risk=='CRITICAL' else 'orange' if a.risk=='HIGH' else 'green' }}">{{ a.risk }}</b></td>
            <td>
                {% if a.status == 'ROGUE' %}
                <form action="/cleanup_rogue" method="POST" style="display:inline">
                    <input type="hidden" name="port" value="{{ a.port }}">
                    <button type="submit" class="btn-sm" style="background:var(--danger); color:white; border:none; padding:5px 10px; border-radius:6px; cursor:pointer; font-weight:bold">🗑️ Cleanup Rogue</button>
                </form>
                {% else %}<span style="color:var(--muted)">No Action Required</span>{% endif %}
            </td>
          </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>

    <!-- ══ ADMIN: USER MANAGEMENT ══ -->
    {% elif page == 'users' %}
      <div class="ptitle">User Registry</div>
      <div class="card0">
        <table>
          <thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Registration Date</th></tr></thead>
          <tbody>
          {% for u in users %}
          <tr>
            <td><strong>{{ u.username }}</strong></td>
            <td><span class="badge ba">{{ u.role }}</span></td>
            <td><span class="badge {{ 'bk' if u.locked else 'bok' }}">{{ 'LOCKED' if u.locked else 'ACTIVE' }}</span></td>
            <td style="color:var(--muted)">{{ u.created_at }}</td>
          </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>

    <!-- ══ ADMIN: THREAT LOGS (IDS) ══ -->
    {% elif page == 'threats' %}
      <div class="ptitle">Security Event Log (IDS)</div>
      <div class="psub">Real-time brute force and unauthorized access monitoring</div>
      <div class="card0">
        <table>
          <thead><tr><th>Timestamp</th><th>Security Event</th><th>Identity</th><th>Event Detail</th></tr></thead>
          <tbody>
          {% for t in threats|reverse %}
          <tr>
            <td style="color:var(--muted)">{{ t.timestamp }}</td>
            <td>
                <b style="color:{{ 'var(--danger)' if 'FAIL' in t.event or 'BRUTE' in t.event else 'var(--success)' }}">
                    {{ t.event }}
                </b>
            </td>
            <td>{{ t.username }}</td><td>{{ t.detail }}</td>
          </tr>
          {% endfor %}
          </tbody>
        </table>
      </div>
    {% endif %}
  </div>
</div>
{% endif %}

<script>
function switchTab(tab,btn){
  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('login-form').style.display = tab==='login' ? '':'none';
  document.getElementById('register-form').style.display = tab==='register' ? '':'none';
}

function doEncrypt(){
  const fi=document.getElementById('fileInput'), btn=document.getElementById('enc-btn'), box=document.getElementById('enc-result'), spin=document.getElementById('enc-spin');
  if(!fi.files[0]) return alert('Please select a file');
  const fd=new FormData(); fd.append('file',fi.files[0]);
  spin.classList.add('on'); btn.disabled=true; box.innerHTML = '';
  fetch('/api/encrypt',{method:'POST',body:fd}).then(r=>r.json()).then(d=>{
    spin.classList.remove('on'); btn.disabled=false;
    if(d.success){
      box.innerHTML = '<span class="ok">✅ ENCRYPTION SUCCESSFUL</span>\n\n' +
          '<span class="inf">Algorithm: </span>AES-256-CBC\n' +
          '<span class="inf">SHA-256: </span>' + d.hash + '\n' +
          '<span class="inf">RSA Signature: </span>' + d.signature + '...\n' +
          '<span class="inf">Storage: </span>' + d.enc_path;
    } else { box.innerHTML = '<span class="err">❌ ERROR: ' + d.message + '</span>'; }
  });
}

function doDecrypt(){
  const sel=document.getElementById('dec-file'), box=document.getElementById('dec-result'), spin=document.getElementById('dec-spin');
  if(!sel.value) return alert('Select file first');
  spin.classList.add('on'); box.innerHTML = '';
  fetch('/api/decrypt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({file_key:sel.value})})
  .then(r=>r.json()).then(d=>{
    spin.classList.remove('on');
    if(d.success){
      box.innerHTML = '<span class="ok">✅ DECRYPTION & VERIFICATION COMPLETE</span>\n\n' +
          '<span class="inf">RSA Signature: </span><span class="ok">VALID</span>\n' +
          '<span class="inf">Integrity Check: </span><span class="ok">MATCHED (No Tampering)</span>\n\n' +
          '<span class="inf">Original Hash: </span>' + d.original_hash + '\n' +
          '<span class="inf">Computed Hash: </span>' + d.computed_hash + '\n' +
          '<span class="inf">File Restored to: </span>' + d.out_path;
    } else { box.innerHTML = '<span class="err">❌ ERROR: ' + d.message + '</span>'; }
  });
}
</script>
</body>
</html>"""

# ══ FLASK BACKEND ROUTES ══

def render_page(page="vault", error=None, success=None, tab="login"):
    u, r = session.get('user'), session.get('role')
    files = vault_list(u, r) if u else []
    admin_users = get_all_users() if r == 'admin' else []
    threats = get_threat_log() if r == 'admin' else []
    return render_template_string(HTML, page=page, files=files, users=admin_users, threats=threats, 
                                  error=error, success=success, tab=tab, 
                                  net=network_engine.net_stats, 
                                  net_logs=network_engine.packet_logs, 
                                  audit_data=network_engine.audit_results)

@app.route('/')
def index(): return render_page(request.args.get('page','vault'))

@app.route('/login', methods=['POST'])
def do_login():
    u, p = request.form.get('username','').strip(), request.form.get('password','').strip()
    ok, role, msg = login(u, p)
    if ok: session['user'], session['role'] = u, role; return redirect('/')
    return render_page(error=msg, tab="login")

@app.route('/register', methods=['POST'])
def do_register():
    u, p, r = request.form.get('username',''), request.form.get('password',''), request.form.get('role','user')
    ok, msg = register_user(u, p, r)
    return render_page(success=msg if ok else None, error=msg if not ok else None, tab="register")

@app.route('/logout', methods=['POST'])
def do_logout(): session.clear(); return redirect('/')

@app.route('/update_password', methods=['POST'])
def do_update_password():
    ok, msg = update_password(session.get('user'), request.form.get('old_password'), request.form.get('new_password'))
    return render_page('password', success=msg if ok else None, error=msg if not ok else None)

@app.route('/run_audit')
def do_audit():
    run_network_audit("127.0.0.1")
    return redirect('/?page=auditor')

@app.route('/cleanup_rogue', methods=['POST'])
def do_cleanup():
    port = request.form.get('port')
    cleanup_rogue_service(port)
    run_network_audit("127.0.0.1") # Re-scan to update UI
    return redirect('/?page=auditor')

@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    f = request.files.get('file'); fname = secure_filename(f.filename)
    tmp = os.path.join(UPLOAD_DIR, fname); f.save(tmp)
    res = vault_upload(tmp, session['user'])
    os.remove(tmp); return jsonify(res)

@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    data = request.get_json()
    return jsonify(vault_download(data.get('file_key'), session['user'], session['role']))

if __name__ == '__main__':
    start_network_engine() # Init background IDS/IPS
    app.run(debug=True, port=5000)