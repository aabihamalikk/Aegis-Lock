import os, json
from datetime import datetime
from security_engine import encrypt_file, decrypt_file, sign_file, verify_signature, load_rsa_keys, generate_rsa_keys

VAULT_DIR, KEYS_DIR = "vault", "keys"

def _load_metadata():
    if not os.path.exists("data/vault_metadata.json"): return {}
    with open("data/vault_metadata.json", "r") as f: return json.load(f)

def init_vault():
    for d in [VAULT_DIR, "decrypted", "data", KEYS_DIR]: os.makedirs(d, exist_ok=True)
    if not os.path.exists("keys/private_key.pem"): generate_rsa_keys(KEYS_DIR)

def vault_upload(file_path, uploaded_by):
    _, pub = load_rsa_keys(KEYS_DIR)
    priv, _ = load_rsa_keys(KEYS_DIR)
    meta = encrypt_file(file_path, pub, VAULT_DIR)
    meta["signature"] = sign_file(meta["encrypted_path"], priv)
    meta["uploaded_by"], meta["uploaded_at"] = uploaded_by, datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    all_m = _load_metadata()
    all_m[f"{uploaded_by}::{meta['original_filename']}"] = meta
    with open("data/vault_metadata.json", "w") as f: json.dump(all_m, f, indent=2)
    return {"success": True, "filename": meta["original_filename"], "hash": meta["original_hash"], "signature": meta["signature"][:20], "enc_path": meta["encrypted_path"]}

def vault_download(file_key, user, role):
    all_m = _load_metadata()
    if file_key not in all_m: return {"success": False, "message": "Not found"}
    meta = all_m[file_key]
    if meta["uploaded_by"] != user: return {"success": False, "message": "Access Denied"}
    priv, pub = load_rsa_keys(KEYS_DIR)
    if not verify_signature(meta["encrypted_path"], meta["signature"], pub):
        return {"success": False, "message": "Tampered!"}
    path, ok, c_hash = decrypt_file(meta["encrypted_path"], meta, priv)
    return {"success": True, "integrity_ok": ok, "original_hash": meta["original_hash"], "computed_hash": c_hash, "out_path": path, "sig_valid": True}

def vault_list(user, role):
    all_m = _load_metadata()
    res = []
    for k, m in all_m.items():
        if role != 'admin' and m["uploaded_by"] != user: continue
        res.append({"file_key": k, "filename": m["original_filename"], "uploaded_by": m["uploaded_by"], "uploaded_at": m["uploaded_at"], "hash": m["original_hash"][:15], "is_own": m["uploaded_by"] == user})
    return res

def vault_delete(key):
    m = _load_metadata()
    if key in m:
        if os.path.exists(m[key]["encrypted_path"]): os.remove(m[key]["encrypted_path"])
        del m[key]
        with open("data/vault_metadata.json", "w") as f: json.dump(m, f, indent=2)