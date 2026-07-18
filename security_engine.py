import os, hashlib, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

def generate_rsa_keys(path):
    priv = rsa.generate_private_key(65537, 2048)
    with open(f"{path}/private_key.pem", "wb") as f: f.write(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(f"{path}/public_key.pem", "wb") as f: f.write(priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

def load_rsa_keys(path):
    with open(f"{path}/private_key.pem", "rb") as f: priv = serialization.load_pem_private_key(f.read(), None)
    with open(f"{path}/public_key.pem", "rb") as f: pub = serialization.load_pem_public_key(f.read())
    return priv, pub

def encrypt_file(path, pub_key, out_dir):
    with open(path, "rb") as f: data = f.read()
    o_hash = hashlib.sha256(data).hexdigest()
    key, iv = os.urandom(32), os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    p_data = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    c_text = encryptor.update(p_data) + encryptor.finalize()
    enc_key = pub_key.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    fname = os.path.basename(path)
    e_path = f"{out_dir}/{fname}.enc"
    with open(e_path, "wb") as f: f.write(c_text)
    return {"original_filename": fname, "encrypted_path": e_path, "original_hash": o_hash, "encrypted_aes_key": base64.b64encode(enc_key).decode(), "iv": base64.b64encode(iv).decode()}

def decrypt_file(e_path, meta, priv_key):
    key = priv_key.decrypt(base64.b64decode(meta["encrypted_aes_key"]), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    iv = base64.b64decode(meta["iv"])
    with open(e_path, "rb") as f: c_text = f.read()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    p_data = decryptor.update(c_text) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    data = unpadder.update(p_data) + unpadder.finalize()
    c_hash = hashlib.sha256(data).hexdigest()
    out = f"decrypted/{meta['original_filename']}"
    with open(out, "wb") as f: f.write(data)
    return out, c_hash == meta["original_hash"], c_hash

def sign_file(path, priv):
    with open(path, "rb") as f: data = f.read()
    sig = priv.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    return base64.b64encode(sig).decode()

def verify_signature(path, sig, pub):
    with open(path, "rb") as f: data = f.read()
    try:
        pub.verify(base64.b64decode(sig), data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        return True
    except: return False