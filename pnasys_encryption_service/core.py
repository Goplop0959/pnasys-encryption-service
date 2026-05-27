import os
import base64
import hashlib
import hmac
import uuid
import random

from cryptography.hazmat.primitives import padding as sym_padding, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding, ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20

__version__ = "1.12"


def _reverse_string(string):
    return string[::-1]


def GenerateEncryptionKey():
    encryption_key = str(random.randint(100000000, 999999999))
    for _ in range(3):
        encryption_key += "-" + str(uuid.uuid4())
    encryption_key += "-" + _reverse_string(encryption_key)
    return encryption_key


def _integrity_encrypt(data, pwd):
    tag = hmac.new(pwd.encode(), data, hashlib.sha512).digest()
    return tag + data


def _integrity_decrypt(data, pwd):
    tag, plain = data[:64], data[64:]
    if hmac.new(pwd.encode(), plain, hashlib.sha512).digest() != tag:
        raise ValueError("Integrity check failed")
    return plain


def _aes_cbc_encrypt(data, pwd):
    key = hashlib.sha256((pwd + "AES_CBC").encode()).digest()
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return iv + ct


def _aes_cbc_decrypt(data, pwd):
    key = hashlib.sha256((pwd + "AES_CBC").encode()).digest()
    iv, ct = data[:16], data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _aes_gcm_encrypt(data, pwd):
    key = hashlib.sha256((pwd + "AES_GCM").encode()).digest()
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()
    return iv + encryptor.tag + ct


def _aes_gcm_decrypt(data, pwd):
    key = hashlib.sha256((pwd + "AES_GCM").encode()).digest()
    iv, tag, ct = data[:12], data[12:28], data[28:]
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
    decryptor = cipher.decryptor()
    return decryptor.update(ct) + decryptor.finalize()


def _aes_gcm_encrypt_raw(data, key):
    iv = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(data) + encryptor.finalize()
    return iv + encryptor.tag + ct


def _aes_gcm_decrypt_raw(data, key):
    iv, tag, ct = data[:12], data[12:28], data[28:]
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag))
    decryptor = cipher.decryptor()
    return decryptor.update(ct) + decryptor.finalize()


def _fernet_encrypt(data, pwd):
    fkey = base64.urlsafe_b64encode(hashlib.sha256((pwd + "Fernet").encode()).digest())
    return Fernet(fkey).encrypt(data)


def _fernet_decrypt(data, pwd):
    fkey = base64.urlsafe_b64encode(hashlib.sha256((pwd + "Fernet").encode()).digest())
    return Fernet(fkey).decrypt(data)


def _chacha20_encrypt(data, pwd):
    key = hashlib.sha256((pwd + "ChaCha20").encode()).digest()[:32]
    nonce = os.urandom(16)
    cipher = Cipher(ChaCha20(key, nonce), mode=None)
    encryptor = cipher.encryptor()
    ct = encryptor.update(data)
    return nonce + ct


def _chacha20_decrypt(data, pwd):
    key = hashlib.sha256((pwd + "ChaCha20").encode()).digest()[:32]
    nonce, ct = data[:16], data[16:]
    cipher = Cipher(ChaCha20(key, nonce), mode=None)
    decryptor = cipher.decryptor()
    return decryptor.update(ct)


def _rsa_encrypt(data, pwd, rsa_pub):
    sym_key = os.urandom(32)
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(sym_key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    enc_sym = rsa_pub.encrypt(
        sym_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return (
        b"RSA:"
        + base64.urlsafe_b64encode(enc_sym)
        + b"||"
        + base64.urlsafe_b64encode(iv)
        + b"||"
        + base64.urlsafe_b64encode(ct)
    )


def _rsa_decrypt(data, pwd, rsa_priv):
    parts = data.split(b"||")
    if not parts[0].startswith(b"RSA:"):
        raise ValueError("RSA header error")
    enc_sym = base64.urlsafe_b64decode(parts[0][4:])
    iv = base64.urlsafe_b64decode(parts[1])
    ct = base64.urlsafe_b64decode(parts[2])
    sym_key = rsa_priv.decrypt(
        enc_sym,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    cipher = Cipher(algorithms.AES(sym_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ct) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _make_envelope(rsa_priv, ecc_priv, pwd):
    rsa_bytes = rsa_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ecc_bytes = ecc_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    env = b"RSAKEY:" + rsa_bytes + b"||ECCKEY:" + ecc_bytes
    fkey = base64.urlsafe_b64encode(hashlib.sha256((pwd + "ENVELOPE").encode()).digest())
    return Fernet(fkey).encrypt(env)


def _parse_envelope(env_encrypted, pwd):
    fkey = base64.urlsafe_b64encode(hashlib.sha256((pwd + "ENVELOPE").encode()).digest())
    env = Fernet(fkey).decrypt(env_encrypted)
    parts = env.split(b"||ECCKEY:")
    rsa_part = parts[0][len(b"RSAKEY:") :]
    ecc_part = parts[1]
    rsa_priv = serialization.load_pem_private_key(rsa_part, password=None)
    ecc_priv = serialization.load_pem_private_key(ecc_part, password=None)
    return rsa_priv, ecc_priv


def _final_encrypt(data):
    return base64.urlsafe_b64encode(data).decode()


def _final_decrypt(token):
    return base64.urlsafe_b64decode(token.encode())


def EncryptString(plaintext, encryption_key):
    data = plaintext.encode("utf-8")
    data = _integrity_encrypt(data, encryption_key)
    data = _aes_cbc_encrypt(data, encryption_key)
    data = _aes_gcm_encrypt(data, encryption_key)
    data = _fernet_encrypt(data, encryption_key)
    data = _chacha20_encrypt(data, encryption_key)

    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    rsa_pub = rsa_priv.public_key()
    ecc_priv = ec.generate_private_key(ec.SECP384R1())

    ecc_key = hashlib.sha256(
        ecc_priv.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).digest()

    data = _aes_gcm_encrypt_raw(data, ecc_key)
    data = _rsa_encrypt(data, encryption_key, rsa_pub)
    envelope = _make_envelope(rsa_priv, ecc_priv, encryption_key)
    combined = envelope + b"||" + data
    return _final_encrypt(combined)


def DecryptString(token, encryption_key):
    combined = _final_decrypt(token)
    parts = combined.split(b"||", 1)
    if len(parts) != 2:
        raise ValueError("Invalid combined message format")
    envelope, data = parts[0], parts[1]
    rsa_priv, ecc_priv = _parse_envelope(envelope, encryption_key)

    data = _rsa_decrypt(data, encryption_key, rsa_priv)

    ecc_key = hashlib.sha256(
        ecc_priv.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).digest()

    data = _aes_gcm_decrypt_raw(data, ecc_key)
    data = _chacha20_decrypt(data, encryption_key)
    data = _fernet_decrypt(data, encryption_key)
    data = _aes_gcm_decrypt(data, encryption_key)
    data = _aes_cbc_decrypt(data, encryption_key)
    data = _integrity_decrypt(data, encryption_key)
    return data.decode("utf-8")
