# pnasys-encryption-service

Multi-layer encryption service providing:

- Integrity HMAC
- AES-CBC, AES-GCM
- Fernet
- ChaCha20
- Hybrid RSA + ECC envelope

```python
from pnasys_encryption_service import EncryptString, DecryptString, GenerateEncryptionKey

key = GenerateEncryptionKey()
token = EncryptString("hello world", key)
plain = DecryptString(token, key)
```
