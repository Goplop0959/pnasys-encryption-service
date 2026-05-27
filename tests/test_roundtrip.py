from pnasys_encryption_service import EncryptString, DecryptString, GenerateEncryptionKey


def test_roundtrip():
    key = GenerateEncryptionKey()
    msg = "test message"
    token = EncryptString(msg, key)
    assert DecryptString(token, key) == msg
