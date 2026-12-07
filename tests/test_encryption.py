import os
import pytest

from core.encryption_engine import (
    encrypt_bytes_aes, decrypt_bytes_aes,
    encrypt_bytes_des, decrypt_bytes_des,
    encrypt_file, decrypt_file, CryptoError
)


def test_aes_round_trip():
    data = b"hello cybernex " * 100
    enc = encrypt_bytes_aes(data, "pass123")
    assert enc != data
    dec = decrypt_bytes_aes(enc, "pass123")
    assert dec == data


def test_aes_wrong_password():
    enc = encrypt_bytes_aes(b"secret", "right")
    with pytest.raises(CryptoError):
        decrypt_bytes_aes(enc, "wrong")


def test_aes_tampered_ciphertext():
    enc = bytearray(encrypt_bytes_aes(b"secret", "pw"))
    enc[-1] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_bytes_aes(bytes(enc), "pw")


def test_des_round_trip():
    data = b"des test data 1234567890" * 10
    enc = encrypt_bytes_des(data, "pass123")
    assert enc != data
    dec = decrypt_bytes_des(enc, "pass123")
    assert dec == data


def test_des_wrong_password():
    enc = encrypt_bytes_des(b"secret", "right")
    with pytest.raises(CryptoError):
        decrypt_bytes_des(enc, "wrong")


def test_file_encrypt_decrypt_aes(tmp_path):
    src = tmp_path / "plain.txt"
    src.write_bytes(b"file content for aes")
    enc_path = tmp_path / "plain.txt.aes.enc"
    dec_path = tmp_path / "plain.out.txt"
    encrypt_file(str(src), str(enc_path), "pw", "AES")
    decrypt_file(str(enc_path), str(dec_path), "pw", "AES")
    assert dec_path.read_bytes() == src.read_bytes()


def test_file_encrypt_decrypt_des(tmp_path):
    src = tmp_path / "plain.bin"
    src.write_bytes(os.urandom(2048))
    enc_path = tmp_path / "plain.bin.des.enc"
    dec_path = tmp_path / "plain.out.bin"
    encrypt_file(str(src), str(enc_path), "pw", "DES")
    decrypt_file(str(enc_path), str(dec_path), "pw", "DES")
    assert dec_path.read_bytes() == src.read_bytes()
