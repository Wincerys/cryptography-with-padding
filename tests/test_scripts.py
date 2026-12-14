"""
Tests for the four assignment scripts.

The scripts have hyphens in their names, so they are loaded by path. Unit
tests call their functions with files in a temporary folder; end-to-end tests
copy each script and input/ into a temporary folder and run it there, so
nothing is written into the repository.
"""
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ["task1-aes-cbc.py", "task2-aes-cbc.py", "task3-rsa.py", "task4-hybrid.py"]
TASK2_PLAINTEXT = b"Basic CBC mode encryption needs padding."


def load(script):
    spec = importlib.util.spec_from_file_location(script.replace("-", "_")[:-3], ROOT / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


task1 = load("task1-aes-cbc.py")
task2 = load("task2-aes-cbc.py")
task3 = load("task3-rsa.py")
task4 = load("task4-hybrid.py")


@pytest.fixture
def message(tmp_path):
    path = tmp_path / "message.txt"
    path.write_bytes(b"Line one\r\nLine two\nUnicode: \xc3\xa9\n" * 3)
    return path


# ------------------------------------------------------------------ Task 1
def test_task1_round_trip(message, tmp_path):
    encrypted, decrypted = tmp_path / "enc", tmp_path / "dec"
    task1.encrypt_file(message, encrypted, "correct horse")
    task1.decrypt_file(encrypted, decrypted, "correct horse")
    assert decrypted.read_bytes() == message.read_bytes()


def test_task1_file_layout_and_fresh_salt_and_iv(message, tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    task1.encrypt_file(message, first, "pw")
    task1.encrypt_file(message, second, "pw")

    data = first.read_bytes()
    plaintext_len = len(message.read_bytes())
    padded_len = (plaintext_len // 16 + 1) * 16
    assert len(data) == 16 + 16 + padded_len  # salt + IV + ciphertext
    # A new random salt and IV each time, so the same input never encrypts the same way
    assert first.read_bytes()[:32] != second.read_bytes()[:32]
    assert first.read_bytes()[32:] != second.read_bytes()[32:]


def test_task1_wrong_password_does_not_recover_plaintext(message, tmp_path):
    encrypted, decrypted = tmp_path / "enc", tmp_path / "dec"
    task1.encrypt_file(message, encrypted, "right")
    try:
        task1.decrypt_file(encrypted, decrypted, "wrong")
    except (ValueError, UnicodeDecodeError):
        return  # invalid padding or undecodable output, as expected
    assert decrypted.read_bytes() != message.read_bytes()


# ------------------------------------------------------------------ Task 2
def test_task2_reads_key_and_ciphertext_from_input_file():
    key_hex, ciphertext_hex = task2.read_key_and_ciphertext(ROOT / "input" / "task2.txt")
    assert len(bytes.fromhex(key_hex)) == 16
    assert len(bytes.fromhex(ciphertext_hex)) % 16 == 0


def test_task2_decrypts_the_supplied_ciphertext():
    key_hex, ciphertext_hex = task2.read_key_and_ciphertext(ROOT / "input" / "task2.txt")
    assert task2.decrypt(key_hex, ciphertext_hex) == TASK2_PLAINTEXT


def test_task2_rejects_input_without_key(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("CBC Ciphertext:\n00ff\n")
    with pytest.raises(ValueError):
        task2.read_key_and_ciphertext(bad)


# ------------------------------------------------------------------ Task 3
@pytest.fixture(scope="module")
def rsa_pem_keys():
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()


def test_task3_round_trip(rsa_pem_keys, message, tmp_path):
    private_key, public_key = rsa_pem_keys
    encrypted, decrypted = tmp_path / "enc", tmp_path / "dec"
    task3.encrypt_file(message, public_key, encrypted)
    assert len(encrypted.read_bytes()) == 256  # one 2048-bit RSA block
    task3.decrypt_file(encrypted, private_key, decrypted)
    assert decrypted.read_bytes() == message.read_bytes()


def test_task3_signature_verifies_and_detects_tampering(rsa_pem_keys):
    private_key, public_key = rsa_pem_keys
    signature = task3.sign_message(private_key, b"pay Alice $10")
    assert task3.verify_signature(public_key, b"pay Alice $10", signature)
    assert not task3.verify_signature(public_key, b"pay Alice $1000", signature)
    tampered = bytes([signature[0] ^ 1]) + signature[1:]
    assert not task3.verify_signature(public_key, b"pay Alice $10", tampered)


# ------------------------------------------------------------------ Task 4
@pytest.fixture(scope="module")
def rsa_key_objects():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def test_task4_round_trip_from_file_alone(rsa_key_objects, message, tmp_path):
    private_key, public_key = rsa_key_objects
    encrypted, decrypted = tmp_path / "enc", tmp_path / "dec"
    task4.encrypt_message(message, encrypted, public_key)

    plaintext_len = len(message.read_bytes())
    padded_len = (plaintext_len // 16 + 1) * 16
    assert len(encrypted.read_bytes()) == 256 + 16 + padded_len  # RSA(key) + IV + ciphertext

    assert task4.decrypt_file(encrypted, decrypted, private_key) == message.read_bytes().decode()
    assert decrypted.read_bytes() == message.read_bytes()


def test_task4_needs_the_matching_private_key(rsa_key_objects, message, tmp_path):
    _, public_key = rsa_key_objects
    other_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encrypted = tmp_path / "enc"
    task4.encrypt_message(message, encrypted, public_key)
    with pytest.raises(ValueError):
        task4.decrypt_file(encrypted, tmp_path / "dec", other_private_key)


# --------------------------------------------------------------- End to end
@pytest.fixture
def sandbox(tmp_path):
    """A copy of the scripts and input/ with no output/ or keys/ folder yet."""
    for script in SCRIPTS:
        shutil.copy(ROOT / script, tmp_path / script)
    shutil.copytree(ROOT / "input", tmp_path / "input")
    return tmp_path


@pytest.mark.parametrize("script", SCRIPTS)
def test_script_runs_from_a_fresh_checkout(script, sandbox, tmp_path_factory):
    # Run from an unrelated folder: outputs must still land next to the script
    elsewhere = tmp_path_factory.mktemp("elsewhere")
    result = subprocess.run(
        [sys.executable, str(sandbox / script)],
        cwd=elsewhere,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert not any(elsewhere.iterdir()), "script wrote files into the working directory"

    out = sandbox / "output"
    if script == "task1-aes-cbc.py":
        assert (out / "decrypted_task1.txt").read_bytes() == (sandbox / "input" / "task1.txt").read_bytes()
    elif script == "task2-aes-cbc.py":
        assert (out / "decrypted_task2.txt").read_bytes() == TASK2_PLAINTEXT
    elif script == "task3-rsa.py":
        assert (out / "decrypted_task3.txt").read_bytes() == (sandbox / "input" / "task3.txt").read_bytes()
        assert (sandbox / "keys" / "private_key_task3.pem").exists()
        assert "Signature is valid." in result.stdout
    else:
        assert (out / "decrypted_task4.txt").read_bytes() == (sandbox / "input" / "task1.txt").read_bytes()
        assert (sandbox / "keys" / "private_key_task4.pem").exists()
