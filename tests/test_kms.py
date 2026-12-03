import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.cli import main
from kms import aes_kms
from kms.aes_kms import HEADER, KMSError, KeyStore

PASSWORD = "automated-test-password-only"


@pytest.fixture
def store(tmp_path):
    vault = KeyStore(tmp_path / "vault.json")
    vault.change_key("lab", PASSWORD)
    return vault


@pytest.mark.parametrize("data", [b"", "Дані AES\n".encode(), bytes(range(256))])
def test_roundtrip(store, data):
    container = store.encrypt(data, "lab", PASSWORD)
    assert store.decrypt(container, PASSWORD) == data
    assert len(container) - len(data) == 49


@pytest.mark.parametrize("offset", [0, 4, 6, 21, HEADER.size, -1])
def test_changed_container(store, offset):
    container = bytearray(store.encrypt(b"Hello", "lab", PASSWORD))
    container[offset] ^= 1
    with pytest.raises(KMSError):
        store.decrypt(bytes(container), PASSWORD)


def test_truncated_container(store):
    container = store.encrypt(b"", "lab", PASSWORD)
    with pytest.raises(KMSError, match="довжина"):
        store.decrypt(container[:-1], PASSWORD)


def test_nonce_varies(store):
    containers = [store.encrypt(b"same data", "lab", PASSWORD) for _ in range(3)]
    assert len({HEADER.unpack(value[:HEADER.size])[-1] for value in containers}) == 3


def test_invalid_password_preserves_vault(store):
    original = store.path.read_bytes()
    with pytest.raises(KMSError, match="Невірний пароль"):
        store.change_key("lab", "wrong", rotate=True)
    assert store.path.read_bytes() == original


def test_vault_ciphertext_tampering(store):
    state = json.loads(store.path.read_bytes())
    data = bytearray.fromhex(state["ciphertext"])
    data[-1] ^= 1
    state["ciphertext"] = data.hex()
    store.path.write_text(json.dumps(state))
    with pytest.raises(KMSError, match="пошкоджене сховище"):
        store.list_keys(PASSWORD)


def test_rotation(store):
    before = store.encrypt(b"before", "lab", PASSWORD)
    old_id = HEADER.unpack(before[:HEADER.size])[2].hex()
    with pytest.raises(KMSError, match="вже має"):
        store.change_key("lab", PASSWORD)
    new_id = store.change_key("lab", PASSWORD, rotate=True)
    after = store.encrypt(b"after", "lab", PASSWORD)
    assert HEADER.unpack(after[:HEADER.size])[2].hex() == new_id != old_id
    assert {item["key_id"]: item["state"] for item in store.list_keys(PASSWORD)} == {
        old_id: "retiring", new_id: "active"
    }
    assert store.decrypt(before, PASSWORD) == b"before"
    assert store.decrypt(after, PASSWORD) == b"after"


def test_modified_key_id_for_known_key(store):
    container = bytearray(store.encrypt(b"old", "lab", PASSWORD))
    other_id = store.change_key("other", PASSWORD)
    container[5:21] = bytes.fromhex(other_id)
    with pytest.raises(KMSError, match="Автентифікація контейнера"):
        store.decrypt(bytes(container), PASSWORD)


def test_usage_limit(store, monkeypatch):
    monkeypatch.setattr(aes_kms, "MAX_USES", 1)
    first = store.encrypt(b"one", "lab", PASSWORD)
    with pytest.raises(KMSError, match="ліміт"):
        store.encrypt(b"two", "lab", PASSWORD)
    assert store.decrypt(first, PASSWORD) == b"one"


def test_concurrent_vault_updates(store):
    def encrypt(number):
        return KeyStore(store.path).encrypt(str(number).encode(), "lab", PASSWORD)

    with ThreadPoolExecutor(max_workers=4) as pool:
        containers = list(pool.map(encrypt, range(4)))
    assert store.list_keys(PASSWORD)[0]["uses"] == 4
    assert [store.decrypt(data, PASSWORD) for data in containers] == [b"0", b"1", b"2", b"3"]


def test_cli_decrypt_fail_keeps_output(store, tmp_path):
    source = tmp_path / "sample.gcm"
    result = tmp_path / "restored.txt"
    specimen = Path("data/sample.txt").read_bytes()
    container = store.encrypt(specimen, "lab", PASSWORD)
    source.write_bytes(container)
    args = ["--store", str(store.path), "dec", "--in", str(source), "--out", str(result)]
    assert main(args, lambda _: PASSWORD) == 0
    assert result.read_bytes() == specimen
    source.write_bytes(container[:-1] + bytes([container[-1] ^ 1]))
    assert main(args, lambda _: PASSWORD) == 1
    assert result.read_bytes() == specimen
    result.unlink()
    assert main(args, lambda _: PASSWORD) == 1
    assert not result.exists()
