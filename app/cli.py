"""Run from the project root with python -m app.cli."""

import argparse
import getpass
import json
import sys
import warnings
from pathlib import Path

from filelock import Timeout

from kms.aes_kms import HEADER, MAX_FILE, TAG_SIZE, KMSError, KeyStore, atomic_write


def parser():
    root = argparse.ArgumentParser(description="Шифрування файлів AES-256-GCM")
    root.add_argument("--store", type=Path, default=Path("kms/keystore.json"))
    commands = root.add_subparsers(dest="command", required=True)
    key = commands.add_parser("key", help="керування ключами")
    actions = key.add_subparsers(dest="action", required=True)
    for name in ("new", "rotate"):
        actions.add_parser(name).add_argument("--label", required=True)
    actions.add_parser("list")
    for name in ("enc", "dec"):
        operation = commands.add_parser(name)
        operation.add_argument("--in", dest="source", type=Path, required=True)
        operation.add_argument("--out", dest="destination", type=Path, required=True)
        if name == "enc":
            operation.add_argument("--label", required=True)
    return root


def same_file(first, second):
    return first.resolve() == second.resolve() or (
        first.exists() and second.exists() and first.samefile(second)
    )


def run(args, read_password=getpass.getpass):
    store = KeyStore(args.store)
    if args.command == "key":
        password = read_password("Пароль сховища: ")
        if args.action == "list":
            print(json.dumps(store.list_keys(password), ensure_ascii=False, indent=2))
            return
        if args.action == "new" and not store.path.exists():
            if password != read_password("Повторіть пароль: "):
                raise KMSError("Введені паролі відрізняються.")
        key_id = store.change_key(args.label, password, rotate=args.action == "rotate")
        print(f"Активний ключ {args.label}: {key_id}")
        return

    managed_paths = (store.path, Path(str(store.path) + ".lock"))
    for path in (args.source, args.destination):
        if any(same_file(path, managed) for managed in managed_paths):
            raise KMSError("Шлях вказує на службовий файл сховища.")
    if same_file(args.source, args.destination):
        raise KMSError("Вкажіть окремі вхідний і вихідний файли.")

    limit = MAX_FILE if args.command == "enc" else MAX_FILE + HEADER.size + TAG_SIZE
    with args.source.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise KMSError("Вхідний файл перевищує допустимий розмір.")
    password = read_password("Пароль сховища: ")
    if args.command == "enc":
        result = store.encrypt(data, args.label, password)
        message = "Зашифровано"
    else:
        result = store.decrypt(data, password)
        message = "Розшифровано"
    atomic_write(args.destination, result)
    print(f"{message}: {args.destination}")


def main(argv=None, read_password=getpass.getpass):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            run(parser().parse_args(argv), read_password)
    except (KMSError, OSError, Timeout, EOFError, getpass.GetPassWarning) as exc:
        print(f"Помилка: {exc or 'введення пароля перервано'}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
