"""                  Cryptography Tool.

Tool: Fernet file encryption/decryption (cryptography library).
Key files are saved with owner-only permissions.
"""
import logging
import os
from pathlib import Path

from modules import utils

logger = logging.getLogger("toolkit")


# --------------------------------- Fernet --------------------------------
def _fernet(key_bytes):
    from cryptography.fernet import Fernet
    return Fernet(key_bytes)  # raises ValueError if the key is malformed


def gen_key(key_path):
    """Create a new Fernet key file readable only by the owner."""
    from cryptography.fernet import Fernet
    key_path = Path(key_path)
    if key_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing file: {key_path}")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(Fernet.generate_key())
    logger.info("Generated Fernet key at %s", key_path)
    return key_path


def load_key(key_path):
    """Read and validate a Fernet key file."""
    key = Path(key_path).read_bytes().strip()
    _fernet(key)
    return key


def default_dec_path(src):
    """Strip '.enc' from the name, or append '.dec' for other extensions."""
    src = Path(src)
    return src.with_suffix("") if src.suffix == ".enc" else src.with_name(src.name + ".dec")


def enc_file(src, key, dest=None):
    """Encrypt src with key; writes <src>.enc unless dest is given."""
    src = Path(src)
    dest = Path(dest) if dest else src.with_name(src.name + ".enc")
    dest.write_bytes(_fernet(key).encrypt(src.read_bytes()))
    logger.info("Encrypted %s -> %s", src, dest)
    return dest



def dec_file(src, key, dest=None):
    """Decrypt src with key. Raises ValueError on wrong key or tampered data."""
    from cryptography.fernet import InvalidToken
    src = Path(src)
    if dest is None:
        dest = default_dec_path(src)
    try:
        plain = _fernet(key).decrypt(src.read_bytes())
    except InvalidToken:
        logger.warning("Decryption failed for %s (wrong key or corrupted file)", src)
        raise ValueError("Decryption failed: wrong key or file is corrupted/not encrypted.")
    Path(dest).write_bytes(plain)
    logger.info("Decrypted %s -> %s", src, dest)
    return Path(dest)


def _confirm_overwrite(path):
    if not Path(path).exists():
        return True
    return input(f"  {path} exists. Overwrite? [y/N]: ").strip().lower() == "y"


def _check_cryptography():
    try:
        import cryptography  # noqa: F401
        return True
    except ImportError:
        print("  [!] 'cryptography' is not installed. Run: pip install -r requirements.txt")
        return False


def keygen_tool():
    utils.print_header("Generate Fernet Key")
    if not _check_cryptography():
        return
    name = utils.ask("Key file name to create (e.g. secret.key)")
    if name is None:
        return
    if not name:
        print("  [!] File name cannot be empty.")
        return
    try:
        print(f"  [+] Key saved to {gen_key(name)} (keep it secret, never commit it).")
    except (OSError, ValueError) as err:
        print(f"  [!] {err}")


def enc_tool():
    utils.print_header("Encrypt File (Fernet)")
    if not _check_cryptography():
        return
    src = utils.ask("File to encrypt", utils.val_file)
    if src is None:
        return
    key_path = utils.ask("Key file (Enter = generate a new key automatically)",
                         lambda v: utils.val_file(v) if v else "")
    if key_path is None:
        return
    try:
        if key_path == "":
            key_path = gen_key(utils.unique_path(src.with_name(src.name + ".key")))
            print(f"  [+] New key saved to {key_path} (keep it secret, never commit it).")
        key = load_key(key_path)
        dest = src.with_name(src.name + ".enc")
        if not _confirm_overwrite(dest):
            print("  Cancelled.")
            return
        print(f"  [+] Encrypted to {enc_file(src, key, dest)}")
    except (OSError, ValueError) as err:
        print(f"  [!] Invalid key or I/O error: {err}")
        logger.warning("Encryption failed: %s", err)


def dec_tool():
    utils.print_header("Decrypt File (Fernet)")
    if not _check_cryptography():
        return
    src = utils.ask("File to decrypt", utils.val_file)
    if src is None:
        return
    key_path = utils.ask("Key file", utils.val_file)
    if key_path is None:
        return
    try:
        key = load_key(key_path)
        dest = default_dec_path(src)
        if not _confirm_overwrite(dest):
            print("  Cancelled.")
            return
        print(f"  [+] Decrypted to {dec_file(src, key, dest)}")
    except (OSError, ValueError) as err:
        print(f"  [!] {err}")
        logger.warning("Decryption failed: %s", err)


# --------------------------------- menu ----------------------------
def menu():
    options = {"1": "Generate Fernet key", 
               "2": "Encrypt a file",
               "3": "Decrypt a file", 
               "0": "Back to main menu"}
    tools = {"1": keygen_tool, 
            "2": enc_tool, 
            "3": dec_tool}
    while True:
        utils.print_header("Cryptography (Fernet)")
        choice = utils.menu_choice(options)
        if choice == "0":
            return
        tools[choice]()
        utils.pause()
