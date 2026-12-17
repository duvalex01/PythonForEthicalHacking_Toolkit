"""Shared helpers: input validation, prompts, logging and result export.

Every tool validates user input through this module BEFORE doing any work,
so external tools are never called with unchecked arguments.
"""
import csv
import ipaddress
import json
import logging
import os
import re
import socket
from datetime import datetime
from pathlib import Path

# Paths are relative to the project folder, so the toolkit is portable.
BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
EXPORT_DIR = BASE_DIR / "exports"

logger = logging.getLogger("toolkit")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


# -------------------------------------- logging ----------------------------------------
def is_root():
    """True when running with root privileges (needed for packet capture, UDP scans)."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def setup_logging():
    """Configure centralized logging to logs/toolkit.log.

    If the log file cannot be opened (for example logs/ was created by a
    sudo run and is owned by root), the toolkit still runs, without file logging.
    """
    try:
        LOG_DIR.mkdir(exist_ok=True)
        logging.basicConfig(
            filename=LOG_DIR / "toolkit.log",
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(module)s: %(message)s",
        )
    except OSError as err:
        logging.disable(logging.CRITICAL)
        print(f"[!] File logging disabled ({err}). Fix with: sudo chown -R $USER {LOG_DIR}")
        return
    logger.info("Toolkit started")


# ---------------------------------- validation -------------------------------------------
def val_ip(value):
    """Return the IP string if valid (IPv4/IPv6), otherwise raise ValueError."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError(f"'{value}' is not a valid IP address.")


def val_hostname(value):
    """Return the hostname if it is syntactically valid, otherwise raise ValueError."""
    value = value.strip()
    if not _HOSTNAME_RE.match(value):
        raise ValueError(f"'{value}' is not a valid hostname.")
    # A purely numeric last label (e.g. 999.1.1.1) is a malformed IP, not a hostname.
    if value.rstrip(".").split(".")[-1].isdigit():
        raise ValueError(f"'{value}' is not a valid IP address or hostname.")
    return value


def val_target(value):
    """Accept either an IP address or a hostname."""
    value = value.strip()
    if not value:
        raise ValueError("Target cannot be empty.")
    try:
        return val_ip(value)
    except ValueError:
        return val_hostname(value)


def val_file(path):
    """Return a Path if it exists and is a readable file, otherwise raise."""
    p = Path(path.strip()).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    try:
        with open(p, "rb"):
            pass
    except PermissionError:
        raise PermissionError(f"Permission denied: {p}")
    return p


def val_interface(value):
    """Return the interface name if it exists on this machine."""
    value = value.strip()
    names = [name for _, name in socket.if_nameindex()]
    if value not in names:
        raise ValueError(f"Interface '{value}' not found. Available: {', '.join(names)}")
    return value


def val_output_path(value):
    """Return a Path for a file we may create/append to (parent folder must exist)."""
    p = Path(value.strip()).expanduser()
    if p.is_dir():
        raise ValueError(f"'{p}' is a folder, not a file.")
    if not p.parent.exists():
        raise ValueError(f"Folder does not exist: {p.parent}")
    return p


def unique_path(path):
    """Return a path that does not exist yet by adding _1, _2, ... before the extension."""
    path = Path(path)
    if not path.exists():
        return path
    n = 1
    while path.with_name(f"{path.stem}_{n}{path.suffix}").exists():
        n += 1
    return path.with_name(f"{path.stem}_{n}{path.suffix}")


# --------------------------------------- prompts ----------------------------------------
def ask(prompt, validator=None):
    """Prompt until the input passes `validator` (or any input if None).

    Entering 'b' returns None so the caller can go back to the menu.
    """
    while True:
        raw = input(f"{prompt} (b = back): ").strip()
        if raw.lower() == "b":
            return None
        if validator is None:
            return raw
        try:
            return validator(raw)
        except (ValueError, OSError) as err:
            print(f"  [!] {err}")


def pause():
    input("\nPress Enter to continue...")


def print_header(title):
    print("\n" + "=" * 50)
    print(f"  {title}")
    print("=" * 50)


def menu_choice(options):
    """Show numbered options (dict key -> label) and return the chosen key."""
    for key, label in options.items():
        print(f"  [{key}] {label}")
    while True:
        choice = input("\nSelect an option: ").strip()
        if choice in options:
            return choice
        print("  [!] Invalid choice, try again.")


# -------------------------------------- export ---------------------------------
def export_results(data, name, fmt):
    """Save a list of dicts to exports/<name>_<timestamp>.<fmt> (json or csv)."""
    if not data:
        raise ValueError("Nothing to export.")
    EXPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = EXPORT_DIR / f"{name}_{stamp}.{fmt}"
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(data[0].keys()))
            writer.writeheader()
            writer.writerows(data)
    else:
        raise ValueError("Format must be 'json' or 'csv'.")
    logger.info("Exported %d rows to %s", len(data), path)
    return path


def offer_export(data, name):
    """Ask the user whether to export results, then do it."""
    if not data:
        return
    choice = input("Export results? [j]son / [c]sv / [n]o: ").strip().lower()
    fmt = {"j": "json", "c": "csv"}.get(choice)
    if fmt:
        try:
            print(f"  Saved to {export_results(data, name, fmt)}")
        except (OSError, ValueError) as err:
            print(f"  [!] Export failed: {err}")
