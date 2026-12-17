#!/usr/bin/env python3
"""Python Ethical Hacking Toolkit - single entry point.

Usage: python3 toolkit.py
Only use against systems you own or are explicitly authorized to test.
"""
import sys

from modules import encrypting_decrypting, monitoring, reconning, utils

BANNER = """
  Python Ethical Hacking Toolkit
  For authorized lab use only
"""


def main():
    """Run the menu-driven interface until the user exits."""
    utils.setup_logging()
    print(BANNER)
    options = {
        "1": "Reconnaissance and Scanning Tools",
        "2": "Monitoring and Defense Tools",
        "3": "Cryptography Tools",
        "0": "Exit",
    }
    sub_menus = {"1": reconning.menu, 
                "2": monitoring.menu, 
                "3": encrypting_decrypting.menu}
    while True:
        utils.print_header("Main Menu")
        choice = utils.menu_choice(options)
        if choice == "0":
            utils.logger.info("Toolkit exited by user")
            print("Goodbye.")
            return 0
        sub_menus[choice]()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print("This toolkit is menu-driven. Start it with: python3 toolkit.py")
        sys.exit(2)
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nExiting toolkit.")
        sys.exit(0)
