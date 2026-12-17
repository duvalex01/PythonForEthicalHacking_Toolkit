"""                       Monitoring and Defense.

Tool: Live DNS query monitor (Scapy): sniffs plain DNS queries on UDP port 53.
Packet capture needs root, and must only be used on your own lab machine.
"""
import logging
from datetime import datetime

from modules import utils

logger = logging.getLogger("toolkit")


# ---------------------------------- DNS query monitor --------------------------------
def val_count(value):
    """Packets to capture: whole number >= 0 (0 = no limit)."""
    try:
        n = int(str(value).strip())
    except ValueError:
        raise ValueError(f"'{value}' is not a whole number.")
    if n < 0:
        raise ValueError("Count cannot be negative (use 0 for no limit).")
    return n


def val_timeout(value):
    """Capture duration in seconds: whole number >= 1."""
    try:
        n = int(str(value).strip())
    except ValueError:
        raise ValueError(f"'{value}' is not a whole number.")
    if n < 1:
        raise ValueError("Timeout must be at least 1 second.")
    return n


def parse_dns_packet(packet):
    """Return a dict for a DNS *query* packet (IPv4 or IPv6), else None."""
    from scapy.all import DNS, DNSQR, IP, IPv6, UDP
    if not (packet.haslayer(UDP) and packet.haslayer(DNS) and packet.haslayer(DNSQR)):
        return None
    if packet[DNS].qr != 0:          # qr == 1 is a response, not a query
        return None
    if packet.haslayer(IP):
        src = packet[IP].src
    elif packet.haslayer(IPv6):
        src = packet[IPv6].src
    else:
        return None
    question = packet[DNSQR]
    try:
        from scapy.layers.dns import dnsqtypes
        qtype = dnsqtypes.get(question.qtype, str(question.qtype))
    except ImportError:
        qtype = str(question.qtype)
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": src,
        # qname is bytes in Scapy; decode defensively so odd packets cannot crash us
        "query": question.qname.decode("utf-8", errors="replace"),
        "type": qtype,
    }


def dns_monitor(count=0, timeout=None, iface=None, log_path=None):
    """Sniff DNS queries until count/timeout is reached (or Ctrl+C).

    Returns a list of query dicts. Raises PermissionError without root,
    ImportError without scapy, RuntimeError for capture/log problems.
    """
    if not utils.is_root():
        raise PermissionError(
            "Packet capture needs root. Re-run with: sudo <venv>/bin/python toolkit.py")
    try:
        from scapy.all import sniff
    except ImportError:
        raise ImportError("scapy is not installed. Run: pip install -r requirements.txt")

    results = []
    log_fh = None
    if log_path:
        try:
            log_fh = open(log_path, "a", encoding="utf-8")
        except OSError as err:
            raise RuntimeError(f"Cannot open log file: {err}")

    def handle(packet):
        info = parse_dns_packet(packet)
        if info is None:
            return
        results.append(info)
        line = (f"[{info['timestamp']}] DNS query from {info['source_ip']} "
                f"for {info['query']} ({info['type']})")
        print(line)
        if log_fh:
            log_fh.write(line + "\n")
            log_fh.flush()

    logger.info("DNS monitor start: count=%s timeout=%s iface=%s", count, timeout, iface)
    try:
        sniff(filter="udp port 53", prn=handle, store=0,
              count=count, timeout=timeout, iface=iface)
    except KeyboardInterrupt:
        print("\n[*] Capture interrupted.")
    except OSError as err:
        raise RuntimeError(f"Capture failed: {err}")
    finally:
        if log_fh:
            log_fh.close()
    logger.info("DNS monitor finished: %d queries captured", len(results))
    return results


def dns_monitor_tool():
    utils.print_header("DNS Query Monitor")
    print("Captures plain DNS queries (UDP 53) seen on this machine.")
    print("Use only on your own lab VM. Generate traffic from another terminal,")
    print("for example:  dig example.com   or   nslookup example.com\n")
    if not utils.is_root():
        print("  [!] Packet capture needs root. Re-run with: sudo <venv>/bin/python toolkit.py")
        return
    count = utils.ask("Packets to capture (0 = no limit)", val_count)
    if count is None:
        return
    timeout = utils.ask("Seconds to capture (Enter = 30)",
                        lambda v: val_timeout(v or "30"))
    if timeout is None:
        return
    iface = utils.ask("Interface, e.g. eth0 (Enter = default)",
                      lambda v: utils.val_interface(v) if v else "")
    if iface is None:
        return
    log_path = utils.ask("Log file to append to (Enter = none)",
                         lambda v: utils.val_output_path(v) if v else "")
    if log_path is None:
        return
    print("\nListening... press Ctrl+C to stop early.\n")
    try:
        results = dns_monitor(count, timeout, iface or None, log_path or None)
    except (PermissionError, ImportError, RuntimeError) as err:
        print(f"  [!] {err}")
        logger.warning("DNS monitor failed: %s", err)
        return
    print(f"\n[-] Monitoring stopped. {len(results)} DNS queries captured.")
    utils.offer_export(results, "dns_monitor")


def menu():
    options = {"1": "DNS Query Monitor (live capture, needs root)",
               "0": "Back to main menu"}
    tools = {"1": dns_monitor_tool}
    while True:
        utils.print_header("Monitoring and Defense")
        choice = utils.menu_choice(options)
        if choice == "0":
            return
        tools[choice]()
        utils.pause()
