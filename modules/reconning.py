"""Category 1: Reconnaissance and Scanning.

Tools: DNS lookup (dnspython), Nmap wrapper (subprocess).
Use ONLY against targets you are authorized to test (e.g. 127.0.0.1 or your own lab).
"""
import logging
import shutil
import subprocess

from modules import utils

logger = logging.getLogger("toolkit")

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]

# Fixed, pre-approved Nmap argument sets. The user picks a profile and never
# supplies raw flags, which prevents argument injection.
NMAP_PROFILES = {
    "1": ("Quick scan (top 100 ports)", ["-F", "-T4"]),
    "2": ("Service/version detection", ["-sT", "-sV", "-T4"]),
    "3": ("Full TCP scan (1-65535)", ["-sT", "-p-", "-T4"]),
}


# -------------------------------  DNS lookup  -----------------------------
def dns_lookup(domain, record_types=DNS_RECORD_TYPES):
    """Query DNS records. Returns a list of result dicts."""
    import dns.exception
    import dns.resolver

    results = []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    logger.info("DNS lookup %s %s", domain, record_types)
    for rtype in record_types:
        try:
            for rdata in resolver.resolve(domain, rtype):
                results.append({"domain": domain, "type": rtype,
                                "value": rdata.to_text()})
        except dns.resolver.NXDOMAIN:
            raise ValueError(f"Domain '{domain}' does not exist.")
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            continue
        except dns.exception.Timeout:
            raise ValueError("DNS query timed out.")
    return results


def dns_results(results):
    """Display DNS records as TYPE / VALUE rows."""
    if not results:
        print("No records returned.")
        return
    for r in results:
        print(f"{r['type']:<6}{r['value']}")


def dns_lookup_tool():
    utils.print_header("DNS Lookup")
    domain = utils.ask("Domain name", utils.val_hostname)
    if domain is None:
        return
    try:
        results = dns_lookup(domain)
    except ValueError as err:
        print(f"  [!] {err}")
        logger.warning("DNS lookup failed: %s", err)
        return
    except ImportError:
        print("  [!] dnspython is not installed. Run: pip install -r requirements.txt")
        return
    dns_results(results)
    utils.offer_export(results, "dns_lookup")


# ----------------------------------- Nmap wrapper  -----------------------------------
def run_nmap(target, flags):
    """Run Nmap with validated arguments (list form, never shell=True)."""
    if shutil.which("nmap") is None:
        raise FileNotFoundError("Nmap is not installed. Run: sudo apt install nmap")
    cmd = ["nmap", *flags, target]
    logger.info("Running: %s", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out after 300 seconds.")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "Nmap exited with an error.")
    return proc.stdout


def nmap_tool():
    utils.print_header("Nmap Scanner")
    target = utils.ask("Target IP or hostname", utils.val_target)
    if target is None:
        return
    print("\nScan profiles:")
    options = {k: v[0] for k, v in NMAP_PROFILES.items()}
    choice = utils.menu_choice(options)
    flags = NMAP_PROFILES[choice][1]
    print(f"\nRunning Nmap against {target} (this may take a while)...\n")
    try:
        print(run_nmap(target, flags))
    except (FileNotFoundError, RuntimeError) as err:
        print(f"  [!] {err}")
        logger.warning("Nmap failed: %s", err)


def menu():
    options = {"1": "DNS Lookup",
               "2": "Nmap Scanner (profiles)",
               "0": "Back to main menu"}
    tools = {"1": dns_lookup_tool,
             "2": nmap_tool}
    while True:
        utils.print_header("Reconnaissance and Scanning")
        choice = utils.menu_choice(options)
        if choice == "0":
            return
        tools[choice]()
        utils.pause()
