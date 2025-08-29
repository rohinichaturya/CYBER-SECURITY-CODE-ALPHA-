#!/usr/bin/env python3
import argparse
import datetime
import os
import sys
from typing import Optional

try:
    from scapy.all import sniff, wrpcap, Raw
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import ARP, Ether
except Exception as e:
    print("ERROR: Scapy is not installed or could not be imported.\n"
          "Install with: pip install scapy", file=sys.stderr)
    raise

def safe_bytes(payload) -> bytes:
    try:
        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload)
        return bytes(payload)
    except Exception:
        return b""

def ascii_preview(b: bytes, limit: int = 32) -> str:
    b = b[:limit]
    return ''.join(chr(c) if 32 <= c <= 126 else '.' for c in b)

def packet_summary(pkt, brief: bool = False) -> str:
    ts = datetime.datetime.fromtimestamp(float(pkt.time)).strftime("%Y-%m-%d %H:%M:%S")
    length = len(bytes(pkt)) if pkt else 0
    proto = "UNKNOWN"
    src = dst = "-"
    sport = dport = ""

    if IP in pkt:
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        if TCP in pkt:
            proto = "TCP"
            sport = f":{pkt[TCP].sport}"
            dport = f":{pkt[TCP].dport}"
        elif UDP in pkt:
            proto = "UDP"
            sport = f":{pkt[UDP].sport}"
            dport = f":{pkt[UDP].dport}"
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = f"IP({ip.proto})"
    elif ARP in pkt:
        arp = pkt[ARP]
        proto = "ARP"
        src, dst = arp.psrc, arp.pdst
    elif Ether in pkt:
        eth = pkt[Ether]
        proto = f"Ether({eth.type})"
        src, dst = eth.src, eth.dst

    if brief:
        return f"[{ts}] {proto} {src}{sport} -> {dst}{dport} len={length}"

    # Payload (if present)
    payload_len = 0
    preview = ""
    if Raw in pkt:
        raw = pkt[Raw].load
        bb = safe_bytes(raw)
        payload_len = len(bb)
        preview = ascii_preview(bb, 40)

    details = [
        f"[{ts}]",
        f"proto={proto}",
        f"src={src}{sport}",
        f"dst={dst}{dport}",
        f"len={length}",
        f"payload={payload_len}B '{preview}'" if payload_len else "payload=0B"
    ]
    return " | ".join(details)

def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g., eth0, Wi-Fi, Ethernet)")
    parser.add_argument("-f", "--filter", help="BPF filter (e.g., 'tcp', 'port 53', 'host 1.1.1.1')", default=None)
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0=infinite)")
    parser.add_argument("-o", "--out", default="captures.pcap", help="Path to save captured packets (pcap)")
    parser.add_argument("--timeout", type=int, default=None, help="Stop after N seconds (optional)")
    parser.add_argument("--no-promisc", action="store_true", help="Disable promiscuous mode")
    parser.add_argument("--summary", action="store_true", help="Print brief summaries (faster)")
    args = parser.parse_args()

    print(">> Starting capture... (Ctrl+C to stop)")
    print(f">> Interface: {args.interface or 'auto'} | Filter: {args.filter or 'none'} | "
          f"Count: {args.count or '∞'} | Timeout: {args.timeout or 'none'} | "
          f"Promisc: {not args.no_promisc}")

    packets = sniff(
        iface=args.interface,
        filter=args.filter,
        count=args.count if args.count > 0 else 0,
        timeout=args.timeout,
        prn=(lambda p: print(packet_summary(p, brief=args.summary))),
        store=True,
        promisc=not args.no_promisc,
    )

    # Ensure directory exists
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    if packets:
        wrpcap(out_path, packets)
        print(f">> Saved {len(packets)} packets to: {out_path}")
    else:
        print(">> No packets captured; nothing saved.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n>> Stopped by user.")
        sys.exit(0)
