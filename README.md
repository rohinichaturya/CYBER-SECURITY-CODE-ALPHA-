# CodeAlpha — Task 1: Basic Network Sniffer (Python)

This project captures and analyzes network packets using **Scapy**. It prints useful details (source/destination IPs, protocol, ports, payload length) in real time and optionally saves traffic to a PCAP file for later analysis (e.g., with Wireshark).

---

## 🔧 Features
- Live packet capture on a chosen interface
- Optional BPF filter (e.g., `tcp`, `udp`, `port 53`, `host 1.1.1.1`)
- Prints protocol-aware summaries (IP/TCP/UDP/ICMP/ARP)
- Saves captured packets to a `.pcap` file
- Packet count or timeout based capture
- Works on Linux, macOS, and Windows (Npcap required)

---

## ✅ Requirements
- Python 3.8+
- Scapy

Install dependencies:
```bash
pip install -r requirements.txt
```
> **Windows**: Install **Npcap** (the Wireshark installer can add it). Run your terminal as Administrator.
>
> **Linux/macOS**: You may need to run with `sudo` to allow packet capture.

---

## ▶️ Usage

```bash
python sniffer.py [-i INTERFACE] [-f FILTER] [-c COUNT] [-o OUT] [--timeout SECONDS] [--no-promisc] [--summary]
```

**Examples:**
```bash
# Capture 50 TCP packets on interface eth0 and save to capture.pcap
sudo python sniffer.py -i eth0 -f "tcp" -c 50 -o capture.pcap

# DNS only, any interface, stop after 20 seconds
sudo python sniffer.py -f "port 53" --timeout 20

# Show brief per-packet summaries instead of detailed view
sudo python sniffer.py --summary
```

**Common filters (BPF syntax):**
- `tcp`, `udp`, `icmp`, `arp`
- `port 80`, `portrange 1-1024`
- `host 8.8.8.8`, `net 192.168.1.0/24`
- Combinations: `tcp and port 443`, `udp and (port 53 or port 5353)`

---

## 📁 Output
- Console: One line per packet (detailed fields, truncated payload preview).
- PCAP: All captured packets saved to the path specified via `-o` (default: `captures.pcap`).

---

## 🧪 Tips
- If no packets appear, generate some traffic (open a website, ping a host).
- On Windows, choose an active interface with `-i`. On Linux/macOS, `sudo ifconfig` or `ip link` helps list names.
- Use `--summary` for higher throughput printing.
- For very long captures, redirect console output to a file: `... | tee packets.log`

---

## 📜 License
MIT — free to use for your CodeAlpha submission.

---

## 📌 Submission Reminder (from brief)
- Upload this project to GitHub as **CodeAlpha_BasicNetworkSniffer** (or similar).
- Post a short demo video on LinkedIn with your repo link.
- Submit through the official CodeAlpha form.
