# Basic Network Sniffer

A command-line packet sniffer in Python, built with [Scapy](https://scapy.net/) during my
**CodeAlpha cyber security internship (September 2024)**.

For each IP packet it shows the source and destination address and the protocol. For TCP and UDP it shows
the ports (and TCP flags), for ICMP the type and code, and then the payload.

## Usage

```bash
pip install scapy
python BasicNetworkSniffer.py -l                        # list network interfaces
sudo python BasicNetworkSniffer.py -i eth0 -c 20        # capture 20 packets on eth0
sudo python BasicNetworkSniffer.py -i eth0 -f "tcp port 80"   # only HTTP traffic (BPF filter)
```

| Option | Meaning |
| --- | --- |
| `-l`, `--list` | List the available network interfaces |
| `-i`, `--interface` | Interface to capture on |
| `-c`, `--count` | Number of packets to capture (0 = until you stop it) |
| `-f`, `--filter` | BPF filter, for example `udp` or `host 192.168.1.1` |

Capturing packets needs administrator rights (and Npcap on Windows).

> Only capture traffic on networks you own or have permission to monitor.
