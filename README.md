# Mini Traffic Analyzer

A terminal-based network reconnaissance and traffic analysis tool built with [Scapy](https://scapy.net/). It performs ARP-based man-in-the-middle positioning on a local network and passively extracts metadata (DNS queries, TLS SNI hostnames) from the intercepted traffic — without decrypting any payload.

Built as the capstone project for a hands-on curriculum on packet crafting, TCP/IP internals, and network security fundamentals.

## ⚠️ Authorized Use Only

This tool performs ARP spoofing and traffic interception. **Only run it against devices and networks you own, or have explicit written authorization to test.** Running this against a network you do not control — a cafe, a workplace, a neighbor's WiFi, any third-party infrastructure — is unauthorized network interception and is illegal in most jurisdictions, regardless of intent.

This project is for:
- Your own home lab (personal devices, your own router)
- Authorized penetration testing engagements
- CTF competitions and sanctioned security research

It is **not** for targeting anyone else's network or devices without their explicit, informed consent.

## Features

- **Interface management** — select and inspect the network interface to operate on
- **MAC address resolution** — ARP-based lookup for any IP on the local subnet
- **Subnet scanning** — multiprocessed ARP sweep with retry logic to discover live hosts
- **ARP-based MITM** — bidirectional ARP spoofing to position between two hosts on the LAN
- **Passive traffic analysis** — real-time extraction of:
  - DNS queries (plaintext UDP/53)
  - TLS SNI hostnames (parsed directly from the unencrypted ClientHello)
- **Clean lifecycle** — start/stop analysis and spoofing independently, with automatic ARP table restoration on exit
- **Session logging** — all findings written to a timestamped log file

## Requirements

- Python 3.10+
- Linux (tested on Kali Linux), root privileges required for raw socket access
- Dependencies:
  ```
  pip install scapy bcrypt python-dotenv netifaces
  ```

## Setup

1. Clone the repo and install dependencies above.
2. Create a `.env` file in the project root with admin credentials:
   ```
   ADMIN_USERNAME=youradminname
   ADMIN_HASHED_PASSWORD=<bcrypt hash>
   ```
   Generate a bcrypt hash for your password:
   ```python
   import bcrypt
   print(bcrypt.hashpw(b"your-password", bcrypt.gensalt()).decode())
   ```
3. Run as root (required for raw packet access and enabling IP forwarding):
   ```
   sudo python app.py
   ```

## Usage

On launch, you'll be prompted to log in, then presented with a menu:

```
1. Get my Interfaces Information     — select/view the working network interface
2. GET MAC for any curr work_iface   — ARP lookup for a specific IP
3. Make the current VM as a MiTM     — start ARP spoofing + traffic analysis
4. Get Active Machines on the subnet — scan and list live hosts
5. exit
```

Typical flow:
1. Select your network interface (option 1)
2. Scan the subnet to find live hosts (option 4)
3. Start a MITM session between two hosts from the scan results (option 3)
4. Inside the MITM menu, start/stop traffic analysis as needed, or stop the spoof entirely to exit cleanly

All DNS and SNI findings are logged to `traffic_analysis.log` with timestamps.

## How it works

1. **ARP spoofing** — sends forged ARP replies to both target hosts, each claiming to be the other, so traffic between them routes through this machine
2. **IP forwarding** — the kernel (`ip_forward`) and `iptables` FORWARD chain are configured to transparently pass traffic through, so the MITM is invisible to both parties
3. **Passive capture** — `sniff()` reads traffic between the two hosts and parses:
   - DNS queries directly from the DNS layer
   - TLS SNI by manually parsing the ClientHello's unencrypted extensions (the hostname is sent in plaintext before encryption begins, since the server needs it to select a certificate)
4. **Clean exit** — stopping the MITM sends corrective ARP replies to restore both hosts' ARP tables to their real values

## Known limitations

- TLS SNI extraction assumes the ClientHello fits in a single TCP segment — larger ClientHello messages (common with modern browsers) that span multiple segments currently fail to parse. Fixing this requires basic TCP stream reassembly.
- No HTTP Host header extraction for plain HTTP traffic yet.
- No end-of-session summary counts (planned).
- ARP scanning over WiFi can occasionally miss devices due to broadcast frame loss (mitigated with retry, not eliminated).

## License

For educational and authorized security testing use only. See [Authorized Use Only](#️-authorized-use-only) above.
