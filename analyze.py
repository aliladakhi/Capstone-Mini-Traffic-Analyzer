
from scapy.all import *
import logging

logging.basicConfig(
    filename="traffic_analysis.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

def extract_sni(data):
    try:
        if data[0] != 22 or data[5] != 1:
            return None

        pos = 9 + 2 + 32
        pos += 1 + data[pos]
        pos += 2 + int.from_bytes(data[pos:pos+2], 'big')
        pos += 1 + data[pos]

        end = pos + 2 + int.from_bytes(data[pos:pos+2], 'big')
        pos += 2

        while pos < end:
            ext_type = int.from_bytes(data[pos:pos+2], 'big')
            ext_len = int.from_bytes(data[pos+2:pos+4], 'big')

            if ext_type == 0:
                name_len = int.from_bytes(data[pos+7:pos+9], 'big')
                return data[pos+9:pos+9+name_len].decode('ascii')

            pos += 4 + ext_len

    except Exception as e:
        print(f"[SNI DEBUG] parse failed on {len(data)} bytes: {e}")
        return None


def monitor(pkt):

    # DNS traffic logging
    if DNS in pkt and pkt[DNS].qr == 0:
        domain = pkt[DNS].qd.qname.decode().rstrip('.')
        source = pkt[IP].src if IP in pkt else "Unknown"

        logging.info(
            f"[DNS] {source} ---> {domain}"
        )

    # TLS SNI logging
    if TCP in pkt and IP in pkt and Raw in pkt:
        sni = extract_sni(bytes(pkt[Raw]))

        if sni:
            logging.info(
                f"[SNI] {pkt[IP].src} ---> {sni}"
            )


def analyze_traffic(device1, device2, iface, work_ip_address, stop_event):

    logging.info("=" * 60)
    logging.info("Traffic Analysis Started")
    logging.info(f"Device 1: {device1.ip}")
    logging.info(f"Device 2: {device2.ip}")
    logging.info("=" * 60)

    try:
        sniff(
            filter=f"(host {device1.ip} or host {device2.ip}) and not host {work_ip_address}",
            prn=monitor,
            store=0,
            iface=iface,
            stop_filter=lambda pkt: stop_event.is_set()
        )

    except Exception as e:
        logging.error(f"Capture Error: {e}")

    finally:
        logging.info("Traffic Analysis Stopped")
