#!/usr/bin/env python3
import sys
import os
from collections import Counter
from scapy.all import PcapReader, IP, TCP, UDP, ICMP, ARP


def analyze_pcap(file_path):
    if not os.path.isfile(file_path):
        print(f"[!] Error: File '{file_path}' not found.")
        sys.exit(1)

    flow_counter = Counter()
    protocol_counter = Counter()
    total_packets = 0

    print(f"[*] Analyzing capture file: {file_path} ...\n")

    # استفاده از PcapReader برای خواندن جریانی فایل بدون پر شدن RAM در فایل‌های حجیم DoS
    with PcapReader(file_path) as pcap_reader:
        for pkt in pcap_reader:
            total_packets += 1
            src_ip = "N/A"
            dst_ip = "N/A"
            protocol = "OTHER"
            port_info = "N/A"

            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst

                if pkt.haslayer(TCP):
                    protocol = "TCP"
                    port_info = f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
                elif pkt.haslayer(UDP):
                    protocol = "UDP"
                    port_info = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
                elif pkt.haslayer(ICMP):
                    protocol = "ICMP"
                    port_info = "N/A"
                else:
                    # برای قطعات دوم به بعد در آزمایش Fragmentation که هدر TCP ندارند
                    protocol = f"IP-Proto({pkt[IP].proto})"
                    port_info = "Fragment/N/A"

            elif pkt.haslayer(ARP):
                src_ip = pkt[ARP].psrc
                dst_ip = pkt[ARP].pdst
                protocol = "ARP"
                port_info = "N/A"

            protocol_counter[protocol] += 1
            flow_counter[(src_ip, dst_ip, protocol, port_info)] += 1

    # چاپ خلاصه آماری پروتکل‌ها
    print("=" * 82)
    print(f"Total Packet Count: {total_packets}")
    proto_summary = ", ".join([f"{proto}: {count}" for proto, count in protocol_counter.most_common()])
    print(f"Protocol Breakdown: {proto_summary}")
    print("=" * 82)

    # چاپ جدول ۵ فیلد اصلی خواسته‌شده در پروژه
    header = f"{'Source IP':<18} {'Destination IP':<18} {'Protocol':<12} {'Port (Src->Dst)':<18} {'Packet Count':<12}"
    print(header)
    print("-" * 82)

    # نمایش تا ۲۵ جریان پرتکرار (برای جلوگیری از شلوغی ترمینال در فایل‌های SYN Flood)
    for (src, dst, proto, ports), count in flow_counter.most_common(25):
        print(f"{src:<18} {dst:<18} {proto:<12} {ports:<18} {count:<12}")

    if len(flow_counter) > 25:
        print(f"\n... and {len(flow_counter) - 25} more unique flows omitted.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 pcap_analyzer.py <path_to_pcap_file>")
        sys.exit(1)

    analyze_pcap(sys.argv[1])
