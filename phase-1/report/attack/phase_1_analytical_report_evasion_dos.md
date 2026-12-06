# Phase 1 Analytical Report — Evasion Techniques and DoS Attack Simulation

## Lab Environment Specifications

* **Execution Platform:** Isolated Docker Network (`lab-net` with subnet `172.25.0.0/24`)
* **Attacker System:** Kali Linux Container (`172.25.0.20`) equipped with `nmap`, `hping3`, and `tcpdump`
* **Target System:** Nginx Web Server Container (`172.25.0.10`) with open port `80/tcp`
* **Traffic Analysis & Monitoring Tools:** Wireshark and `docker stats`

---

## Part 1: Analysis and Implementation of Evasion Techniques

### 1. Experiment 1: Packet Fragmentation

#### 1.1 Objective
To examine how splitting TCP packet headers into smaller fragments at the IP layer attempts to bypass stateless firewalls and simple Intrusion Detection Systems (IDS), and to compare its network traffic behavior against a standard SYN scan in Wireshark.

#### 1.2 Methodology
Packet capture was initiated on the `eth0` interface, followed by two consecutive SYN scans against port `80` of the target: first a baseline standard scan, and second a fragmented scan using the `-f` flag (which splits the TCP header into 8-byte fragments):

```bash
tcpdump -i eth0 host 172.25.0.10 -w /captures/fragmentation.pcapng &
nmap -sS -p 80 172.25.0.10 > /captures/scan_normal.txt
nmap -sS -f -p 80 172.25.0.10 > /captures/scan_fragmentation.txt
```

#### 1.3 Results (Observations)
* In both scans, `nmap` accurately identified port `80/tcp` as `open`.
* In the captured traffic (`fragmentation.pcapng`), the baseline scan was transmitted as a single complete `TCP [SYN]` packet of 58 bytes (Frame #4).
* In the fragmented scan (`-f`), the probe was split into two separate IPv4 fragments labeled `Fragmented IP protocol` (Frames #12 and #13), which Wireshark subsequently reassembled into a complete `TCP [SYN]` packet in Frame #14 (`Reassembled in #14`).

#### 1.4 Technical Analysis
Inspecting the IPv4 header fields of the first fragment (Frame #12) and second fragment (Frame #13) reveals:
* Both fragments share the exact same identification value (`Identification: 0x80d9`), allowing the destination host to associate them with a single original datagram.
* In the first fragment, the **`More fragments (MF)`** flag is set to `1` (`Set`), **`Fragment Offset`** is `0`, and the payload carries the first 8 bytes of the TCP header.
* In the second fragment, **`Fragment Offset`** advances to `8` and the `MF` bit is cleared (`0`) to signal the final fragment.
* **Security Impact:** Legacy stateless firewalls or signature-based IDS engines that inspect packets individually without reassembly cannot read the full TCP header (destination port and TCP flags) from the initial 8-byte fragment and may permit the traffic. Conversely, modern stateful firewalls and IDS/IPS solutions perform IP fragment reassembly prior to inspection and often flag abnormally small (8-byte) fragments as suspicious evasion attempts.

#### 1.5 Evidence
* **Network Capture File:** `phase-1/captures/fragmentation.pcapng`
* **Scan Text Outputs:** `phase-1/scans/scan_normal.txt` and `phase-1/scans/scan_fragmentation.txt`

![Packet Fragmentation Analysis](../../screenshots/fragmentation.png)
> **Figure 1:** Comparison between the baseline SYN scan (Frame #4) and the fragmented IPv4 packets (Frames #12–#13), highlighting the `More fragments` flag and `Fragment Offset` values in Wireshark.

#### 1.6 Conclusion
Packet fragmentation alters the layer-3 structure of scan probes without changing the port-discovery outcome. While effective against rudimentary stateless packet filters, modern stateful inspection engines reliably reassemble fragmented datagrams and detect abnormal fragmentation patterns.

---

### 2. Experiment 2: Decoy IP Address

#### 2.1 Objective
To evaluate the effect of spoofing multiple source IP addresses alongside the attacker's real IP address during a port scan, and to analyze how this technique introduces noise into network logs to complicate attribution.

#### 2.2 Methodology
Using Nmap's `-D` option, three decoy IP addresses within the same subnet (`172.25.0.51`, `172.25.0.52`, `172.25.0.53`) were combined with the attacker's real IP (`ME`, representing `172.25.0.20`) to scan port `80` on the target:

```bash
tcpdump -i eth0 host 172.25.0.10 -w /captures/decoy.pcapng &
nmap -sS -D 172.25.0.51,172.25.0.52,ME,172.25.0.53 -p 80 172.25.0.10 > /captures/scan_decoy.txt
```

#### 2.3 Results (Observations)
* Port `80/tcp` was successfully reported as `open`.
* In `decoy.pcapng`, four consecutive `TCP [SYN]` packets sharing the same source port (`38672`) were sent toward `172.25.0.10` from four distinct `Source IP` addresses (Frames #4, #6, #8, and #11).
* The target responded with `[SYN, ACK]` to the real attacker IP `172.25.0.20` (Frame #9), after which the attacker immediately terminated the half-open connection with a `[RST]` packet (Frame #10).

#### 2.4 Technical Analysis
* Unlike pure IP spoofing—where the attacker never receives the target's response—the decoy technique embeds the real scanner's IP among spoofed addresses so that `SYN/ACK` replies still reach the attacker to determine port states.
* **Security Impact:** Decoy scanning does not hide the occurrence of a port scan from firewalls or IDS sensors. Instead, it floods security logs with **noise**, making it difficult for incident responders or automated blocking mechanisms to distinguish the true attacker from innocent spoofed hosts.

#### 2.5 Evidence
* **Network Capture File:** `phase-1/captures/decoy.pcapng`
* **Scan Text Output:** `phase-1/scans/scan_decoy.txt`

![Decoy IP Scan Analysis](../../screenshots/decoy.png)
> **Figure 2:** Simultaneous `TCP [SYN]` probes originating from three decoy IPs (`172.25.0.51`, `.52`, `.53`) alongside the real attacker IP (`172.25.0.20`) in Wireshark.

#### 2.6 Conclusion
Decoy scanning effectively obfuscates the true source of reconnaissance in security logs. However, in production networks, its effectiveness depends on choosing plausible decoy addresses and bypassing anti-spoofing controls such as ingress filtering (uRPF).

---

## Part 2: Controlled Simulation of Denial of Service (DoS) Attacks

### 3. Experiment 3: ICMP Flood Attack

#### 3.1 Objective
To perform a controlled layer-3 ICMP Flood simulation, measure packet transmission rates, and analyze its impact on network bandwidth and target system resources before, during, and after the attack.

#### 3.2 Methodology
Target resource utilization was monitored live via `docker stats target` while `hping3` executed a brief (approximately 6-second) ICMP flood against `172.25.0.10`:

```bash
tcpdump -i eth0 host 172.25.0.10 -w /captures/icmp_flood.pcapng &
hping3 --icmp --flood 172.25.0.10
```

#### 3.3 Results (Observations)
* **Transmission Rate & Wireshark Metrics:** According to Wireshark's `Capture File Properties`, the attack achieved an average packet rate of **`248,410.0` packets/sec (`Average pps`)** and consumed **`83 Mbps` (`83 M bits/s`)** with a constant packet size of `42` bytes.
* **Target Resource Comparison (Before, During, and After):**
  * **Before Attack:** Target network I/O (`NET I/O`) stood at `2.74kB / 1.07kB`.
  * **During & Immediately After Attack:** Network I/O surged symmetrically to **`103MB / 103MB`**. Immediately after stopping `hping3` with `Ctrl+C`, packet transmission ceased and the target returned to idle stability.

#### 3.4 Technical Analysis
* The attacker continuously transmits high-rate `ICMP Echo Request (Type 8)` packets, forcing the target operating system to process each request and generate a corresponding `ICMP Echo Reply (Type 0)`. This explains the symmetrical `1:1` surge in ingress and egress traffic (`103MB / 103MB`).
* **OS Architecture Observation:** In `docker stats`, container application CPU usage (`nginx`) remained at `0.00%` because ICMP echo replies are handled entirely within the Linux kernel network stack (Kernel Space) via software interrupts (`ksoftirqd`) without ever reaching user-space application processes. Thus, the primary impact is **bidirectional bandwidth saturation** and **kernel interrupt overhead**.

#### 3.5 Evidence
* **Network Capture File:** `phase-1/captures/icmp_flood.pcapng`

![ICMP Flood Traffic and Statistics](../../screenshots/icmp_flood.png)
> **Figure 3:** Symmetrical stream of `ICMP Echo request` and `Echo reply` packets alongside capture statistics (`248,410 pps`, `83 Mbps`) in Wireshark.

![Target Status Before ICMP Flood](../../screenshots/icmp_before.png)
> **Figure 4:** Baseline `docker stats` metrics of the target container prior to the ICMP Flood (`NET I/O: 2.74kB / 1.07kB`).

![Target Status After ICMP Flood](../../screenshots/icmp_after.png)
> **Figure 5:** Symmetrical spike in target ingress and egress network traffic caused by the ICMP Flood (`NET I/O: 103MB / 103MB`).

#### 3.6 Conclusion
An ICMP Flood is a volumetric layer-3 attack that requires no open ports and rapidly exhausts bidirectional network bandwidth, though its impact subsides immediately once the packet stream is halted.

---

### 4. Experiment 4: TCP SYN Flood Attack

#### 4.1 Objective
To execute a controlled TCP SYN Flood against open port `80`, analyze how it disrupts the TCP Three-Way Handshake, observe target traffic behavior, and compare its characteristics with an ICMP Flood.

#### 4.2 Methodology
Using `hping3` with `-S` (SYN flag), `-p 80` (open web service port), and `--rand-source` (randomized spoofed source IPs), a controlled SYN flood was executed and captured:

```bash
tcpdump -i eth0 host 172.25.0.10 -w /captures/syn_flood.pcapng &
hping3 -S -p 80 --flood --rand-source 172.25.0.10
```

#### 4.3 Results (Observations)
* **Transmission Rate & Wireshark Metrics:** Wireshark statistics recorded an average transmission rate of **`38,578.5` packets/sec (`Average pps`)** and a bandwidth utilization of **`16 Mbps` (`16 M bits/s`)** with `54`-byte packets.
* **Packet Behavior:** Continuous `TCP [SYN]` packets arrived at port `80` from randomized external source IPs (e.g., `176.251.15.145`, `218.27.42.174`) and incrementing source ports without ever completing the handshake with an `ACK`. Additionally, the target emitted `ARP` broadcasts (`Who has 172.25.0.1?`) attempting to locate a gateway to route `SYN/ACK` replies back to the spoofed external subnets.
* **Target Resource Comparison (Before and After):**
  * **Before Attack:** Target `NET I/O` was `153MB / 153MB`.
  * **After Attack:** Target `NET I/O` rose to **`188MB / 171MB`** (an increase of `35MB` received versus only `18MB` transmitted).

#### 4.4 Technical Analysis
* **Disruption of the Three-Way Handshake:** The attacker initiates the first step (`SYN`), but because source IPs are randomized (`--rand-source`), the target's `SYN/ACK` responses are sent to unreachable hosts and the attacker never sends a `RST`. Consequently, the target allocates kernel memory for each half-open connection (`SYN-RECV` state) inside its **SYN Backlog** queue.
* **Asymmetric Network I/O (`+35MB` RX vs. `+18MB` TX):** Unlike the `1:1` symmetry of the ICMP Flood, the target transmitted roughly half as much data as it received during the SYN Flood. Once the SYN backlog queue fills up or kernel rate-limiting/SYN Cookie protections engage, the target silently drops excess incoming `SYN` packets without generating `SYN/ACK` replies.

#### 4.5 Evidence
* **Network Capture File:** `phase-1/captures/syn_flood.pcapng`

![TCP SYN Flood Traffic and Statistics](../../screenshots/syn_flood.png)
> **Figure 6:** Unanswered `TCP [SYN]` flood from randomized source IPs with capture statistics (`38,578.5 pps`, `16 Mbps`) in Wireshark.

![Target Status Before SYN Flood](../../screenshots/syn_before.png)
> **Figure 7:** Target container `docker stats` baseline before launching the TCP SYN Flood (`NET I/O: 153MB / 153MB`).

![Target Status After SYN Flood](../../screenshots/syn_after.png)
> **Figure 8:** Asymmetric increase in target ingress versus egress traffic following the TCP SYN Flood (`NET I/O: 188MB / 171MB`).

#### 4.6 Conclusion
A TCP SYN Flood exploits state allocation in the TCP handshake protocol. Even at significantly lower packet rates and bandwidth (`16 Mbps` vs. `83 Mbps`) than an ICMP Flood, it can exhaust connection state tables and render a specific service (`80/tcp`) unavailable to legitimate clients.

---

## 5. Comparative Summary: ICMP Flood vs. TCP SYN Flood

| Comparison Criterion | ICMP Flood | TCP SYN Flood |
| :--- | :--- | :--- |
| **OSI / TCP-IP Layer** | Layer 3 (Network Layer — ICMP) | Layer 4 (Transport Layer — TCP) |
| **Attack Mechanism** | Floods target with `Echo Request` packets to saturate bandwidth and kernel interrupts | Floods an open port with spoofed `TCP SYN` packets to exhaust the half-open connection queue (`SYN Backlog`) |
| **Open Port Requirement** | Not required (only target IP reachability is needed) | Required (must target an active listening TCP port such as `80/tcp`) |
| **Measured Packet & Bit Rate** | `248,410.0` pps (`83 Mbps`) | `38,578.5` pps (`16 Mbps`) |
| **Target Traffic Pattern (`NET I/O`)** | Symmetrical (`+103MB` RX / `+103MB` TX) | Asymmetrical (`+35MB` RX / `+18MB` TX due to dropped packets after queue saturation) |
| **Post-Attack Persistence** | Impact stops immediately once packet transmission ends | Impact persists until half-open `SYN-RECV` entries time out in kernel memory |
| **Primary Mitigations** | ICMP rate limiting or dropping ICMP echo requests at the firewall | Enabling **SYN Cookies**, tuning `tcp_max_syn_backlog`, and deploying SYN proxies |