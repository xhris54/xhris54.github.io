# Networking Fundamentals for Scanning: TCP, UDP, and How Nmap Works

> Series: SVM and Cybersecurity Notes, Part 1
> Status: Draft

---

## 1. Introduction

Before you can understand how a port scanner works, you need to understand what a network packet is, how it moves between two machines, and what the responses mean. Nmap does not magically know which ports are open. It sends crafted packets, observes what comes back (or what does not come back), and infers the state of the target from those responses.

This post covers:

1. How data is layered and encapsulated
2. IP addressing, ports, and sockets
3. TCP: header, handshake, state machine
4. UDP: header and connectionless behavior
5. ICMP: the error and control messages that matter for scanning
6. How Nmap uses all of the above

---

## 2. The Layered Model

Networking is split into layers. Each layer adds its own header to the data it receives from the layer above.

### 2.1 OSI vs TCP/IP

| OSI Layer | TCP/IP Layer | Examples | PDU |
|---|---|---|---|
| 7 Application | Application | HTTP, DNS, SSH | Data |
| 6 Presentation | Application | TLS, encoding | Data |
| 5 Session | Application | Session handling | Data |
| 4 Transport | Transport | TCP, UDP | Segment / Datagram |
| 3 Network | Internet | IPv4, IPv6, ICMP | Packet |
| 2 Data Link | Link | Ethernet, ARP | Frame |
| 1 Physical | Link | Cables, Wi-Fi signals | Bits |

For scanning, the important layers are 2, 3, and 4, with ICMP sitting alongside IP at layer 3.

### 2.2 Encapsulation

When an application sends data, each layer wraps it:

```
+-----------------------------------------------------------+
| Ethernet header | IP header | TCP header | Application data |  Ethernet trailer |
+-----------------------------------------------------------+
     (Layer 2)       (Layer 3)   (Layer 4)     (Layer 7)
```

On the receiving side, the process is reversed (decapsulation). Each layer reads its own header, strips it, and passes the payload up.

---

## 3. Layer 2: Ethernet and MAC Addresses

On a local network, devices communicate using MAC addresses (48-bit hardware addresses).

An Ethernet frame looks roughly like this:

```
| Dest MAC (6) | Src MAC (6) | EtherType (2) | Payload (46-1500) | FCS (4) |
```

- **EtherType** tells the receiver what is inside. `0x0800` is IPv4, `0x0806` is ARP, `0x86DD` is IPv6.
- **ARP** maps an IP address to a MAC address on the local segment. Nmap uses ARP for host discovery on local networks because it is hard to block.

---

## 4. Layer 3: IP

### 4.1 IPv4 Header (20 bytes minimum)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Fields that matter for scanning:

- **TTL (Time to Live):** Decremented by every router. When it hits 0, the router drops the packet and sends an ICMP Time Exceeded message back. Traceroute and Nmap's `--traceroute` rely on this. Default initial TTL differs by OS (commonly 64 for Linux, 128 for Windows, 255 for some network devices), which is useful for OS fingerprinting.
- **Protocol:** Identifies the next layer. `6` is TCP, `17` is UDP, `1` is ICMP.
- **Identification / Flags (DF bit):** Used in fragmentation and fingerprinting.
- **Source / Destination Address:** The endpoints at layer 3.

### 4.2 IP Addressing and Routing

- The host decides whether the destination is on the local subnet (using the subnet mask) or remote.
- If local, it resolves the destination's MAC with ARP.
- If remote, it sends the frame to the default gateway's MAC address, and the router forwards the packet hop by hop.

This is why a scan of a remote host is affected by routers, firewalls, and TTL, while a scan of a local host can use ARP.

---

## 5. Ports and Sockets

IP gets packets to a machine. Ports decide which process on that machine receives them.

- Ports are 16-bit numbers, from 0 to 65535.
- Well-known ports: 0 to 1023 (for example, 22 SSH, 53 DNS, 80 HTTP, 443 HTTPS).
- Registered ports: 1024 to 49151.
- Dynamic/ephemeral ports: 49152 to 65535. Clients usually use these as their source port.

A **socket** is the combination of an IP address and a port, and a **connection** is uniquely identified by a 4-tuple:

```
(Source IP, Source Port, Destination IP, Destination Port)
```

A server listening on port 80 has a socket bound to `(server_ip, 80)` in the LISTEN state. When a client connects, the kernel creates a new connection socket identified by the full 4-tuple.

---

## 6. TCP (Transmission Control Protocol)

TCP is connection-oriented and reliable. It provides ordered delivery, retransmission of lost data, flow control, and congestion control.

### 6.1 TCP Header (20 bytes minimum)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------------------------------+-------------------------------+
|          Source Port          |       Destination Port        |
+-------------------------------+-------------------------------+
|                        Sequence Number                        |
+---------------------------------------------------------------+
|                    Acknowledgment Number                      |
+-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
| Offset|Reserv |C|E|U|A|P|R|S|F|            Window             |
|       |       |W|C|R|C|S|S|Y|I|                               |
+-------+-------+-+-+-+-+-+-+-+-+-------------------------------+
|           Checksum            |         Urgent Pointer        |
+-------------------------------+-------------------------------+
|                    Options (variable, optional)               |
+---------------------------------------------------------------+
```

Key fields:

- **Source / Destination Port:** Identifies the endpoints at this layer.
- **Sequence Number (SEQ):** Byte offset of the first byte of data in this segment. The initial value (ISN) is chosen randomly.
- **Acknowledgment Number (ACK):** The next sequence number the sender expects to receive.
- **Data Offset:** Length of the TCP header in 32-bit words.
- **Flags:**
  - `SYN`: Synchronize sequence numbers, used to open a connection.
  - `ACK`: The Acknowledgment field is valid.
  - `FIN`: Sender has finished sending.
  - `RST`: Reset the connection. Sent when a packet arrives for a connection or port that does not exist or is not expecting it.
  - `PSH`: Push buffered data to the application immediately.
  - `URG`: Urgent pointer is valid (rarely used).
  - `ECE` / `CWR`: Explicit Congestion Notification.
- **Window:** How many bytes the receiver can accept before it must be acknowledged (flow control).
- **Options:** MSS, Window Scale, SACK Permitted, Timestamps, and others. The order and values of these options are used by Nmap for OS fingerprinting.

### 6.2 The Three-Way Handshake

Connection setup:

```
Client                                   Server (listening on :80)
  |                                            |
  |  SYN   SEQ=x                               |
  |------------------------------------------->|
  |                                            |   Allocate resources,
  |                                            |   create half-open entry
  |  SYN-ACK  SEQ=y, ACK=x+1                   |
  |<-------------------------------------------|
  |                                            |
  |  ACK  SEQ=x+1, ACK=y+1                     |
  |------------------------------------------->|
  |                                            |
  |        Connection ESTABLISHED              |
```

Important points:

- Each SYN consumes one sequence number, which is why the ACK is `x+1`.
- The server allocates state after receiving the SYN (the backlog queue). A flood of half-open connections is the basis of a SYN flood attack.
- A SYN to a **closed** port gets an immediate **RST** instead of a SYN-ACK. This difference is what SYN scanning exploits.

### 6.3 Data Transfer

- Each data segment carries a SEQ number. The receiver sends ACKs.
- If an ACK does not arrive within the retransmission timeout (RTO), the sender retransmits.
- The RTO is calculated from measured round-trip time (RTT) using smoothed estimates. Nmap implements its own version of this logic for scanning.
- The receiver advertises its window size. The sender must not have more unacknowledged data in flight than that window.

### 6.4 Connection Teardown

A normal close uses FIN in each direction:

```
Client                                   Server
  |  FIN  SEQ=u                            |
  |--------------------------------------->|
  |  ACK  ACK=u+1                          |
  |<---------------------------------------|
  |  FIN  SEQ=v                            |
  |<---------------------------------------|
  |  ACK  ACK=v+1                          |
  |--------------------------------------->|
  |        TIME_WAIT (client side)         |
```

Abrupt termination uses RST.

### 6.5 TCP State Machine

Each side of a connection moves through these states:

| State | Meaning |
|---|---|
| CLOSED | No connection |
| LISTEN | Server waiting for SYN |
| SYN_SENT | Client sent SYN, waiting for SYN-ACK |
| SYN_RECEIVED | Server got SYN, sent SYN-ACK, waiting for ACK |
| ESTABLISHED | Data can flow |
| FIN_WAIT_1 / FIN_WAIT_2 | Active close in progress |
| CLOSE_WAIT | Passive close, waiting for application to close |
| LAST_ACK | Waiting for final ACK after our FIN |
| TIME_WAIT | Waiting 2×MSL so late segments are not misinterpreted |

You can see these states on a Linux system with:

```bash
ss -tan
```

---

## 7. UDP (User Datagram Protocol)

UDP is connectionless and unreliable at the transport layer. It adds ports and a checksum to IP, and nothing else.

### 7.1 UDP Header (8 bytes)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------------------------------+-------------------------------+
|          Source Port          |       Destination Port        |
+-------------------------------+-------------------------------+
|            Length             |           Checksum            |
+-------------------------------+-------------------------------+
|                         Data (variable)                       |
+---------------------------------------------------------------+
```

### 7.2 Behavior

- No handshake. The first packet can carry data.
- No acknowledgments, no retransmission, no ordering, no flow control.
- Common uses: DNS queries, DHCP, SNMP, NTP, TFTP, VoIP and streaming.

### 7.3 What Happens When You Send UDP to a Closed Port

If the destination host receives a UDP datagram for a port with no listener, the kernel normally sends back an **ICMP Destination Unreachable, Code 3 (Port Unreachable)**. If nothing comes back, the port may be open (a service that does not reply to that payload) or the packet was filtered. This ambiguity is why UDP scanning is slow and produces `open|filtered` results.

---

## 8. ICMP (Internet Control Message Protocol)

ICMP is the control and error-reporting protocol for IP. It is not a transport protocol, and it has no ports.

Messages that matter for scanning:

| Type | Code | Meaning | Scanning relevance |
|---|---|---|---|
| 0 | 0 | Echo Reply | Host is up (answer to ping) |
| 8 | 0 | Echo Request | Used by ping and host discovery |
| 3 | 1 | Host Unreachable | Host or path problem |
| 3 | 3 | Port Unreachable | Closed UDP port |
| 3 | 9, 10, 13 | Administratively prohibited | Filtering by a firewall |
| 11 | 0 | Time Exceeded in transit | TTL reached 0, used by traceroute |

Filtering devices often silently drop packets or return these ICMP admin-prohibited messages. Telling those two cases apart is part of how Nmap decides between `filtered` and `closed`.

---

## 9. Putting It Together: Sending and Receiving a Packet

Here is a single TCP request end to end, for example `curl http://example.com`:

1. The application asks the OS to open a TCP connection to `example.com:80`.
2. DNS resolves the name to an IP address.
3. The OS chooses an ephemeral source port and an initial sequence number.
4. TCP builds a SYN segment and hands it to IP.
5. IP builds an IPv4 header (TTL, protocol=6, source and destination IP) and checks the routing table.
6. If the destination is remote, ARP is used to find the gateway's MAC (cached after the first time).
7. Ethernet wraps the packet in a frame and the NIC transmits the bits.
8. Each router decrements TTL, re-frames for the next hop, and forwards.
9. The server's NIC receives the frame. The kernel checks the Ethernet FCS, then the IP header and checksum, then the TCP checksum.
10. The kernel looks up the destination port. If a process is listening, it responds with SYN-ACK. If not, it responds with RST.
11. Handshake completes, data is exchanged with ACKs, and the connection is closed with FIN or RST.

Each step above is something a scanner can observe or manipulate.

---

## 10. How Nmap Works

Nmap is a host discovery and port scanning tool. Its job is to answer three questions for each target:

1. Is the host up?
2. Which ports are open, and in what state?
3. What service, version, and operating system is running?

Each question is answered by sending specific packets and interpreting the responses.

### 10.1 Architecture at a High Level

- **Target specification:** Parses IPs, CIDR ranges, hostnames, and lists.
- **Host discovery:** Determines which targets are alive.
- **Port scanning engine:** Crafts and sends probes, tracks outstanding probes, matches responses to probes.
- **Timing engine:** Controls rate, parallelism, retransmission, and RTT estimation.
- **Detection modules:** Service/version detection, OS detection.
- **NSE (Nmap Scripting Engine):** Lua scripts for custom probes and checks.

Nmap sends raw packets for most scan types, which means it builds the IP and TCP headers itself rather than asking the OS to do it through the normal socket API. That is why it typically needs root or administrator privileges. For receiving, it uses libpcap (or Npcap on Windows) to capture packets that come back.

### 10.2 Host Discovery

By default, when run with root privileges, Nmap uses a combination of probes:

| Option | Probe | Purpose |
|---|---|---|
| `-PE` | ICMP Echo Request | Standard ping |
| `-PP` | ICMP Timestamp Request | Alternative when echo is blocked |
| `-PM` | ICMP Address Mask Request | Alternative ICMP probe |
| `-PS<port>` | TCP SYN | Default port 80 and 443 |
| `-PA<port>` | TCP ACK | Gets RST from live hosts, even behind some filters |
| `-PU<port>` | UDP | Default port 40125 |
| `-PR` | ARP | Local network only, very reliable |
| `-sn` | Disables port scan | Host discovery only |
| `-Pn` | Disables host discovery | Treats every target as up |

A live host may answer a TCP ACK with an RST, which is a useful signal even without a SYN-ACK.

### 10.3 Port States

Nmap reports six states:

| State | Meaning |
|---|---|
| open | A service accepted the connection or sent an application-level response |
| closed | Port is reachable but no service is listening |
| filtered | Nmap cannot determine the state because packets are being dropped or blocked |
| unfiltered | Reachable, but Nmap cannot tell open or closed (ACK scan only) |
| open\|filtered | Could be open or filtered (no response, typical for UDP) |
| closed\|filtered | Could be closed or filtered (IP ID scan only) |

### 10.4 TCP SYN Scan (`-sS`)

This is the default scan when run as root. It is also called "half-open" scanning because the full TCP handshake is never completed.

Process for port 80 on a target:

```
Nmap                                  Target
  |  SYN  (dst port 80)                  |
  |------------------------------------->|
  |                                      |
```

Possible responses and how Nmap interprets them:

| Response received | Port state |
|---|---|
| SYN-ACK | open. Nmap then sends RST to tear down the half-open connection. |
| RST | closed |
| No response after retransmissions | filtered (packets are being dropped) |
| ICMP Destination Unreachable, types 3 code 1, 2, 3, 9, 10, or 13 | filtered (blocked by a firewall or router) |

Why it is stealthy-ish: the target's application never sees a completed connection, so older logging that only records established connections may miss it. Modern IDS and firewalls detect it easily, though.

### 10.5 TCP Connect Scan (`-sT`)

Used when Nmap does not have raw socket privileges, such as a non-root user on Linux.

- Nmap calls the OS `connect()` system call.
- The OS performs the full three-way handshake.
- If `connect()` succeeds, the port is open. If it returns `ECONNREFUSED`, the port is closed.
- It is more visible: the application logs the connection, and the OS creates full socket state.

### 10.6 UDP Scan (`-sU`)

UDP scanning is slower because there is no handshake and no positive "open" signal in most cases.

- Nmap sends a UDP datagram to each port. For well-known services it often sends protocol-specific payloads (for example, a DNS query to port 53) because many services only respond to valid requests.
- **UDP response** → open.
- **ICMP Port Unreachable (type 3, code 3)** → closed.
- **Other ICMP unreachable codes** → filtered.
- **No response** → `open|filtered`. Nmap retransmits a few times and uses ICMP rate limiting behavior to estimate.

Because many systems rate-limit ICMP error messages, Nmap's timing logic matters a lot for UDP.

### 10.7 TCP NULL, FIN, and Xmas Scans (`-sN`, `-sF`, `-sX`)

These send TCP segments with unusual flag combinations and no SYN:

- NULL: no flags set
- FIN: only FIN set
- Xmas: FIN, PSH, and URG set

RFC 793 says a closed port should respond to these with RST, and an open port should drop them silently. So:

- RST received → closed
- No response → open or filtered

These scans are not reliable on Windows, which sends RST for all of them regardless of port state, and they are less useful against modern stacks.

### 10.8 TCP ACK Scan (`-sA`)

Used for firewall rule mapping, not for finding open ports.

- Nmap sends an ACK segment with no prior connection.
- A stateless firewall lets it through, and the target responds with RST. This means the port is **unfiltered**.
- No response or ICMP unreachable means the port is **filtered**.

It does not tell open from closed.

### 10.9 Window Scan (`-sW`) and Maimon Scan (`-sM`)

Variants of the ACK scan that inspect the TCP Window field of the RST response (for Window), or use FIN/ACK (for Maimon). Results depend on how the target OS builds its RST responses, so they are inconsistent across operating systems.

### 10.10 Timing, Parallelism, and Reliability

Nmap must scan thousands of ports quickly without overloading the network or the target. It does this with:

- **Asynchronous sending:** Many probes are in flight at once. Nmap does not wait for each response before sending the next.
- **RTT estimation:** Nmap measures round-trip times and sets per-host timeouts from them.
- **Congestion control:** Similar in spirit to TCP. Nmap uses a congestion window (`cwnd`) and slows down on packet loss.
- **Retransmission:** Unanswered probes are resent, controlled by `--max-retries`.
- **Timing templates:** `-T0` (paranoid) through `-T5` (insane) set defaults for all of the above.
- **Rate control:** `--min-rate`, `--max-rate`, `--scan-delay`.

Important detail: the timing and retransmission logic is what turns raw packets into reliable port states. A single lost packet can change `open` into `filtered`, so Nmap retries before concluding anything.

### 10.11 Service and Version Detection (`-sV`)

After a port is found open, Nmap tries to identify the service:

1. It first looks up the port number in `nmap-services` as a guess (for example, 22 is usually SSH).
2. It sends probes from `nmap-service-probes`. Some probes just connect and read the banner (many servers send a greeting immediately). Others send protocol-specific requests such as `HTTP GET /` or `SSH` version exchange.
3. Responses are matched against regular-expression signatures that extract product name, version, and extra info.

Example: a banner matching `OpenSSH_8.9p1` gives the product and version.

### 10.12 OS Detection (`-O`)

Nmap sends a series of specially crafted TCP, UDP, and ICMP probes and records properties of the responses. These are called fingerprints. Examples:

- Initial TTL of the response
- TCP window size in SYN-ACK
- Order and values of TCP options (MSS, Window Scale, SACK, Timestamps, NOP)
- Whether the DF bit is set
- ISN behavior (how predictable initial sequence numbers are)
- How the target responds to malformed flags or invalid options
- ICMP error response behavior

These are compared against a database (`nmap-os-db`) of known fingerprints. This is why OS detection is a guess based on evidence, and why it can be wrong, especially behind NAT, proxies, or security appliances that rewrite packets.

### 10.13 NSE (Nmap Scripting Engine)

NSE runs Lua scripts that can send any packet or make any protocol request. Scripts are grouped into categories such as `auth`, `brute`, `discovery`, `vuln`, `safe`, and `intrusive`.

```bash
nmap -sC target          # run default scripts
nmap --script vuln target
```

Scripts are powerful and sometimes intrusive. Use `safe` and read what a script does before running it.

---

## 11. Walkthrough: A SYN Scan of One Port

Command:

```bash
sudo nmap -sS -p 80 -n -Pn 192.0.2.10
```

What happens:

1. `sudo` gives Nmap raw socket access.
2. `-p 80` limits the scan to one port.
3. `-n` skips DNS resolution.
4. `-Pn` skips host discovery and assumes the host is up.
5. Nmap picks a random source port and ISN, builds a TCP SYN with the window, MSS, and options it uses, and sends it.
6. It captures responses with libpcap, matches the destination port and source port to its outstanding probe, and checks the flags.
7. If it gets SYN-ACK, it marks port 80 as open and sends RST.
8. The final output lists `80/tcp open http` (service name from `nmap-services`).

You can verify this yourself with Wireshark or tcpdump in another terminal:

```bash
sudo tcpdump -i any -nn 'tcp port 80'
```

---

## 12. Practice: Verify Everything With a Capture

The best way to learn Nmap is to watch it in a capture.

1. Start a local web server:
   ```bash
   python3 -m http.server 8000
   ```
2. In another terminal, start a capture:
   ```bash
   sudo tcpdump -i lo -nn 'tcp port 8000'
   ```
3. Run a scan of the closed port and the open port, and compare the packets:
   ```bash
   sudo nmap -sS -p 8000,8001 -n -Pn 127.0.0.1
   ```
4. Look for:
   - SYN to 8000 → SYN-ACK back → RST from Nmap
   - SYN to 8001 → RST back

Repeat with `-sT` and `-sU` and observe the difference in packets.

---

## 13. Key Takeaways

- Every scan is a conversation with the target's network stack. Nmap crafts a packet, then infers the state from the reply, or from the absence of one.
- TCP SYN scans rely on the difference between SYN-ACK (listening) and RST (not listening).
- UDP scans rely on ICMP Port Unreachable, which many hosts rate-limit, so results are often `open|filtered`.
- Filtered results mean "no answer I can trust," usually from a firewall that drops packets.
- Service detection reads banners and sends protocol probes. OS detection compares TCP/IP stack behavior to a fingerprint database.

---

## 14. Legal Note

Only scan systems you own or have explicit written permission to test. Unauthorized scanning can be illegal and can trigger incident response.

---

## 15. Next in This Series

- Part 2: Packet capture and analysis with Wireshark and tcpdump
- Part 3: Nmap in depth: options, timing, NSE scripts, and output formats
- Part 4: Building a simple SYN scanner in Python with raw sockets to see the mechanics
- Part 5: Firewalls, IDS evasion basics, and how filtered results are produced