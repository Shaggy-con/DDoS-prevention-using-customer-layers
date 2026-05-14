# DDoS Prevention Using Custom Layers (XDP/eBPF)

Repository: https://github.com/Shaggy-con/DDoS-prevention-using-customer-layers.git

This project implements **DDoS mitigation** using **custom packet-processing layers** built on **XDP (eXpress Data Path)** and **eBPF**. The program runs at the earliest point in the Linux networking stack and decides (per packet) whether to **pass** or **drop** traffic based on TCP SYN flood behavior.

> Note: The main implementation is in `code.c` (an XDP program that tracks TCP handshakes and throttles suspicious SYN traffic).

---

## Architecture Overview (Custom Layers)

The design is intentionally modular in the README sense: each “layer” corresponds to a set of checks/actions performed inside the XDP program.

### Layer 0 — Protocol Gate (Fast Filters)
- Verifies the packet is **IPv4** (`ETH_P_IP`).
- Verifies the IP payload is **TCP** (`IPPROTO_TCP`).
- Ensures required headers are in bounds before accessing them.

**Purpose:** Avoid expensive logic for non-relevant traffic.

---

### Layer 1 — Static Blacklist Gate (Immediate Drop)
- Maintains a `blacklist` map keyed by **source IP**.
- If the source IP is already marked as blocked, the packet is immediately **dropped**.
- Updates `packet_counters` for dropped packets.

**Purpose:** Fast path for sources that are already confirmed suspicious.

---

### Layer 2 — TCP SYN Handshake Tracking (Per-Source & Window)
The program treats SYN packets without ACK as the beginning of a TCP handshake and tracks them.

Key components:
- `ip_stats_map`: per source IP counters (`syn_count`, `ack_count`).
- `syn_stats`: rate tracking in a **time window** (`WINDOW_NS`).

Logic:
- For packets with `SYN=1` and `ACK=0`:
  - Increment per-IP SYN counters.
  - Apply a sliding time-window mechanism:
    - If the window expired, reset `syn_count` and start a new window.
    - Otherwise, increase the count within the same window.

**Purpose:** Detect SYN-flood rates and avoid being fooled by short bursts.

---

### Layer 3 — Adaptive Rate Limiting (Dynamic Threshold)
Rate limit is not fixed; it adapts using a “queue pressure” signal.

Inputs:
- `queue_size_map`: current size/pressure of the SYN tracking queue.

Computation:
- Start with `dynamic_limit = LIMIT`.
- If queue size is high, reduce the allowed SYN rate:
  - `> 750` ⇒ lower limit
  - `> 500` ⇒ moderate limit
  - else ⇒ higher tolerance

Decision:
- If `syn_count > dynamic_limit`, drop the packet and increment drop counters.

**Purpose:** More aggressive mitigation when the system is under SYN load.

---

### Layer 4 — Behavioral Verification (SYN/ACK Ratio -> Blacklist)
To reduce false positives, the program checks handshake legitimacy.

Condition used:
- If `syn_count` is high and the ratio of ACKs is much lower than SYNs:
  - `stats->syn_count > 50 && stats->ack_count * 5 < stats->syn_count`
- Then the source IP is inserted into `blacklist`.

**Purpose:** Real clients complete handshakes (ACKs), while SYN floods often do not.

---

### Layer 5 — SYN “Queue” Management (State Tracking with LRU Hash)
The program stores in-flight SYNs in `syn_queue`:
- Key: `(src_ip, src_port, dst_port)` via `struct syn_key`.
- Value: timestamp via `struct syn_entry`.
- Map type: `BPF_MAP_TYPE_LRU_HASH`.

Actions:
1. **Cleanup stale entries**
   - Uses `SYN_TIMEOUT_NS` (default: 60 seconds) to delete entries that are too old.
2. **Queue full check**
   - Uses `MAX_QUEUE_SIZE` and `queue_size_map`.
   - If full, drops packets.
3. **Insert/update entry**
   - If old entry expired, delete it and treat the new one as fresh.
   - Updates queue size accordingly.

**Purpose:** Track outstanding SYN attempts and avoid unbounded memory growth.

---

### Layer 6 — ACK Handling (Confirm Handshakes & Release State)
For packets with `SYN=0` and `ACK=1`:
- Cleanup stale `syn_queue` entries similarly.
- Look up the matching SYN state using reverse tuple mapping.
- If a matching SYN entry is found and is stale, drop.
- Otherwise:
  - Increment `ip_stats_map` ACK counter for the client IP.
  - Increment `handshake_stats`.
  - Delete the SYN entry from `syn_queue`.
  - Update queue size.
  - Pass the packet.

**Purpose:** When handshakes complete, remove state and mark the client as more legitimate.

---

## Counters & Observability
- `packet_counters` (per-CPU array): counts PASS vs DROP packets.
- `handshake_stats` (array): counts SYN received vs ACK received (two keys: 0 and 1).

These are useful for evaluating effectiveness.

---

## What to Include / How to Extend
If you want to strengthen the project:
- Add thresholds per port/service (dst_port dependent)
- Add support for IPv6 (`ETH_P_IPV6`, `struct ipv6hdr`)
- Add per-prefix rate limiting (CIDR aggregation)
- Improve queue cleanup strategy (avoid heuristic port loops and use tighter keying)

---

## Setup & Running (Suggested)
Add the actual commands you used for your environment here, for example:
- Compile the eBPF/XDP object
- Load the program with `ip link set dev <iface> xdp obj <prog.o> sec xdp`.
- Generate test traffic with `hping3`, `tcpreplay`, or `iperf`.

---

## License
This project uses GPL-licensed eBPF program (`SEC("license") = "GPL"`).

