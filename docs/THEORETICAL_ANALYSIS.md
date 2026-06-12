# Spoofing Toolkit - Complete Theoretical Analysis

## Overview

Network spoofing attacks involve impersonating legitimate network entities to intercept, redirect, or manipulate traffic. These attacks exploit fundamental weaknesses in core networking protocols that were designed for trusted environments without authentication mechanisms.

Spoofing attacks are classified as **Man-in-the-Middle (MitM)** attacks — the attacker positions themselves between communicating parties, enabling eavesdropping, data modification, and session hijacking.

---

## 1. ARP Spoofing (ARP Poisoning)

### Protocol Background

ARP (Address Resolution Protocol) resolves IP addresses to MAC addresses on local networks. It operates at Layer 2 (Data Link) and is defined in RFC 826 (1982).

**Normal ARP Operation:**
```
Host A wants to communicate with 192.168.1.1 (Gateway)

1. Host A broadcasts: "Who has 192.168.1.1? Tell 192.168.1.10"
   [ARP Request → FF:FF:FF:FF:FF:FF]

2. Gateway responds: "192.168.1.1 is at AA:BB:CC:DD:EE:FF"
   [ARP Reply → Host A only]

3. Host A caches: 192.168.1.1 = AA:BB:CC:DD:EE:FF
4. Host A sends frames to AA:BB:CC:DD:EE:FF (gateway MAC)
```

**ARP Cache:**
- Every device maintains an ARP cache (IP → MAC mappings)
- Cache entries expire after 20-120 seconds (OS dependent)
- Entries updated whenever ARP reply received (even unsolicited)

### The Vulnerability

ARP has **no authentication mechanism**:
- Any device can send ARP replies at any time
- Devices accept replies without verifying if they sent a request
- Gratuitous ARP (unsolicited reply) is a standard feature
- Cache entries are overwritten without verification

### Attack Mechanism

```
Normal:                          After ARP Poisoning:
                                 
Victim → Gateway                 Victim → Attacker → Gateway
[correct MAC]                    [attacker MAC]  [gateway MAC]


Attack Process:
1. Attacker sends ARP reply to Victim:
   "192.168.1.1 (gateway) is at EE:FF:00:11:22:33 (attacker MAC)"

2. Attacker sends ARP reply to Gateway:
   "192.168.1.100 (victim) is at EE:FF:00:11:22:33 (attacker MAC)"

3. Both cache poisoned → traffic flows through attacker

4. Attacker forwards packets (MitM) or drops them (DoS)
```

### Packet Structure

```
ARP Packet (28 bytes):
┌─────────────────────────────────┐
│ Hardware Type (2B): 0x0001 Eth  │
│ Protocol Type (2B): 0x0800 IPv4 │
│ HW Addr Length (1B): 6          │
│ Proto Addr Length (1B): 4       │
│ Operation (2B): 1=Req, 2=Reply  │
│ Sender HW Address (6B): MAC     │
│ Sender Protocol Address (4B):IP │
│ Target HW Address (6B): MAC     │
│ Target Protocol Address (4B):IP │
└─────────────────────────────────┘
```

### Attack Variants

**1. Classic MitM:**
- Poison both victim and gateway
- Enable IP forwarding to pass traffic
- Intercept and potentially modify data

**2. One-way Poison:**
- Poison only victim → gateway traffic
- Capture outbound traffic only

**3. DoS via ARP:**
- Send ARP replies mapping victim IP to non-existent MAC
- Victim traffic goes to dead MAC → no connectivity

**4. ARP Flood:**
- Flood switch with fake ARP entries
- Exhaust switch CAM table
- Switch falls back to hub mode → all traffic broadcast

**5. Gratuitous ARP (Announcement):**
- Sent when device comes online or changes IP
- Can be abused to preemptively poison caches

### IP Forwarding (Essential for MitM)

```bash
# Linux — enable IP forwarding
echo 1 > /proc/sys/net/ipv4/ip_forward
sysctl -w net.ipv4.ip_forward=1

# Without forwarding → DoS attack
# With forwarding → MitM attack
```

### Detection Methods

- **Static ARP entries**: Manually configure critical mappings
- **ARP Inspection**: Switch-level DAI (Dynamic ARP Inspection)
- **XArp, arpwatch**: Monitor ARP table changes
- **IDS signatures**: Detect duplicate ARP replies

### Evasion Techniques

- Match legitimate ARP timing
- Mimic real device MAC prefix (use target vendor OUI)
- Continuous poisoning (every 2-5 seconds to override cache)
- Match packet rate to normal network traffic

---

## 2. DNS Spoofing (DNS Cache Poisoning)

### Protocol Background

DNS (Domain Name System) translates domain names to IP addresses. It operates at Layer 7 (Application) primarily over UDP port 53 (RFC 1035, 1987).

**Normal DNS Operation:**
```
Client queries: "What is the IP of google.com?"

1. Client → Local DNS Resolver (ISP/Corporate)
   Query: google.com A record? (Port 53 UDP)

2. Local Resolver → Root Nameservers
   (if not cached)

3. Root → .com TLD servers

4. TLD → google.com authoritative servers

5. Authoritative → Local Resolver: "google.com = 142.250.80.46"

6. Local Resolver → Client: "google.com = 142.250.80.46"
   (Cached for TTL duration)
```

### Transaction ID Vulnerability

**Original DNS Security Flaw:**
```
DNS Query:
  Transaction ID: 0x1234 (16-bit, predictable in old implementations)
  Query: google.com A?

DNS Response:
  Transaction ID: 0x1234 (must match query)
  Answer: google.com = 142.250.80.46
```

**Attack:** If attacker can predict/guess Transaction ID, they can inject a forged response before the legitimate one arrives.

### Local Network DNS Spoofing (MitM)

After ARP poisoning, the attacker intercepts all DNS queries:

```
Victim → (thinks) → DNS Server
         (actually) → Attacker

Attacker intercepts DNS query, responds with fake IP:
Query:  "google.com A?"
Fake:   "google.com = 10.0.0.100 (attacker's machine)"
```

This is the most reliable DNS spoofing method on local networks.

### DNS Spoofing Components

**1. ARP Poison Phase:**
- Poison victim → gateway
- All victim traffic (including DNS) flows through attacker

**2. DNS Intercept Phase:**
- Monitor for DNS queries (UDP port 53)
- Extract query domain and transaction ID

**3. DNS Response Injection:**
```
Forge DNS response:
- Match Transaction ID from query
- Set QR=1 (Response), AA=1 (Authoritative)
- Inject fake A record with attacker-controlled IP
- Set low TTL (prevents re-querying)
```

### DNS Response Packet Structure

```
DNS Message Format:
┌──────────────────────────────────────┐
│ Transaction ID (2B): must match query │
│ Flags (2B):                           │
│   QR=1 (response)                     │
│   Opcode=0 (standard query)           │
│   AA=1 (authoritative)                │
│   TC=0 (not truncated)                │
│   RD=1 (recursion desired)            │
│   RA=1 (recursion available)          │
│   RCODE=0 (no error)                  │
│ Questions (2B): 1                     │
│ Answer RRs (2B): 1                    │
│ Authority RRs (2B): 0                 │
│ Additional RRs (2B): 0                │
│ Question Section:                     │
│   QNAME: google.com                   │
│   QTYPE: A (1)                        │
│   QCLASS: IN (1)                      │
│ Answer Section:                       │
│   NAME: google.com                    │
│   TYPE: A (1)                         │
│   CLASS: IN (1)                       │
│   TTL: 60                             │
│   RDLENGTH: 4                         │
│   RDATA: 10.0.0.100 (fake IP)        │
└──────────────────────────────────────┘
```

### Attack Variants

**1. Selective Spoofing:**
- Only spoof specific domains (banking, etc.)
- Forward all other DNS queries normally
- Targeted and stealthy

**2. Full DNS Hijacking:**
- Respond to all DNS queries with attacker-controlled server
- Attacker runs full DNS server

**3. NXDOMAIN Injection:**
- Respond to real domains with NXDOMAIN
- DoS effect — "that website doesn't exist"

**4. DNS Rebinding:**
- First response: legitimate IP (bypass same-origin policy)
- After TTL expires: rebind to internal IP
- Browser thinks it's still the same origin
- Access internal network resources

**5. Homograph Attack:**
- Register lookalike domains (goog1e.com vs google.com)
- Spoof DNS to redirect to homograph domain

### Kaminsky Attack (2008)

Major DNS vulnerability discovered by Dan Kaminsky:

```
1. Query random nonexistent subdomain of target:
   "aaaaaa1234.google.com?"

2. Race to inject forged response for google.com nameserver:
   "google.com NS = ns.attacker.com"

3. If injection wins (Transaction ID guessed correctly):
   All google.com queries poisoned in resolver cache

4. Scale: Send thousands of queries to increase success rate
```

**Impact:** Entire DNS resolver cache poisoned → all users affected

**Fix:** DNS randomizes source port (65535 ports) increasing entropy from 65,536 to ~4.29 billion combinations.

### DNSSEC (Defense)

DNS Security Extensions:
- Cryptographically signs all DNS records
- Validates response authenticity
- Prevents spoofing of DNSSEC-enabled zones
- Not universally deployed

---

## 3. General IP Spoofing

### Theory

IP spoofing involves forging the source IP address in IP packet headers. Since IP has no authentication of source addresses, any device with raw socket access can claim to be any IP.

### Limitations

**TCP (Stateful):**
- Requires three-way handshake
- Blind spoofing: can't receive responses
- Must guess sequence numbers
- Useful for: one-way attacks, DoS

**UDP (Stateless):**
- No handshake required
- Full spoofing possible for amplification attacks
- Useful for: DNS poisoning, amplification

**ICMP:**
- Spoofed source for covert channels
- Redirect attacks
- Smurf attack (amplification)

---

## Combined Attack Chain

Most sophisticated spoofing attacks combine multiple techniques:

```
Phase 1: Network Discovery
├── ARP scan → live hosts
├── Identify: victim IP, gateway IP, DNS server IP
└── Determine: MAC addresses

Phase 2: ARP Poisoning
├── Enable IP forwarding
├── Continuously poison victim and gateway
└── All victim traffic now flows through attacker

Phase 3: Traffic Interception
├── DNS queries → DNS spoofer intercepts
├── HTTP traffic → inspect/modify
├── Credentials → capture
└── Sessions → hijack

Phase 4: DNS Manipulation
├── Intercept DNS queries from victim
├── Inject forged responses for target domains
├── Victim redirected to attacker-controlled servers
└── Harvest credentials, serve malware

Phase 5: Cleanup
├── Restore ARP tables
├── Disable IP forwarding
└── Remove evidence
```

---

## Defense Mechanisms

### Against ARP Spoofing

1. **Static ARP Entries**
   - `arp -s 192.168.1.1 AA:BB:CC:DD:EE:FF`
   - Cannot be overwritten by ARP replies
   - Impractical at scale

2. **Dynamic ARP Inspection (DAI)**
   - Switch-level protection
   - Validates ARP packets against DHCP snooping binding table
   - Drops invalid ARP replies

3. **VLAN Segmentation**
   - Limit ARP broadcast domains
   - Contain attack blast radius

4. **ARP Monitoring**
   - arpwatch, XArp
   - Alert on MAC address changes
   - Detect gratuitous ARP storms

5. **802.1X Port Authentication**
   - Authenticate devices before network access
   - Prevents rogue device insertion

### Against DNS Spoofing

1. **DNSSEC**
   - Cryptographic verification of DNS responses
   - Prevents cache poisoning

2. **DNS over HTTPS (DoH)**
   - Encrypts DNS queries
   - Prevents interception

3. **DNS over TLS (DoT)**
   - TLS-encrypted DNS transport
   - Port 853

4. **Source Port Randomization**
   - Already implemented as Kaminsky fix
   - Increases entropy significantly

5. **Response Rate Limiting (RRL)**
   - Limits identical DNS responses
   - Reduces amplification potential

---

## Legal Considerations

ARP and DNS spoofing are powerful attack techniques that can:
- Intercept sensitive credentials
- Hijack encrypted sessions
- Redirect traffic to malicious servers
- Disrupt network communications

**Only perform in:**
- Isolated lab environments
- Authorized penetration tests
- Educational/research contexts with permission

These attacks are illegal without explicit authorization in virtually all jurisdictions.
