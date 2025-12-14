# EC2 Forensics Writeup
* **Challenge Name:** Simple C2
* **Category:** Forensics
* **Difficulty:** Easy
* 

# TL;DR 

The provided packet capture contains evidence of **DNS Tunneling** (DNS Exfiltration). By filtering for suspicious DNS queries and searching for the Base64 representation of the known flag header (`FLAG{` -> `RkxBR3t`), we can locate the exfiltrated flag and decode it directly.

# Description
> Simple C2
> 555
> Easy
> The systems detected strange network traffic. The technicians kept a network log for further analysis. 
> 
> 

* (Note: Description translated from the original Greek text provided in the challenge).*

# Initial Analysis / Recon 
We are provided with a packet capture file named `capture.pcapng`. The initial step in any network forensics challenge is to identify the hierarchy of protocols and the conversation endpoints.

Upon opening the capture (or analyzing the packet dump), we observe a significant amount of standard background noise. This includes traffic to:

* 
`cdn.discordapp.com` 


* 
`google.com` 


* 
`microsoft.com` 


* 
`time.windows.com` 



While this traffic appears benign, a pattern of DNS queries directed at a specific, non-standard domain stands out: `huh.ctflib.eu`.

The traffic follows a structured format distinct from standard DNS resolution:

```text
[Base64_Payload].p[PacketID].i[SessionID].s[SequenceID].huh.ctflib.eu

```

For example, we see payloads like `2SE9TVE5...`. This indicates a **Command and Control (C2)** channel using DNS queries to exfiltrate data, where the data is encoded as subdomains.

# The Solution (Step-by-Step)
## 1. Identifying the Attack Vector
Standard DNS queries usually look up human-readable hostnames (e.g., `www.google.com`). When we see long, random-looking alphanumeric strings as subdomains (e.g., `2c3NoX2tleT1...` ), it is a strong indicator of **DNS Tunneling**.

In this technique, the attacker encodes data (usually via Base64 or Hex) and sends it out as a DNS query to a rogue nameserver they control. The nameserver logs the query, effectively receiving the data.

## 2. Searching for the Flag
Since we know the flag format usually starts with `FLAG{`, we can check the Base64 encoding of this header to shortcut the analysis.

* ASCII: `FLAG{`
* Base64: `RkxBR3t`

We can filter the capture for this specific string. Scanning the packet dump, we identify a hit in **Source 162** (and a retransmission or similar query in Source 310).

## 3. Extracting the Payload
The specific DNS query is:

> 
> `,RkxBR3tzMU1wbDNfQzJfRG5TX0V4ZjFsdHI0dDEwbiF9 p001 i05 s01 huh ctflib eu` 
> 
> 

Isolating the subdomain of interest:

```text
RkxBR3tzMU1wbDNfQzJfRG5TX0V4ZjFsdHI0dDEwbiF9

```

## 4. Decoding the Exfiltrated Data
The final step is to decode the identified string. We can do this using a terminal command:

```bash
echo "RkxBR3tzMU1wbDNfQzJfRG5TX0V4ZjFsdHI0dDEwbiF9" | base64 -d

```

**Breakdown of the decoding:**

* `RkxBR3t` -> `FLAG{`
* `sMU1wbDNfQzJf` -> `s1Mpl3_C2_`
* `RG5TX0V4ZjFsdHI0dDEwbiF9` -> `DnS_Exf1ltr4t10n!}`

This confirms the payload is indeed the flag.

# The Flag
```text
FLAG{s1Mpl3_C2_DnS_Exf1ltr4t10n!}

```