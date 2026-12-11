# Denial of service & abuse

[← All categories](../README.md) · Part II — Common attacks · 12 attacks

These attacks exhaust resources or abuse functionality at scale rather than breaching
confidentiality, degrading availability or enabling fraud and scraping.

## Attacks in this category

| Attack | Severity | Summary |
| --- | --- | --- |
| [Slowloris (slow DoS)](01-slowloris-slow-dos.md) | Medium | Slowloris and related slow-HTTP attacks hold many server connections open by sending requests very slowly and never completing them, exhausting the connection or worker pool with almost no bandwidth. |
| [ReDoS (regular-expression DoS)](02-redos-regular-expression-dos.md) | Medium | ReDoS (regular-expression denial of service) uses an input that triggers catastrophic backtracking in a vulnerable regex, pinning a CPU core for seconds to hours on a single request. |
| [Resource exhaustion](03-resource-exhaustion.md) | High | Resource exhaustion is asymmetric denial of service: cheap inputs trigger expensive work — huge uploads, decompression bombs, unbounded queries, deeply nested or entity-expanding documents — that consumes CPU, memory, disk, or connections. |
| [Enumeration / rate-limit abuse](04-enumeration-rate-limit-abuse.md) | Medium | Enumeration and rate-limit abuse use high-volume automated requests to discover valid usernames, IDs, or coupon codes, or to scrape data, because endpoints lack throttling or leak a valid/invalid oracle. |
| [HTTP application-layer flood](05-http-application-layer-flood.md) | High | An HTTP application-layer (layer 7) flood sends large numbers of well-formed HTTP requests that look like real traffic, aiming to exhaust web servers, application workers, caches or databases rather than network bandwidth. |
| [HTTP/2 rapid reset](06-http-2-rapid-reset.md) | High | HTTP/2 rapid reset (CVE-2023-44487) abuses the protocol's stream cancellation: a client opens a request stream and immediately cancels it with an `RST_STREAM` frame, over and over, on a small number of connections. |
| [XML bomb (billion laughs)](07-xml-bomb-billion-laughs.md) | Medium | An XML bomb is a small XML document whose document type definition (DTD) declares entities that expand into other entities, so a few kilobytes of input grow into gigabytes of text once the parser expands them. |
| [Zip bomb and decompression bomb](08-zip-bomb-and-decompression-bomb.md) | Medium | A decompression bomb is a small compressed input — a ZIP or other archive, a gzip or Brotli HTTP body, an image, or a PDF stream — that expands to an enormous size when decompressed, exhausting memory, disk or CPU on whatever processes it. |
| [Hash-collision DoS](09-hash-collision-dos.md) | Medium | Hash-collision DoS (also called hash flooding) abuses hash tables that use a predictable, non-keyed hash function: an attacker submits many keys that all land in the same bucket, so each insert degrades from constant time to linear time and parsing one request takes quadratic CPU. |
| [DNS water torture](10-dns-water-torture.md) | High | DNS water torture (also called a random or pseudo-random subdomain attack, PRSD) floods resolvers with queries for unique, non-existent names under a victim domain, such as random labels prepended to the zone. |
| [Account lockout DoS](11-account-lockout-dos.md) | Medium | Account lockout DoS turns a security control against its users: an attacker deliberately submits wrong passwords for known usernames until the account lockout threshold trips, locking out legitimate users, executives, service accounts, or an entire directory. |
| [Legacy packet attacks (ping of death, teardrop)](12-legacy-packet-attacks-ping-of-death-teardrop.md) | Low | Legacy packet attacks are malformed-packet denial-of-service techniques from the 1990s — ping of death (an ICMP packet that exceeds the 65,535-byte IP maximum after fragment reassembly), teardrop (overlapping fragments with inconsistent offsets), land (source equal to destination) and similar — that crashed TCP/IP stacks with a single packet. |

## How to use these plans

Each plan follows the same structure: summary, how the attack works, an attack-and-defense diagram, threat model, defensive controls, a phased implementation plan (assess → implement → roll out), verification, detection, an incident-response playbook, and a checklist. Start with the P1 controls of the Critical and High items.
