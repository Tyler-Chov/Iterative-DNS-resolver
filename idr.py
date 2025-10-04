from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET, timeout as SocketTimeout

ROOT_SERVERS = [
    ("198.41.0.4", "a.root-servers.net"),
    ("170.247.170.2", "b.root-servers.net"),
    ("192.33.4.12", "c.root-servers.net"),
    ("199.7.91.13", "d.root-servers.net"),
    ("192.203.230.10", "e.root-servers.net"),
    ("192.5.5.241", "f.root-servers.net"),
    ("192.112.36.4", "g.root-servers.net"),
    ("198.97.190.53", "h.root-servers.net"),
    ("192.36.148.17", "i.root-servers.net"),
    ("192.58.128.30", "j.root-servers.net"),
    ("193.0.14.129", "k.root-servers.net"),
    ("199.7.83.42", "l.root-servers.net"),
    ("202.12.27.33", "m.root-servers.net"),
]

DNS_PORT = 53

def line():
    print("--------------------------------------------------------------------------------------")

ns_cache = {}
a_cache = {}
cname_cache = {} 
def split_levels(name: str):
    """
    Split a domain name into its hierarchical levels.
    'www.gvsu.edu' -> ['edu', 'gvsu.edu', 'www.gvsu.edu']
    """
    parts = name.strip(".").split(".")
    out = []
    for i in range(len(parts)):
        out.append(".".join(parts[len(parts) - 1 - i:]))
    return out

def strip_dot(x: str) -> str:
    '''
    Remove trailing dot from a domain name.
    '''
    return x[:-1] if x.endswith(".") else x


def get_dns_record(sock, name: str, parent_server_ip: str, record_type: str):
    """
    Perform a single DNS query to parent_server_ip for the given name and record_type.
    """
    try:
        q = DNSRecord.question(name, qtype=record_type)
        q.header.rd = 0    # Do not recurse
        sock.sendto(q.pack(), (parent_server_ip, DNS_PORT))

        pkt, _ = sock.recvfrom(8192)
        buf = DNSBuffer(pkt)
        header = DNSHeader.parse(buf)
        if q.header.id != header.id:
            print("Unmatched transaction")

        elif header.rcode != RCODE.NOERROR:
            print("Query Failed")
            return

        # Parse Question section #2
        for k in range(header.q):
            _q = DNSQuestion.parse(buf)

        # Parse Answer section #3
        for k in range(header.a):
            _a = RR.parse(buf)

        # Parse Authority section #4
        for k in range(header.auth):
            _auth = RR.parse(buf)

        # Parse Additional section #5
        for k in range(header.ar):
            _adr = RR.parse(buf)

        return pkt, header.rcode, "ok"
    
    except Exception as e:
        print(f"get_dns_record exception: {e}")
        return None, None, "error"

def parse_ns(pkt):
    '''
    Parses a DNS packet for NS records and their records.

    '''
    buf = DNSBuffer(pkt)
    hdr = DNSHeader.parse(buf)

    for _ in range(hdr.q):
        DNSQuestion.parse(buf)

    ns_names = []
    for _ in range(hdr.a):
        rr = RR.parse(buf)
        if rr.rtype == QTYPE.NS:
            ns_names.append(str(rr.rdata))

    for _ in range(hdr.auth):
        rr = RR.parse(buf)
        if rr.rtype == QTYPE.NS:
            ns_names.append(str(rr.rdata))

    ns_ips = {}
    for _ in range(hdr.ar):
        rr = RR.parse(buf)
        if rr.rtype == QTYPE.A:
            ns_ips[str(rr.rname)] = str(rr.rdata)

    out = []
    for n in ns_names:
        out.append((n, ns_ips.get(n)))
    return out

def parse_a_cname(pkt):
    '''
    Parse a DNS packet for A and CNAME records. 
    '''
    buf = DNSBuffer(pkt)
    hdr = DNSHeader.parse(buf)

    for _ in range(hdr.q):
        DNSQuestion.parse(buf)

    ips = []
    cname = None

    for _ in range(hdr.a):
        rr = RR.parse(buf)
        if rr.rtype == QTYPE.A:
            ips.append(str(rr.rdata))
        elif rr.rtype == QTYPE.CNAME:
            cname = str(rr.rdata)

    for _ in range(hdr.auth):
        RR.parse(buf)
    for _ in range(hdr.ar):
        RR.parse(buf)
    return ips, cname

def choose_ip(sock, ns_list):
    '''
    Given a list of (ns_name, ns_ip_or_None), chooses an IP address to query .
    '''
    for name, ip in ns_list:
        if ip:
            return ip
    for name, _ in ns_list:
        host = strip_dot(name)
        if host in a_cache and a_cache[host]:
            return a_cache[host][0]

    for name, _ in ns_list:
        host = strip_dot(name)
        ips = resolve(sock, host)
        if ips:
            return ips[0]
    return None

def find_ns(sock, label, cur_ip):
    '''Find authoritative name servers for a given label. '''
    if label in ns_cache and ns_cache[label]:
        return ns_cache[label]

    pkt, rc, st = get_dns_record(sock, label, cur_ip, "NS")
    if pkt is not None and rc == RCODE.NOERROR:
        ns_list = parse_ns(pkt)
        if ns_list:
            ns_cache[label] = ns_list
            return ns_list

    for root_ip, _ in ROOT_SERVERS:
        if root_ip == cur_ip:
            continue
        pkt, rc, st = get_dns_record(sock, label, root_ip, "NS")
        if pkt is None:
            continue
        if rc == RCODE.NXDOMAIN:
            print(f"ERROR: {label} does not exist")
            return None
        if rc != RCODE.NOERROR:
            continue
        ns_list = parse_ns(pkt)
        if ns_list:
            ns_cache[label] = ns_list
            return ns_list
    return None

def ask_a(sock, name, ip):
    '''Asks for A record of name at server ip.'''
    pkt, rc, st = get_dns_record(sock, name, ip, "A")
    if rc == RCODE.NXDOMAIN:
        return None, None, "nxdomain"
    if rc is not None and rc != RCODE.NOERROR:
        return None, None, "rcode"
    if pkt is None:
        return None, None, "noanswer"

    ips, cname = parse_a_cname(pkt)

    if ips:
        had = name in a_cache
        a_cache[name] = ips[:]
        if had:
            print(f"Consulted cache for {name}")
        else:
            print(f"Querying for {name}")
        return ips, None, "ok"

    if cname:
        cname_cache[name] = cname
        return None, strip_dot(cname), "alias"

    return None, None, "noanswer"

def resolve(sock, name):
    '''
    Resolve a domain name to its A records using iterative DNS queries. 
    '''
    target = strip_dot(name)
    seen = set()

    while True:
        if target in seen:
            return None
        seen.add(target)

        if target in a_cache and a_cache[target]:
            print(f"Answer from cache for {target}")
            return a_cache[target][:]

        levels = split_levels(target)
        cur_ip = ROOT_SERVERS[0][0]

        for idx, label in enumerate(levels):
            if idx < len(levels) - 1:
                ns_list = find_ns(sock, label, cur_ip)
                if not ns_list:
                    return None
                next_ip = choose_ip(sock, ns_list)
                if not next_ip:
                    return None
                cur_ip = next_ip
            else:
                pkt, rc, st = get_dns_record(sock, label, cur_ip, "NS")
                if pkt is not None and rc == RCODE.NOERROR:
                    final_ns = parse_ns(pkt)
                    if final_ns:
                        ns_cache[label] = final_ns
                        ip2 = choose_ip(sock, final_ns)
                        if ip2:
                            cur_ip = ip2

                ips, alias, status = ask_a(sock, label, cur_ip)
                if ips:
                    return ips
                if alias:
                    target = alias
                    break
                return None

def show(name, ips):
    '''
    Display the resolved IP addresses for a domain name.
    '''
    if ips:
        print(name, "- Resolves to:", *ips)
    else:
        print(name, "- Resolution failed")

def show_cache():
    '''
    Displays the current DNS cache.  
    '''
    lines = []
    keys = []
    if not (ns_cache or a_cache or cname_cache):
        print("Cache is empty.")
        line()
        return keys

    for k, v in ns_cache.items():
        parts = []
        for n, a in v:
            parts.append(f"{n} ({a or 'no A'})")
        lines.append("NS " + k + " -> " + ", ".join(parts))
        keys.append(("NS", k))

    for k, v in cname_cache.items():
        lines.append("CNAME " + k + " -> " + v)
        keys.append(("CNAME", k))

    for k, v in a_cache.items():
        lines.append("A " + k + " -> " + ", ".join(v))
        keys.append(("A", k))

    for i, ln in enumerate(lines, 1):
        print(str(i) + ". " + ln)

    line()
    return keys

def remove_item(n, keys):
    '''
    Remove the chosen item from the cache based on keys list.
    '''
    if n < 1 or n > len(keys):
        print("Invalid entry!")
        line()
        return
    kind, key = keys[n - 1]
    if kind == "NS":
        ns_cache.pop(key, None)
    elif kind == "A":
        a_cache.pop(key, None)
    elif kind == "CNAME":
        cname_cache.pop(key, None)
    print("Removed entry.")
    line()

if __name__ == '__main__':
    sock = socket(AF_INET, SOCK_DGRAM)

    while True:
        s = input(
            "Enter a domain name, or enter a command! (.list, .clear, .remove N, .exit) > "
        ).strip()
        line()

        if not s:
            continue
        if s == ".exit":
            break
        if s == ".list":
            show_cache()
            continue
        if s == ".clear":
            ns_cache.clear()
            a_cache.clear()
            cname_cache.clear()
            print("Cache cleared.")
            line()
            continue
        if s.startswith(".remove"):
            p = s.split()
            if len(p) != 2 or not p[1].isdigit():
                print("Usage: .remove N")
                line()
            else:
                km = show_cache()
                remove_item(int(p[1]), km)
            continue
        if s.startswith('.'):
            print("Unknown command '"
                  + s + "'. Supported Commands: .list .clear .remove .exit")
            line()
            continue

        try:
            ips = resolve(sock, s)
            if ips:
                show(s, ips)
            else:
                print("Could not resolve " + s + ".")
        except Exception as e:
            print("Exception occurred during resolution: " + str(e))
        line()

    sock.close()
