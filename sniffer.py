import socket
import struct
import scapy

def main():
    # Get local IP automatically
    host = socket.gethostbyname(socket.gethostname())

    # Create raw socket and bind it
    conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    conn.bind((host, 0))

    # Include IP headers
    conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

    # Enable promiscuous mode (Windows only)
    conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    print(f"[+] Sniffing on {host}... Press Ctrl+C to stop.\n")

    try:
        sniff(conn)
    except KeyboardInterrupt:
        print("\n[-] Stopping sniffing...")
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)

def sniff(conn):
    while True:
        raw_data, _ = conn.recvfrom(65536)

        # Extract the IP header (first 20 bytes)
        ip_header = raw_data[:20]
        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

        version_ihl = iph[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        ttl = iph[5]
        proto = iph[6]
        src_ip = socket.inet_ntoa(iph[8])
        dest_ip = socket.inet_ntoa(iph[9])

        print(f"Version: {version} | TTL: {ttl} | Protocol: {proto} | Source: {src_ip} -> Destination: {dest_ip}")

if __name__ == '__main__':
    main()
