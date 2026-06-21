#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <time.h>
#include <signal.h>

#define ETHERNET_HEADER_SIZE 14
#define MAX_HOSTS 1024
#define PORT_SCAN_THRESHOLD 15   // porturi unice in TIME_WINDOW = port scan
#define FLOOD_THRESHOLD 100      // pachete in TIME_WINDOW = flood
#define TIME_WINDOW 5            // secunde

// ============================================================
// DETECTIE PORT SCAN
// Un port scan = un IP incearca sa se conecteze la multe porturi
// diferite intr-un interval scurt de timp
// Exemplu nmap: nmap -sS 192.168.1.1
// ============================================================

// Structura pentru tracking per IP
typedef struct {
    char ip[INET_ADDRSTRLEN];
    int  ports[65536];       // bitmap porturi accesate
    int  port_count;         // numar porturi unice
    int  packet_count;       // numar total pachete
    time_t first_seen;       // primul pachet
    time_t last_seen;        // ultimul pachet
    int  syn_count;          // pachete SYN (conexiuni noi)
    int  flagged;            // a fost deja alertat
} HostTracker;

HostTracker hosts[MAX_HOSTS];
int host_count = 0;

// Gaseste sau creaza un tracker pentru un IP
HostTracker* get_host(const char *ip) {
    // Cauta IP existent
    for (int i = 0; i < host_count; i++) {
        if (strcmp(hosts[i].ip, ip) == 0) {
            return &hosts[i];
        }
    }
    // Creaza nou
    if (host_count >= MAX_HOSTS) return NULL;
    HostTracker *h = &hosts[host_count++];
    strncpy(h->ip, ip, INET_ADDRSTRLEN);
    h->port_count   = 0;
    h->packet_count = 0;
    h->syn_count    = 0;
    h->first_seen   = time(NULL);
    h->last_seen    = time(NULL);
    h->flagged      = 0;
    memset(h->ports, 0, sizeof(h->ports));
    return h;
}

// Inregistreaza un port accesat de un host
// Returneaza 1 daca portul e nou pentru acest host
int register_port(HostTracker *h, int port) {
    if (port < 0 || port > 65535) return 0;
    if (h->ports[port] == 0) {
        h->ports[port] = 1;
        h->port_count++;
        return 1;  // port nou
    }
    return 0;  // port deja vazut
}

// ============================================================
// DETECTIE PROTOCOL DIN PAYLOAD
// Chiar daca nu stim portul, putem detecta protocolul
// din primii bytes ai payload-ului
// ============================================================
const char* detect_protocol_from_payload(const u_char *payload, int len) {
    if (len < 4) return NULL;

    // HTTP request
    if (strncmp((char*)payload, "GET ", 4) == 0 ||
        strncmp((char*)payload, "POST", 4) == 0 ||
        strncmp((char*)payload, "HTTP", 4) == 0 ||
        strncmp((char*)payload, "HEAD", 4) == 0) {
        return "HTTP";
    }

    // SSH handshake
    if (strncmp((char*)payload, "SSH-", 4) == 0) {
        return "SSH";
    }

    // TLS/SSL ClientHello (HTTPS, etc.)
    if (payload[0] == 0x16 && payload[1] == 0x03) {
        return "TLS";
    }

    // DNS query/response
    if (len >= 12) {
        // DNS are QR bit in byte 2
        return NULL;  // prea ambiguu fara context
    }

    return NULL;
}

// ============================================================
// ALERTE
// ============================================================
void alert(const char *type, const char *ip, const char *details) {
    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    char timestamp[20];
    strftime(timestamp, sizeof(timestamp), "%H:%M:%S", tm_info);

    printf("\n");
    printf("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
    printf("!!! ALERT [%s] %s\n", timestamp, type);
    printf("!!! IP: %s\n", ip);
    printf("!!! %s\n", details);
    printf("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n\n");
}

// Statistici globale
int total_packets = 0;
int alerts_count  = 0;

void packet_handler(u_char *args,
                    const struct pcap_pkthdr *header,
                    const u_char *packet) {

    total_packets++;

    struct ip *ip_header = (struct ip*)(packet + ETHERNET_HEADER_SIZE);

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->ip_src, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip, INET_ADDRSTRLEN);

    time_t now = time(NULL);

    time_t t = header->ts.tv_sec;
    struct tm *tm_info = localtime(&t);
    char timestamp[20];
    strftime(timestamp, sizeof(timestamp), "%H:%M:%S", tm_info);

    if (ip_header->ip_p == IPPROTO_TCP) {
        struct tcphdr *tcp = (struct tcphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );

        int sport = ntohs(tcp->th_sport);
        int dport = ntohs(tcp->th_dport);

        // TCP flags
        char flags[10] = "";
        if (tcp->th_flags & TH_SYN)  strcat(flags, "S");
        if (tcp->th_flags & TH_ACK)  strcat(flags, "A");
        if (tcp->th_flags & TH_FIN)  strcat(flags, "F");
        if (tcp->th_flags & TH_RST)  strcat(flags, "R");
        if (tcp->th_flags & TH_PUSH) strcat(flags, "P");
        if (strlen(flags) == 0) strcpy(flags, ".");

        // Detectam protocolul
        const char *proto = "TCP";
        if (dport == 80 || sport == 80)   proto = "HTTP";
        if (dport == 443 || sport == 443) proto = "HTTPS";
        if (dport == 22 || sport == 22)   proto = "SSH";
        if (dport == 21 || sport == 21)   proto = "FTP";

        // Detectam din payload
        int ip_hlen = ip_header->ip_hl * 4;
        int tcp_hlen = tcp->th_off * 4;
        const u_char *payload = packet + ETHERNET_HEADER_SIZE + ip_hlen + tcp_hlen;
        int payload_len = header->len - ETHERNET_HEADER_SIZE - ip_hlen - tcp_hlen;

        if (payload_len > 0) {
            const char *detected = detect_protocol_from_payload(payload, payload_len);
            if (detected) proto = detected;
        }

        printf("[%s][%s] %s:%d -> %s:%d [%s] %d bytes\n",
            timestamp, proto, src_ip, sport, dst_ip, dport,
            flags, header->len);

        // ============================================================
        // DETECTIE PORT SCAN
        // Tracking: SYN packets catre porturi diferite
        // ============================================================
        if (tcp->th_flags & TH_SYN && !(tcp->th_flags & TH_ACK)) {
            // SYN fara ACK = incercare de conectare noua
            HostTracker *h = get_host(src_ip);
            if (h) {
                h->packet_count++;
                h->syn_count++;
                h->last_seen = now;

                int is_new_port = register_port(h, dport);

                // Reset tracking dupa TIME_WINDOW secunde
                if (now - h->first_seen > TIME_WINDOW) {
                    memset(h->ports, 0, sizeof(h->ports));
                    h->port_count  = 0;
                    h->syn_count   = 0;
                    h->first_seen  = now;
                    h->flagged     = 0;
                }

                // ALERTA: port scan detectat
                if (h->port_count >= PORT_SCAN_THRESHOLD && !h->flagged) {
                    char details[256];
                    snprintf(details, sizeof(details),
                        "PORT SCAN detected! %d unique ports in %ld seconds",
                        h->port_count,
                        (long)(now - h->first_seen));
                    alert("PORT SCAN", src_ip, details);
                    h->flagged = 1;
                    alerts_count++;
                }
            }
        }

        // ============================================================
        // DETECTIE SYN FLOOD
        // Foarte multe SYN-uri fara ACK = DoS attack
        // ============================================================
        if (tcp->th_flags == TH_SYN) {
            HostTracker *h = get_host(src_ip);
            if (h && h->syn_count > FLOOD_THRESHOLD && !h->flagged) {
                char details[256];
                snprintf(details, sizeof(details),
                    "SYN FLOOD detected! %d SYN packets", h->syn_count);
                alert("SYN FLOOD", src_ip, details);
                h->flagged = 1;
                alerts_count++;
            }
        }

        // ============================================================
        // DETECTIE CONEXIUNI SUSPECTE
        // Porturi neobisnuite care pot indica malware sau backdoors
        // ============================================================
        int suspicious_ports[] = {4444, 1337, 31337, 8888, 9999, 12345, 0};
        for (int i = 0; suspicious_ports[i] != 0; i++) {
            if (dport == suspicious_ports[i] || sport == suspicious_ports[i]) {
                char details[256];
                snprintf(details, sizeof(details),
                    "Connection on suspicious port %d "
                    "(common backdoor/malware port)",
                    suspicious_ports[i]);
                alert("SUSPICIOUS PORT", src_ip, details);
                alerts_count++;
                break;
            }
        }

    } else if (ip_header->ip_p == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );
        int sport = ntohs(udp->uh_sport);
        int dport = ntohs(udp->uh_dport);

        const char *proto = "UDP";
        if (dport == 53 || sport == 53)   proto = "DNS";
        if (dport == 123 || sport == 123) proto = "NTP";
        if (dport == 1900)                proto = "SSDP";
        if (dport == 5353)                proto = "mDNS";

        printf("[%s][%s] %s:%d -> %s:%d | %d bytes\n",
            timestamp, proto, src_ip, sport, dst_ip, dport,
            header->len);

        // ============================================================
        // DETECTIE DNS TUNNELING
        // DNS queries foarte mari pot indica data exfiltration
        // Normal: DNS query < 100 bytes
        // Tunneling: DNS query > 200 bytes
        // ============================================================
        if ((dport == 53 || sport == 53) && header->len > 200) {
            char details[256];
            snprintf(details, sizeof(details),
                "Large DNS packet (%d bytes) - possible DNS tunneling!",
                header->len);
            alert("DNS TUNNELING?", src_ip, details);
            alerts_count++;
        }

    } else if (ip_header->ip_p == IPPROTO_ICMP) {
        printf("[%s][ICMP] %s -> %s | %d bytes\n",
            timestamp, src_ip, dst_ip, header->len);

        // ICMP flood detection
        HostTracker *h = get_host(src_ip);
        if (h) {
            h->packet_count++;
            if (h->packet_count > FLOOD_THRESHOLD && !h->flagged) {
                char details[256];
                snprintf(details, sizeof(details),
                    "ICMP FLOOD detected! %d packets", h->packet_count);
                alert("ICMP FLOOD", src_ip, details);
                h->flagged = 1;
                alerts_count++;
            }
        }
    }
}

void print_stats() {
    printf("\n========== ANALYSIS SUMMARY ==========\n");
    printf("Total packets analyzed: %d\n", total_packets);
    printf("Total alerts:           %d\n", alerts_count);
    printf("\nTop hosts by activity:\n");

    // Sorteaza hosts dupa packet count (bubble sort simplu)
    for (int i = 0; i < host_count - 1; i++) {
        for (int j = 0; j < host_count - i - 1; j++) {
            if (hosts[j].packet_count < hosts[j+1].packet_count) {
                HostTracker tmp = hosts[j];
                hosts[j] = hosts[j+1];
                hosts[j+1] = tmp;
            }
        }
    }

    int show = host_count < 10 ? host_count : 10;
    for (int i = 0; i < show; i++) {
        if (hosts[i].packet_count > 0) {
            printf("  %-20s packets=%-5d ports_scanned=%-5d syn=%-5d\n",
                hosts[i].ip,
                hosts[i].packet_count,
                hosts[i].port_count,
                hosts[i].syn_count);
        }
    }
    printf("=======================================\n");
}

void sigint_handler(int sig) {
    print_stats();
    exit(0);
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char *interface = NULL;
    char *read_file = NULL;

    if (argc < 2) {
        printf("Usage:\n");
        printf("  sudo %s -i <interface>\n", argv[0]);
        printf("  %s -r <file.pcap>\n", argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i+1 < argc)
            interface = argv[++i];
        else if (strcmp(argv[i], "-r") == 0 && i+1 < argc)
            read_file = argv[++i];
    }

    signal(SIGINT, sigint_handler);

    if (read_file) {
        printf("[*] Analyzing pcap: %s\n\n", read_file);
        pcap_t *fp = pcap_open_offline(read_file, errbuf);
        if (!fp) { fprintf(stderr, "Error: %s\n", errbuf); return 1; }
        pcap_loop(fp, -1, packet_handler, NULL);
        pcap_close(fp);
        print_stats();
        return 0;
    }

    if (!interface) {
        fprintf(stderr, "Specify -i <interface> or -r <file>\n");
        return 1;
    }

    printf("[*] IDS mode on: %s\n", interface);
    printf("[*] Port scan threshold: %d ports in %d seconds\n",
        PORT_SCAN_THRESHOLD, TIME_WINDOW);
    printf("[*] Ctrl+C for summary\n\n");
    
    pcap_t *handle = pcap_open_live(interface, 65535, 1, 1000, errbuf);
    if (!handle) { fprintf(stderr, "Error: %s\nTry sudo!\n", errbuf); return 1; }

    pcap_loop(handle, -1, packet_handler, NULL);
    pcap_close(handle);
    return 0;
}
