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

// Porturi cunoscute → nume protocoale
// Asta e un mini-lookup table
typedef struct {
    int port;
    char *name;
} PortName;

PortName known_ports[] = {
    {80,   "HTTP"},
    {443,  "HTTPS"},
    {53,   "DNS"},
    {22,   "SSH"},
    {21,   "FTP"},
    {25,   "SMTP"},
    {110,  "POP3"},
    {143,  "IMAP"},
    {3306, "MySQL"},
    {5432, "PostgreSQL"},
    {6379, "Redis"},
    {8080, "HTTP-ALT"},
    {1900, "SSDP"},
    {5353, "mDNS"},
    {0,    NULL}  // terminator
};

// Gaseste numele protocolului dupa port
const char* get_protocol_name(int port) {
    for (int i = 0; known_ports[i].name != NULL; i++) {
        if (known_ports[i].port == port) {
            return known_ports[i].name;
        }
    }
    return "UNKNOWN";
}

// Statistici globale
typedef struct {
    int tcp_count;
    int udp_count;
    int icmp_count;
    int http_count;
    int https_count;
    int dns_count;
    int ssh_count;
    int total_bytes;
} Stats;

Stats stats = {0};

// Filtru configurabil
typedef struct {
    char filter_ip[64];      // filtreaza dupa IP (gol = toate)
    int  filter_port;        // filtreaza dupa port (0 = toate)
    int  show_tcp;
    int  show_udp;
    int  show_icmp;
    int  verbose;            // afiseaza mai multe detalii
} Filter;

Filter filter = {
    .filter_ip   = "",
    .filter_port = 0,
    .show_tcp    = 1,
    .show_udp    = 1,
    .show_icmp   = 1,
    .verbose     = 0
};

// Verifica daca un pachet trece filtrul
int passes_filter(const char *src_ip, const char *dst_ip,
                  int src_port, int dst_port) {

    // Filtru IP
    if (strlen(filter.filter_ip) > 0) {
        if (strcmp(src_ip, filter.filter_ip) != 0 &&
            strcmp(dst_ip, filter.filter_ip) != 0) {
            return 0;  // nu se potriveste IP-ul
        }
    }

    // Filtru port
    if (filter.filter_port > 0) {
        if (src_port != filter.filter_port &&
            dst_port != filter.filter_port) {
            return 0;  // nu se potriveste portul
        }
    }

    return 1;  // trece filtrul
}

void packet_handler(u_char *args,
                    const struct pcap_pkthdr *header,
                    const u_char *packet) {

    struct ip *ip_header = (struct ip*)(packet + ETHERNET_HEADER_SIZE);

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->ip_src, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip, INET_ADDRSTRLEN);

    // Timestamp human-readable
    time_t t = header->ts.tv_sec;
    struct tm *tm_info = localtime(&t);
    char timestamp[20];
    strftime(timestamp, sizeof(timestamp), "%H:%M:%S", tm_info);

    stats.total_bytes += header->len;

    if (ip_header->ip_p == IPPROTO_TCP && filter.show_tcp) {
        struct tcphdr *tcp = (struct tcphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );

        int sport = ntohs(tcp->th_sport);
        int dport = ntohs(tcp->th_dport);

        if (!passes_filter(src_ip, dst_ip, sport, dport)) return;

        // Identificam protocolul dupa port
        const char *proto = "TCP";
        if (dport == 80 || sport == 80) {
            proto = "HTTP";
            stats.http_count++;
        } else if (dport == 443 || sport == 443) {
            proto = "HTTPS";
            stats.https_count++;
        } else if (dport == 22 || sport == 22) {
            proto = "SSH";
            stats.ssh_count++;
        }

        // TCP flags
        char flags[10] = "";
        if (tcp->th_flags & TH_SYN)  strcat(flags, "S");
        if (tcp->th_flags & TH_ACK)  strcat(flags, "A");
        if (tcp->th_flags & TH_FIN)  strcat(flags, "F");
        if (tcp->th_flags & TH_RST)  strcat(flags, "R");
        if (tcp->th_flags & TH_PUSH) strcat(flags, "P");
        if (strlen(flags) == 0) strcpy(flags, ".");

        printf("[%s][%s] %s:%d -> %s:%d [%s] len=%d\n",
            timestamp, proto,
            src_ip, sport,
            dst_ip, dport,
            flags, header->len);

        stats.tcp_count++;

    } else if (ip_header->ip_p == IPPROTO_UDP && filter.show_udp) {
        struct udphdr *udp = (struct udphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );

        int sport = ntohs(udp->uh_sport);
        int dport = ntohs(udp->uh_dport);

        if (!passes_filter(src_ip, dst_ip, sport, dport)) return;

        const char *proto = get_protocol_name(dport);
        if (strcmp(proto, "UNKNOWN") == 0) proto = get_protocol_name(sport);

        if (dport == 53 || sport == 53) stats.dns_count++;

        printf("[%s][UDP/%s] %s:%d -> %s:%d | len=%d\n",
            timestamp, proto,
            src_ip, sport,
            dst_ip, dport,
            header->len);

        stats.udp_count++;

    } else if (ip_header->ip_p == IPPROTO_ICMP && filter.show_icmp) {
        if (!passes_filter(src_ip, dst_ip, 0, 0)) return;

        printf("[%s][ICMP] %s -> %s | len=%d\n",
            timestamp, src_ip, dst_ip, header->len);

        stats.icmp_count++;
    }
}

// Afiseaza statistici la Ctrl+C
void print_stats() {
    printf("\n\n========== STATISTICS ==========\n");
    printf("TCP packets:   %d\n", stats.tcp_count);
    printf("  HTTP:        %d\n", stats.http_count);
    printf("  HTTPS:       %d\n", stats.https_count);
    printf("  SSH:         %d\n", stats.ssh_count);
    printf("UDP packets:   %d\n", stats.udp_count);
    printf("  DNS:         %d\n", stats.dns_count);
    printf("ICMP packets:  %d\n", stats.icmp_count);
    printf("Total bytes:   %d (%.2f MB)\n",
        stats.total_bytes,
        stats.total_bytes / 1024.0 / 1024.0);
    printf("================================\n");
}

void sigint_handler(int sig) {
    print_stats();
    exit(0);
}

void print_usage(char *prog) {
    printf("Usage: %s [interface] [options]\n", prog);
    printf("Options:\n");
    printf("  -ip <addr>    filter by IP address\n");
    printf("  -port <num>   filter by port number\n");
    printf("  -tcp          show only TCP\n");
    printf("  -udp          show only UDP\n");
    printf("  -icmp         show only ICMP\n");
    printf("  -http         show only HTTP (port 80)\n");
    printf("  -https        show only HTTPS (port 443)\n");
    printf("  -dns          show only DNS (port 53)\n");
    printf("Examples:\n");
    printf("  %s eth0 -http\n", prog);
    printf("  %s eth0 -ip 8.8.8.8\n", prog);
    printf("  %s eth0 -port 443\n", prog);
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char *interface = "eth0";

    // Parseaza argumentele
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    interface = argv[1];

    // Implicit nu afisam nimic daca e -tcp/-udp/-icmp specificat
    int explicit_filter = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-ip") == 0 && i+1 < argc) {
            strncpy(filter.filter_ip, argv[++i], 63);
        } else if (strcmp(argv[i], "-port") == 0 && i+1 < argc) {
            filter.filter_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-tcp") == 0) {
            if (!explicit_filter) {
                filter.show_udp = 0;
                filter.show_icmp = 0;
                explicit_filter = 1;
            }
        } else if (strcmp(argv[i], "-udp") == 0) {
            if (!explicit_filter) {
                filter.show_tcp = 0;
                filter.show_icmp = 0;
                explicit_filter = 1;
            }
        } else if (strcmp(argv[i], "-icmp") == 0) {
            if (!explicit_filter) {
                filter.show_tcp = 0;
                filter.show_udp = 0;
                explicit_filter = 1;
            }
        } else if (strcmp(argv[i], "-http") == 0) {
            filter.filter_port = 80;
        } else if (strcmp(argv[i], "-https") == 0) {
            filter.filter_port = 443;
        } else if (strcmp(argv[i], "-dns") == 0) {
            filter.filter_port = 53;
        }
    }

    // Instalam handler pentru Ctrl+C
    signal(SIGINT, sigint_handler);

    printf("[*] Starting sniffer on: %s\n", interface);
    if (strlen(filter.filter_ip) > 0)
        printf("[*] Filter IP: %s\n", filter.filter_ip);
    if (filter.filter_port > 0)
        printf("[*] Filter port: %d (%s)\n",
            filter.filter_port,
            get_protocol_name(filter.filter_port));
    printf("[*] Press Ctrl+C for statistics\n\n");

    pcap_t *handle = pcap_open_live(interface, 65535, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Error: %s\n", errbuf);
        fprintf(stderr, "Try: sudo ./sniffer\n");
        return 1;
    }

    pcap_loop(handle, -1, packet_handler, NULL);
    pcap_close(handle);
    return 0;
}
