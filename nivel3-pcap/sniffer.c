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

// ============================================================
// PCAP FILE FORMAT
// Un fisier .pcap are urmatoarea structura:
//
// [Global Header 24 bytes]
// [Packet Header 16 bytes] [Packet Data]
// [Packet Header 16 bytes] [Packet Data]
// ...
//
// Global Header:
//   magic_number  = 0xa1b2c3d4 (little-endian) sau 0xd4c3b2a1
//   version_major = 2
//   version_minor = 4
//   thiszone      = 0 (GMT offset)
//   sigfigs       = 0 (timestamp accuracy)
//   snaplen       = 65535 (max packet size)
//   network       = 1 (LINKTYPE_ETHERNET)
//
// Packet Header:
//   ts_sec   = timestamp seconds
//   ts_usec  = timestamp microseconds
//   incl_len = bytes salvati din pachet
//   orig_len = dimensiunea originala a pachetului
// ============================================================

// Structuri pentru formatul pcap
typedef struct {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} pcap_global_header_t;

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_packet_header_t;

// Handle-uri globale
pcap_t *handle = NULL;
pcap_dumper_t *dumper = NULL;  // pcap dumper pentru scriere in fisier

// Statistici
int packet_count = 0;
int total_bytes = 0;
char output_file[256] = "";

typedef struct {
    int tcp_count;
    int udp_count;
    int icmp_count;
    int http_count;
    int https_count;
    int dns_count;
} Stats;

Stats stats = {0};

void print_stats() {
    printf("\n========== CAPTURE STATISTICS ==========\n");
    printf("Total packets: %d\n", packet_count);
    printf("Total bytes:   %d (%.2f MB)\n",
        total_bytes, total_bytes / 1024.0 / 1024.0);
    printf("TCP:    %d (HTTP: %d, HTTPS: %d)\n",
        stats.tcp_count, stats.http_count, stats.https_count);
    printf("UDP:    %d (DNS: %d)\n", stats.udp_count, stats.dns_count);
    printf("ICMP:   %d\n", stats.icmp_count);
    if (strlen(output_file) > 0)
        printf("Saved to: %s\n", output_file);
    printf("=========================================\n");
}

void sigint_handler(int sig) {
    print_stats();
    if (dumper) pcap_dump_close(dumper);
    if (handle) pcap_close(handle);
    exit(0);
}

// Callback pentru captura live
void capture_handler(u_char *args,
                     const struct pcap_pkthdr *header,
                     const u_char *packet) {

    packet_count++;
    total_bytes += header->len;

    // Salvam pachetul in fisierul pcap
    // pcap_dump scrie packet header + packet data in formatul corect
    if (dumper) {
        pcap_dump((u_char*)dumper, header, packet);
        // Flush periodic ca sa nu pierdem date la crash
        if (packet_count % 10 == 0) {
            pcap_dump_flush(dumper);
        }
    }

    // Parsam si afisam informatiile
    struct ip *ip_header = (struct ip*)(packet + ETHERNET_HEADER_SIZE);

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->ip_src, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip, INET_ADDRSTRLEN);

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

        const char *proto = "TCP";
        if (dport == 80 || sport == 80)   { proto = "HTTP";  stats.http_count++; }
        if (dport == 443 || sport == 443) { proto = "HTTPS"; stats.https_count++; }

        char flags[8] = "";
        if (tcp->th_flags & TH_SYN)  strcat(flags, "S");
        if (tcp->th_flags & TH_ACK)  strcat(flags, "A");
        if (tcp->th_flags & TH_FIN)  strcat(flags, "F");
        if (tcp->th_flags & TH_RST)  strcat(flags, "R");
        if (tcp->th_flags & TH_PUSH) strcat(flags, "P");
        if (strlen(flags) == 0) strcpy(flags, ".");

        printf("[%s][#%d][%s] %s:%d -> %s:%d [%s] %d bytes\n",
            timestamp, packet_count, proto,
            src_ip, sport, dst_ip, dport,
            flags, header->len);

        stats.tcp_count++;

    } else if (ip_header->ip_p == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );
        int sport = ntohs(udp->uh_sport);
        int dport = ntohs(udp->uh_dport);

        const char *proto = "UDP";
        if (dport == 53 || sport == 53) { proto = "DNS"; stats.dns_count++; }

        printf("[%s][#%d][%s] %s:%d -> %s:%d | %d bytes\n",
            timestamp, packet_count, proto,
            src_ip, sport, dst_ip, dport,
            header->len);

        stats.udp_count++;

    } else if (ip_header->ip_p == IPPROTO_ICMP) {
        printf("[%s][#%d][ICMP] %s -> %s | %d bytes\n",
            timestamp, packet_count,
            src_ip, dst_ip, header->len);

        stats.icmp_count++;
    }
}

// Citeste si analizeaza un fisier pcap existent
void read_pcap(const char *filename) {
    char errbuf[PCAP_ERRBUF_SIZE];

    printf("[*] Reading pcap file: %s\n\n", filename);

    // pcap_open_offline deschide un fisier pcap pentru citire
    pcap_t *fp = pcap_open_offline(filename, errbuf);
    if (fp == NULL) {
        fprintf(stderr, "Error opening pcap: %s\n", errbuf);
        return;
    }

    // pcap_loop functioneaza la fel ca pentru captura live
    // dar citeste din fisier in loc de interfata
    pcap_loop(fp, -1, capture_handler, NULL);
    pcap_close(fp);

    print_stats();
}

void print_usage(char *prog) {
    printf("Usage:\n");
    printf("  Capture: sudo %s -i <interface> [-o output.pcap] [-c count]\n", prog);
    printf("  Read:    %s -r <file.pcap>\n", prog);
    printf("\nOptions:\n");
    printf("  -i <iface>   interface to capture on\n");
    printf("  -o <file>    save capture to pcap file\n");
    printf("  -r <file>    read and analyze existing pcap\n");
    printf("  -c <count>   capture only N packets then stop\n");
    printf("  -f <filter>  BPF filter (e.g. 'tcp port 80')\n");
    printf("\nExamples:\n");
    printf("  sudo %s -i eth0 -o capture.pcap\n", prog);
    printf("  sudo %s -i eth0 -o capture.pcap -c 100\n", prog);
    printf("  sudo %s -i eth0 -f 'tcp port 80'\n", prog);
    printf("  %s -r capture.pcap\n", prog);
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char *interface = NULL;
    char *read_file = NULL;
    char *bpf_filter = NULL;
    int  count = -1;  // -1 = infinit

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    // Parseaza argumentele
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i+1 < argc)
            interface = argv[++i];
        else if (strcmp(argv[i], "-o") == 0 && i+1 < argc)
            strncpy(output_file, argv[++i], 255);
        else if (strcmp(argv[i], "-r") == 0 && i+1 < argc)
            read_file = argv[++i];
        else if (strcmp(argv[i], "-c") == 0 && i+1 < argc)
            count = atoi(argv[++i]);
        else if (strcmp(argv[i], "-f") == 0 && i+1 < argc)
            bpf_filter = argv[++i];
    }

    signal(SIGINT, sigint_handler);

    // Mod citire pcap existent
    if (read_file) {
        read_pcap(read_file);
        return 0;
    }

    // Mod captura live
    if (!interface) {
        fprintf(stderr, "Error: specify interface with -i\n");
        print_usage(argv[0]);
        return 1;
    }

    handle = pcap_open_live(interface, 65535, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "Error: %s\nTry sudo!\n", errbuf);
        return 1;
    }

    // BPF filter — Berkeley Packet Filter
    // Sintaxa: "tcp", "udp port 53", "host 8.8.8.8", "tcp port 80 or tcp port 443"
    // Mult mai eficient decat filtrele noastre manuale — filtrul e aplicat in kernel
    if (bpf_filter) {
        struct bpf_program fp;
        bpf_u_int32 net, mask;

        pcap_lookupnet(interface, &net, &mask, errbuf);

        // pcap_compile compileaza filtrul BPF
        if (pcap_compile(handle, &fp, bpf_filter, 0, net) == -1) {
            fprintf(stderr, "Bad filter: %s\n", pcap_geterr(handle));
            return 1;
        }
        // pcap_setfilter aplica filtrul
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Filter error: %s\n", pcap_geterr(handle));
            return 1;
        }
        pcap_freecode(&fp);
        printf("[*] BPF filter: %s\n", bpf_filter);
    }

    // Deschidem fisierul de output daca e specificat
    if (strlen(output_file) > 0) {
        // pcap_dump_open creeaza un fisier pcap cu global header corect
        dumper = pcap_dump_open(handle, output_file);
        if (!dumper) {
            fprintf(stderr, "Cannot open output file: %s\n",
                pcap_geterr(handle));
            return 1;
        }
        printf("[*] Saving to: %s\n", output_file);
    }

    printf("[*] Capturing on: %s\n", interface);
    if (count > 0) printf("[*] Will capture %d packets\n", count);
    printf("[*] Ctrl+C to stop\n\n");

    // count = -1 → infinit, count > 0 → captureaza exact N pachete
    pcap_loop(handle, count, capture_handler, NULL);

    print_stats();
    if (dumper) pcap_dump_close(dumper);
    pcap_close(handle);
    return 0;
}
