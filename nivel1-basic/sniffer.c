#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

// Ethernet header are mereu 14 bytes:
// [6 bytes MAC destinatie] [6 bytes MAC sursa] [2 bytes tip protocol]
#define ETHERNET_HEADER_SIZE 14

// Callback apelat de pcap pentru FIECARE pachet capturat
// args   = date custom (nu folosim)
// header = metadata pachet (timestamp, dimensiune)
// packet = datele raw ale pachetului
void packet_handler(u_char *args,
                    const struct pcap_pkthdr *header,
                    const u_char *packet) {

    // Sarim peste Ethernet header (14 bytes) ca sa ajungem la IP header
    struct ip *ip_header = (struct ip*)(packet + ETHERNET_HEADER_SIZE);

    // Convertim adresele IP din format binar in string human-readable
    // inet_ntoa() converteste un struct in_addr in string "x.x.x.x"
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_header->ip_src, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip_header->ip_dst, dst_ip, INET_ADDRSTRLEN);

    // ip_p = protocol field din IP header
    // IPPROTO_TCP = 6, IPPROTO_UDP = 17, IPPROTO_ICMP = 1
    if (ip_header->ip_p == IPPROTO_TCP) {
        // IP header are dimensiune variabila: ip_hl * 4 bytes
        // ip_hl = IP Header Length in unitati de 4 bytes
        struct tcphdr *tcp = (struct tcphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );
        // ntohs() = network to host short
        // Reteaua foloseste big-endian, CPU-ul nostru e little-endian
        // ntohs() face conversia
        printf("[TCP] %s:%d -> %s:%d | len=%d bytes\n",
            src_ip, ntohs(tcp->th_sport),
            dst_ip, ntohs(tcp->th_dport),
            header->len);

    } else if (ip_header->ip_p == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr*)(
            packet + ETHERNET_HEADER_SIZE + ip_header->ip_hl * 4
        );
        printf("[UDP] %s:%d -> %s:%d | len=%d bytes\n",
            src_ip, ntohs(udp->uh_sport),
            dst_ip, ntohs(udp->uh_dport),
            header->len);

    } else if (ip_header->ip_p == IPPROTO_ICMP) {
        printf("[ICMP] %s -> %s | len=%d bytes\n",
            src_ip, dst_ip, header->len);
    }
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];  // buffer pentru mesaje de eroare
    char *interface;

    // Daca nu e specificata interfata, o gasim automat
    if (argc < 2) {
        // pcap_lookupdev gaseste prima interfata disponibila
        interface = pcap_lookupdev(errbuf);
        if (interface == NULL) {
            fprintf(stderr, "Could not find interface: %s\n", errbuf);
            return 1;
        }
        printf("[*] Auto-selected interface: %s\n", interface);
    } else {
        interface = argv[1];
    }

    printf("[*] Starting packet capture on: %s\n", interface);
    printf("[*] Press Ctrl+C to stop\n\n");

    // pcap_open_live deschide interfata pentru captura
    // interface = interfata de retea
    // 65535      = snaplen (dimensiunea maxima a pachetului capturat)
    // 1          = promiscuous mode (capteaza TOT traficul, nu doar al nostru)
    // 1000       = timeout in ms
    // errbuf     = buffer pentru erori
    pcap_t *handle = pcap_open_live(interface, 65535, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open interface %s: %s\n", interface, errbuf);
        fprintf(stderr, "Try running with sudo!\n");
        return 1;
    }

    // Verificam ca interfata captureaza trafic Ethernet
    // DLT_EN10MB = Ethernet (inclusiv WiFi in modul managed)
    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Interface is not Ethernet!\n");
        pcap_close(handle);
        return 1;
    }

    // pcap_loop intra intr-un loop infinit
    // -1         = captureaza la infinit (pana la Ctrl+C)
    // packet_handler = callback apelat pentru fiecare pachet
    // NULL       = argument custom pentru callback (nu folosim)
    pcap_loop(handle, -1, packet_handler, NULL);

    // Cleanup (nu se ajunge aici in mod normal)
    pcap_close(handle);
    return 0;
}
