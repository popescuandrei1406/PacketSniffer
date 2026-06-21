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
#include <sys/time.h>

#define ETHERNET_HEADER_SIZE 14

// ============================================================
// ANSI COLOR CODES
// \033[ = escape sequence
// 0  = reset
// 1  = bold
// 3x = foreground color (30=black, 31=red, 32=green, 33=yellow,
//      34=blue, 35=magenta, 36=cyan, 37=white)
// 4x = background color
// ============================================================
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define CYAN    "\033[36m"
#define WHITE   "\033[37m"
#define BRED    "\033[1;31m"
#define BGREEN  "\033[1;32m"
#define BYELLOW "\033[1;33m"
#define BBLUE   "\033[1;34m"
#define BCYAN   "\033[1;36m"
#define BWHITE  "\033[1;37m"

// Background colors
#define BG_RED    "\033[41m"
#define BG_GREEN  "\033[42m"
#define BG_BLUE   "\033[44m"
#define BG_BLACK  "\033[40m"

// Cursor control
#define CLEAR_SCREEN "\033[H"
#define CLEAR_LINE   "\033[2K"
#define MOVE_UP(n)   printf("\033[%dA", n)

// Statistici
typedef struct {
    int total;
    int tcp, udp, icmp;
    int http, https, dns, ssh, ntp;
    int alerts;
    long total_bytes;
    time_t start_time;
} Stats;

Stats stats = {0};

// Host tracker
#define MAX_HOSTS 256
typedef struct {
    char ip[INET_ADDRSTRLEN];
    int  packets;
    int  bytes;
    int  ports[65536];
    int  port_count;
    time_t first_seen;
    int flagged;
} Host;

Host hosts[MAX_HOSTS];
int host_count = 0;

// Ultimi N pachete pentru live feed
#define LOG_SIZE 12
typedef struct {
    char line[256];
    char color[16];
} LogEntry;

LogEntry log_entries[LOG_SIZE];
int log_head = 0;

void add_log(const char *color, const char *line) {
    strncpy(log_entries[log_head].color, color, 15);
    strncpy(log_entries[log_head].line, line, 255);
    log_head = (log_head + 1) % LOG_SIZE;
}

Host* get_host(const char *ip) {
    for (int i = 0; i < host_count; i++)
        if (strcmp(hosts[i].ip, ip) == 0) return &hosts[i];
    if (host_count >= MAX_HOSTS) return NULL;
    Host *h = &hosts[host_count++];
    strncpy(h->ip, ip, INET_ADDRSTRLEN);
    h->packets = h->bytes = h->port_count = h->flagged = 0;
    h->first_seen = time(NULL);
    memset(h->ports, 0, sizeof(h->ports));
    return h;
}

// Deseneaza bara de progres colorata
void draw_bar(int value, int max, int width, const char *color) {
    int filled = max > 0 ? (value * width / max) : 0;
    if (filled > width) filled = width;
    printf("%s", color);
    for (int i = 0; i < filled; i++) printf("█");
    printf(RESET);
    for (int i = filled; i < width; i++) printf("░");
}

long long get_current_time_ms() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

// Deseneaza linie separator
void draw_separator(int width, const char *ch) {
    printf("\033[K" CYAN);
    for (int i = 0; i < width; i++) printf("%s", ch);
    printf(RESET "\n");
}

// Deseneaza header-ul
void draw_header(const char *interface) {
    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    char ts[20];
    strftime(ts, sizeof(ts), "%H:%M:%S", tm);

    long uptime = now - (stats.start_time ? stats.start_time : now);

    // Move cursor to home (top-left) to overwrite smoothly
    printf("\033[H");
    printf("\033[K" BG_BLUE BWHITE "  === PACKET SNIFFER DASHBOARD ===                                                        " RESET "\n");
    printf("\033[K" CYAN "  Interface: " BWHITE "%-15s" CYAN " Time: " BWHITE "%-10s" CYAN
           " Uptime: " BWHITE "%-6lds" CYAN " Exit: " BRED "Ctrl+C" RESET "\n",
           interface, ts, uptime);
    draw_separator(90, "═");
}

// Deseneaza panoul de statistici
void draw_stats() {
    printf("\033[K" BWHITE "  GENERAL STATS               L4 PROTOCOLS             L7 PROTOCOLS\n" RESET);
    draw_separator(90, "─");

    float mb = stats.total_bytes / 1024.0f / 1024.0f;

    // Line 1
    printf("\033[K" CYAN "  Total Pkts: " BWHITE "%-14d" RESET, stats.total);
    printf(CYAN "  TCP:  " BGREEN "%-17d" RESET, stats.tcp);
    printf(CYAN "  HTTP:  " BBLUE "%-15d" RESET "\n", stats.http);

    // Line 2
    char data_str[32];
    snprintf(data_str, sizeof(data_str), "%.2f MB", mb);
    printf("\033[K" CYAN "  Total Data: " BWHITE "%-14s" RESET, data_str);
    printf(CYAN "  UDP:  " BYELLOW "%-17d" RESET, stats.udp);
    printf(CYAN "  HTTPS: " BGREEN "%-15d" RESET "\n", stats.https);

    // Line 3
    printf("\033[K" CYAN "  Alerts:     " BRED "%-14d" RESET, stats.alerts);
    printf(CYAN "  ICMP: " MAGENTA "%-17d" RESET, stats.icmp);
    printf(CYAN "  DNS:   " BYELLOW "%-15d" RESET "\n", stats.dns);

    // Line 4
    printf("\033[K");
    printf("%-28s%-25s", "", "");
    printf(CYAN "  SSH:   " BCYAN "%-15d" RESET "\n", stats.ssh);

    // Line 5
    printf("\033[K");
    printf("%-28s%-25s", "", "");
    printf(CYAN "  NTP:   " BWHITE "%-15d" RESET "\n", stats.ntp);

    draw_separator(90, "─");
}

// Deseneaza live packet feed
void draw_live_feed() {
    printf("\033[K" BWHITE "  LIVE PACKET FEED\n" RESET);
    draw_separator(90, "─");

    for (int i = 0; i < LOG_SIZE; i++) {
        int idx = (log_head + i) % LOG_SIZE;
        printf("\033[K");
        if (strlen(log_entries[idx].line) > 0) {
            printf("%s  %s" RESET "\n",
                log_entries[idx].color,
                log_entries[idx].line);
        } else {
            printf("  \n");
        }
    }

    draw_separator(90, "─");
}

// Deseneaza top hosts cu bare de progres
void draw_top_hosts() {
    printf("\033[K" BWHITE "  TOP HOSTS\n" RESET);
    draw_separator(90, "─");

    // Gasim maxul pentru bara
    int max_packets = 1;
    for (int i = 0; i < host_count; i++)
        if (hosts[i].packets > max_packets)
            max_packets = hosts[i].packets;

    // Sorteaza simplu
    for (int i = 0; i < host_count - 1; i++)
        for (int j = 0; j < host_count - i - 1; j++)
            if (hosts[j].packets < hosts[j+1].packets) {
                Host tmp = hosts[j];
                hosts[j] = hosts[j+1];
                hosts[j+1] = tmp;
            }

    int show = host_count < 5 ? host_count : 5;
    for (int i = 0; i < show; i++) {
        printf("\033[K");
        printf(CYAN "  %-20s " RESET, hosts[i].ip);
        draw_bar(hosts[i].packets, max_packets, 30,
                 hosts[i].flagged ? RED : GREEN);
        printf(BWHITE " %4d pkts" RESET "\n", hosts[i].packets);
    }
    for (int i = show; i < 5; i++) {
        printf("\033[K  \n");
    }

    draw_separator(90, "═");
}

// Redeseneaza tot dashboard-ul
void redraw(const char *interface) {
    draw_header(interface);
    draw_stats();
    draw_live_feed();
    draw_top_hosts();
    fflush(stdout);
}

// Port scan detection
#define SCAN_THRESHOLD 15
#define SCAN_WINDOW    5

void check_port_scan(Host *h, const char *ip, int dport) {
    time_t now = time(NULL);
    if (now - h->first_seen > SCAN_WINDOW) {
        memset(h->ports, 0, sizeof(h->ports));
        h->port_count = 0;
        h->first_seen = now;
        h->flagged = 0;
    }
    if (dport >= 0 && dport < 65536 && !h->ports[dport]) {
        h->ports[dport] = 1;
        h->port_count++;
    }
    if (h->port_count >= SCAN_THRESHOLD && !h->flagged) {
        h->flagged = 1;
        stats.alerts++;
        char alert[256];
        snprintf(alert, sizeof(alert),
            BRED "[ALERT] PORT SCAN from %s — %d ports in %lds!" RESET,
            ip, h->port_count, (long)(now - h->first_seen));
        add_log(BRED, alert);
    }
}

static char current_iface[64] = "eth0";
int packet_num = 0;

void packet_handler(u_char *args,
                    const struct pcap_pkthdr *header,
                    const u_char *packet) {

    if (stats.start_time == 0) stats.start_time = time(NULL);

    stats.total++;
    stats.total_bytes += header->len;
    packet_num++;

    struct ip *iph = (struct ip*)(packet + ETHERNET_HEADER_SIZE);
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &iph->ip_src, src, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &iph->ip_dst, dst, INET_ADDRSTRLEN);

    time_t t = header->ts.tv_sec;
    struct tm *tm = localtime(&t);
    char ts[10];
    strftime(ts, sizeof(ts), "%H:%M:%S", tm);

    Host *h = get_host(src);
    if (h) { h->packets++; h->bytes += header->len; }

    char log_line[256];
    const char *color = WHITE;

    if (iph->ip_p == IPPROTO_TCP) {
        stats.tcp++;
        struct tcphdr *tcp = (struct tcphdr*)(
            packet + ETHERNET_HEADER_SIZE + iph->ip_hl * 4);
        int sp = ntohs(tcp->th_sport);
        int dp = ntohs(tcp->th_dport);

        const char *proto = "TCP";
        color = WHITE;
        if (dp==80||sp==80)   { proto="HTTP";  stats.http++;  color=BBLUE;   }
        if (dp==443||sp==443) { proto="HTTPS"; stats.https++; color=BGREEN;  }
        if (dp==22||sp==22)   { proto="SSH";   stats.ssh++;   color=BYELLOW; }

        // Detectie TLS din payload
        int ihl = iph->ip_hl * 4;
        int thl = tcp->th_off * 4;
        const u_char *pl = packet + ETHERNET_HEADER_SIZE + ihl + thl;
        int plen = header->len - ETHERNET_HEADER_SIZE - ihl - thl;
        if (plen > 0 && pl[0] == 0x16 && pl[1] == 0x03)
            { proto = "TLS"; color = BCYAN; }

        char flags[8] = "";
        if (tcp->th_flags & TH_SYN)  strcat(flags, "S");
        if (tcp->th_flags & TH_ACK)  strcat(flags, "A");
        if (tcp->th_flags & TH_FIN)  strcat(flags, "F");
        if (tcp->th_flags & TH_RST)  strcat(flags, "R");
        if (tcp->th_flags & TH_PUSH) strcat(flags, "P");
        if (!strlen(flags)) strcpy(flags, ".");

        snprintf(log_line, sizeof(log_line),
            "[%s][#%d][%-5s] %s:%d -> %s:%d [%s] %dB",
            ts, packet_num, proto, src, sp, dst, dp, flags, header->len);

        if (h && (tcp->th_flags & TH_SYN) && !(tcp->th_flags & TH_ACK))
            check_port_scan(h, src, dp);

        // Porta suspecte
        int suspicious[] = {4444, 1337, 31337, 8888, 9999, 0};
        for (int i = 0; suspicious[i]; i++) {
            if (dp == suspicious[i] || sp == suspicious[i]) {
                stats.alerts++;
                color = BRED;
                char al[128];
                snprintf(al, sizeof(al),
                    "[ALERT] SUSPICIOUS PORT %d from %s!", suspicious[i], src);
                add_log(BRED, al);
            }
        }

    } else if (iph->ip_p == IPPROTO_UDP) {
        stats.udp++;
        struct udphdr *udp = (struct udphdr*)(
            packet + ETHERNET_HEADER_SIZE + iph->ip_hl * 4);
        int sp = ntohs(udp->uh_sport);
        int dp = ntohs(udp->uh_dport);

        const char *proto = "UDP";
        color = YELLOW;
        if (dp==53||sp==53)   { proto="DNS";  stats.dns++; color=BYELLOW; }
        if (dp==123||sp==123) { proto="NTP";  color=CYAN;  }
        if (dp==1900)         { proto="SSDP"; color=WHITE; }
        if (dp==5353)         { proto="mDNS"; color=WHITE; }

        snprintf(log_line, sizeof(log_line),
            "[%s][#%d][%-5s] %s:%d -> %s:%d | %dB",
            ts, packet_num, proto, src, sp, dst, dp, header->len);

        if ((dp==53||sp==53) && header->len > 200) {
            stats.alerts++;
            char al[128];
            snprintf(al, sizeof(al),
                "[ALERT] DNS TUNNELING? Large DNS packet %dB from %s",
                header->len, src);
            add_log(BRED, al);
        }

    } else if (iph->ip_p == IPPROTO_ICMP) {
        stats.icmp++;
        color = MAGENTA;
        snprintf(log_line, sizeof(log_line),
            "[%s][#%d][ICMP ] %s -> %s | %dB",
            ts, packet_num, src, dst, header->len);
    } else {
        return;
    }

    add_log(color, log_line);

    // Redraw at most every 100ms
    static long long last_redraw = 0;
    long long now = get_current_time_ms();
    if (now - last_redraw >= 100) {
        redraw(current_iface);
        last_redraw = now;
    }
}

void sigint_handler(int sig) {
    printf("\033[?25h"); // Restore cursor
    printf(CLEAR_SCREEN);
    printf(BGREEN "\n  Capture stopped. Final stats:\n" RESET);
    printf(CYAN "  Total packets: " BWHITE "%d\n" RESET, stats.total);
    printf(CYAN "  Total data:    " BWHITE "%.2f MB\n" RESET,
           stats.total_bytes / 1024.0f / 1024.0f);
    printf(CYAN "  Alerts:        " BRED "%d\n" RESET, stats.alerts);
    exit(0);
}

int main(int argc, char *argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    char *interface = "eth0";
    char *read_file = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i+1 < argc)
            interface = argv[++i];
        else if (strcmp(argv[i], "-r") == 0 && i+1 < argc)
            read_file = argv[++i];
    }

    strncpy(current_iface, interface, 63);
    signal(SIGINT, sigint_handler);

    // Initializeaza log entries goale
    memset(log_entries, 0, sizeof(log_entries));

    // Clear screen and hide cursor
    printf("\033[2J\033[H\033[?25l");
    fflush(stdout);

    if (read_file) {
        strncpy(current_iface, read_file, 63);
        pcap_t *fp = pcap_open_offline(read_file, errbuf);
        if (!fp) {
            printf("\033[?25h"); // Restore cursor
            fprintf(stderr, "Error: %s\n", errbuf);
            return 1;
        }
        pcap_loop(fp, -1, packet_handler, NULL);
        pcap_close(fp);
        
        // Final redraw
        redraw(current_iface);
        
        printf("\033[?25h"); // Restore cursor
        printf("\nPress Enter to exit...");
        fflush(stdout);
        getchar();
        return 0;
    }

    pcap_t *handle = pcap_open_live(interface, 65535, 1, 1000, errbuf);
    if (!handle) {
        printf("\033[?25h"); // Restore cursor
        fprintf(stderr, RED "Error: %s\n" RESET, errbuf);
        fprintf(stderr, YELLOW "Try: sudo ./sniffer -i eth0\n" RESET);
        return 1;
    }

    redraw(interface);
    pcap_loop(handle, -1, packet_handler, NULL);
    pcap_close(handle);
    printf("\033[?25h"); // Restore cursor
    return 0;
}
