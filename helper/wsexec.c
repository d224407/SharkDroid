/*
 * wsexec - tiny privileged launcher for SharkDroid.
 *
 * Runs as root (started by the app via `su -c '<nativeLibraryDir>/libwsexec.so'`).
 * The command string given to su is a constant path controlled by the package
 * manager; ALL user-controlled data (interface name, capture filter) is passed
 * on stdin as NUL-separated tokens and is never interpreted by a shell.
 * After validation the request is executed with execv() with a fixed argv.
 *
 * Request format on stdin:  "WSX1\0<cmd>\0<argc>\0<arg1>\0...<argN>\0"
 *   id                          -> prints uid/selinux context
 *   list                        -> prints interface table (one line per iface)
 *   pcaplist                    -> exec dumpcap -D
 *   capture <iface> <filter> <snaplen> [uid]
 *                               -> fork/exec dumpcap -i IF [-f FILTER] -s N -w - -n -q
 *                                  pcapng goes to stdout; the capture is stopped with
 *                                  SIGTERM when stdin reaches EOF or a 'q' byte arrives.
 *                                  With a uid, only packets of sockets owned by that uid
 *                                  are passed on (resolved through netlink sock_diag).
 *   hook <package> <spawn|attach> <agent.js> <opts> <renames>
 *                               -> with <renames> non-empty: exec libfridapatch.so, which
 *                                  renames the libfridahost.so thread names listed in
 *                                  <renames> with LIEF (same-length only), writes the
 *                                  patched image to the root-owned
 *                                  /data/local/tmp/.sharkdroid-fridahost (same directory as
 *                                  our own TMPDIR/HOME, so it keeps the linker namespace
 *                                  libart.so needs) and re-execs it from there. With
 *                                  <renames> empty: fridapatch is skipped entirely and
 *                                  libfridahost.so is exec'd directly (no parse/rewrite
 *                                  round-trip, so no added latency on "attach"). opts is a
 *                                  comma list of scan,socket, renames is a comma list of
 *                                  gum-js-loop,gmain,gdbus (both may be empty); stdout is
 *                                  the TLS key log stream; stopped like a capture.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <sys/socket.h>
#include <stdint.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_REQ    8192
#define MAX_TOKENS 16
#define MAX_FILTER 2048

static char self_dir[PATH_MAX];
static char dumpcap_path[PATH_MAX];
static char frida_path[PATH_MAX];
static char fridapatch_path[PATH_MAX];

static void die(const char *msg) {
    fprintf(stderr, "wsexec: %s\n", msg);
    exit(2);
}

static int valid_ifname(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= IFNAMSIZ) return 0;
    if (s[0] == '-' || s[0] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.'))
            return 0;
    }
    return 1;
}

static int iface_exists(const char *s) {
    char p[PATH_MAX];
    struct stat st;
    if (strcmp(s, "any") == 0) return 1;
    snprintf(p, sizeof p, "/sys/class/net/%s", s);
    return stat(p, &st) == 0;
}

static int valid_filter(const char *s) {
    size_t n = strlen(s);
    if (n > MAX_FILTER) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0; /* BPF syntax is printable ASCII */
    }
    return 1;
}

static int valid_snaplen(const char *s, long *out) {
    char *end;
    if (!*s || strlen(s) > 6) return 0;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return 0;
    long v = strtol(s, &end, 10);
    if (*end || v < 64 || v > 262144) return 0;
    *out = v;
    return 1;
}

static int valid_uid(const char *s, long *out) {
    char *end;
    if (!*s || strlen(s) > 10) return 0;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return 0;
    long v = strtol(s, &end, 10);
    if (*end || v < 10000) return 0; /* app uids only: never system/root traffic */
    *out = v;
    return 1;
}

/* Only execute binaries that live next to us, are regular files, not writable by
 * group/other and owned by root or system (i.e. installed by the package manager). */
static void check_binary(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) die("binary not found next to helper");
    if (!S_ISREG(st.st_mode)) die("binary is not a regular file");
    if (st.st_mode & (S_IWGRP | S_IWOTH)) die("binary is group/world writable; refusing");
    if (st.st_uid != 0 && st.st_uid != 1000) die("binary has unexpected owner; refusing");
}

static void read_sys(const char *ifn, const char *attr, char *buf, size_t len) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "/sys/class/net/%s/%s", ifn, attr);
    buf[0] = 0;
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t r = read(fd, buf, len - 1);
    close(fd);
    if (r <= 0) { buf[0] = 0; return; }
    buf[r] = 0;
    for (ssize_t i = 0; i < r; i++) if (buf[i] == '\n' || buf[i] == '\t') { buf[i] = 0; break; }
}

static int cmd_list(void) {
    DIR *d = opendir("/sys/class/net");
    if (!d) { perror("opendir /sys/class/net"); return 1; }
    struct ifaddrs *ifa = NULL;
    getifaddrs(&ifa);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || !valid_ifname(de->d_name)) continue;
        char type[32], oper[32], flags[32], carrier[8], p[PATH_MAX];
        struct stat st;
        read_sys(de->d_name, "type", type, sizeof type);
        read_sys(de->d_name, "operstate", oper, sizeof oper);
        read_sys(de->d_name, "flags", flags, sizeof flags);
        read_sys(de->d_name, "carrier", carrier, sizeof carrier);
        snprintf(p, sizeof p, "/sys/class/net/%s/wireless", de->d_name);
        int wl = stat(p, &st) == 0;
        snprintf(p, sizeof p, "/sys/class/net/%s/phy80211", de->d_name);
        wl |= stat(p, &st) == 0;
        /* IF <tab> name type operstate flags carrier wireless addrs(comma-separated) */
        printf("IF\t%s\t%s\t%s\t%s\t%s\t%d\t", de->d_name, type, oper, flags, carrier, wl);
        int first = 1;
        for (struct ifaddrs *a = ifa; a; a = a->ifa_next) {
            if (!a->ifa_addr || !a->ifa_name || strcmp(a->ifa_name, de->d_name) != 0) continue;
            char buf[INET6_ADDRSTRLEN] = {0};
            if (a->ifa_addr->sa_family == AF_INET)
                inet_ntop(AF_INET, &((struct sockaddr_in *)a->ifa_addr)->sin_addr, buf, sizeof buf);
            else if (a->ifa_addr->sa_family == AF_INET6)
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr, buf, sizeof buf);
            else continue;
            printf("%s%s", first ? "" : ",", buf);
            first = 0;
        }
        printf("\n");
    }
    closedir(d);
    if (ifa) freeifaddrs(ifa);
    return 0;
}


/* ---------------------------------------------------------------- per-uid filter */

#define CACHE_SZ 4096
struct cent { uint8_t fam, proto, a[16], b[16]; uint16_t pa, pb; int32_t uid; time_t at; uint8_t used; };
static struct cent cache[CACHE_SZ];

static uint32_t hash_tuple(uint8_t fam, uint8_t proto, const uint8_t *a, uint16_t pa, const uint8_t *b, uint16_t pb) {
    uint32_t h = 2166136261u ^ fam ^ ((uint32_t)proto << 8);
    for (int i = 0; i < 16; i++) { h = (h ^ a[i]) * 16777619u; h = (h ^ b[i]) * 16777619u; }
    h = (h ^ pa) * 16777619u; h = (h ^ pb) * 16777619u;
    return h;
}

static int diag_query(int nl, uint8_t fam, uint8_t proto, const uint8_t *src, uint16_t sp, const uint8_t *dst, uint16_t dp, int *uid) {
    struct { struct nlmsghdr nlh; struct inet_diag_req_v2 req; } r;
    memset(&r, 0, sizeof r);
    r.nlh.nlmsg_len = sizeof r;
    r.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    r.nlh.nlmsg_flags = NLM_F_REQUEST;
    r.req.sdiag_family = fam;
    r.req.sdiag_protocol = proto;
    r.req.idiag_states = 0xffffffffu;
    r.req.id.idiag_sport = htons(sp);
    r.req.id.idiag_dport = htons(dp);
    memcpy(r.req.id.idiag_src, src, fam == AF_INET ? 4 : 16);
    memcpy(r.req.id.idiag_dst, dst, fam == AF_INET ? 4 : 16);
    r.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    r.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    if (send(nl, &r, sizeof r, 0) < 0) return -1;
    char buf[2048];
    ssize_t n = recv(nl, buf, sizeof buf, 0);
    if (n < (ssize_t)sizeof(struct nlmsghdr)) return -1;
    struct nlmsghdr *h = (struct nlmsghdr *)buf;
    if (!NLMSG_OK(h, (size_t)n) || h->nlmsg_type == NLMSG_ERROR) return -1;
    if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY) return -1;
    struct inet_diag_msg *m = NLMSG_DATA(h);
    if (m->idiag_state == 6) return -1; /* TIME_WAIT reports uid 0: not authoritative */
    *uid = (int)m->idiag_uid;
    return 0;
}

/* Sockets bound to [port] with no peer (unconnected UDP): the exact lookup can miss them on some kernels.
 * Dumps the table filtered by local port and takes the first socket bound to [local] or to the wildcard. */
static int diag_dump_port(int nl, uint8_t fam, uint8_t proto, const uint8_t *local, uint16_t port, int *uid) {
    static uint32_t seq;
    struct { struct nlmsghdr nlh; struct inet_diag_req_v2 req; } r;
    memset(&r, 0, sizeof r);
    r.nlh.nlmsg_len = sizeof r;
    r.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    r.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    r.nlh.nlmsg_seq = ++seq;
    r.req.sdiag_family = fam;
    r.req.sdiag_protocol = proto;
    r.req.idiag_states = 0xffffffffu;
    r.req.id.idiag_sport = htons(port);
    r.req.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    r.req.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    if (send(nl, &r, sizeof r, 0) < 0) return -1;
    size_t alen = fam == AF_INET ? 4 : 16;
    static const uint8_t zero[16];
    int found = -1;
    for (int round = 0; round < 64; round++) {
        char buf[16384];
        ssize_t n = recv(nl, buf, sizeof buf, 0);
        if (n <= 0) break;
        int left = (int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_seq != seq) continue;
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) goto done;
            if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || found >= 0) continue;
            struct inet_diag_msg *m = NLMSG_DATA(h);
            if (m->id.idiag_sport != htons(port) || m->idiag_state == 6) continue;
            if (!memcmp(m->id.idiag_src, zero, alen) || !memcmp(m->id.idiag_src, local, alen)) found = (int)m->idiag_uid;
        }
    }
done:
    if (found < 0) return -1;
    *uid = found;
    return 0;
}

static void map_v4(uint8_t *out, const uint8_t *v4) {
    memset(out, 0, 16);
    out[10] = out[11] = 0xff;
    memcpy(out + 12, v4, 4);
}

/* Exact lookup in either direction. */
static int diag_pair(int nl, uint8_t fam, uint8_t proto, const uint8_t *src, uint16_t sp, const uint8_t *dst, uint16_t dp, int *uid) {
    return diag_query(nl, fam, proto, src, sp, dst, dp, uid) == 0 || diag_query(nl, fam, proto, dst, dp, src, sp, uid) == 0 ? 0 : -1;
}

static int resolve_uid(int nl, uint8_t fam, uint8_t proto, const uint8_t *src, uint16_t sp, const uint8_t *dst, uint16_t dp) {
    int uid = -1;
    if (diag_pair(nl, fam, proto, src, sp, dst, dp, &uid) == 0) return uid;
    uint8_t ms[16], md[16];
    if (fam == AF_INET) { /* dual-stack AF_INET6 sockets carry IPv4 as v4-mapped addresses */
        map_v4(ms, src); map_v4(md, dst);
        if (diag_pair(nl, AF_INET6, proto, ms, sp, md, dp, &uid) == 0) return uid;
    }
    if (proto == IPPROTO_UDP) {
        if (diag_dump_port(nl, fam, proto, src, sp, &uid) == 0 || diag_dump_port(nl, fam, proto, dst, dp, &uid) == 0) return uid;
        if (fam == AF_INET &&
            (diag_dump_port(nl, AF_INET6, proto, ms, sp, &uid) == 0 || diag_dump_port(nl, AF_INET6, proto, md, dp, &uid) == 0))
            return uid;
    }
    return -1;
}

/* Owner uid of the socket behind a packet's 5-tuple, or -1 when unknown. */
static int lookup_uid(int nl, uint8_t fam, uint8_t proto, const uint8_t *src, uint16_t sp, const uint8_t *dst, uint16_t dp) {
    uint32_t idx = hash_tuple(fam, proto, src, sp, dst, dp) % CACHE_SZ;
    struct cent *c = &cache[idx];
    time_t now = time(NULL);
    if (c->used && c->fam == fam && c->proto == proto && c->pa == sp && c->pb == dp &&
        !memcmp(c->a, src, 16) && !memcmp(c->b, dst, 16) && (c->uid >= 0 || now - c->at < 1))
        return c->uid;
    int uid = resolve_uid(nl, fam, proto, src, sp, dst, dp);
    uint32_t ridx = hash_tuple(fam, proto, dst, dp, src, sp) % CACHE_SZ;
    for (int k = 0; k < 2; k++) {
        struct cent *e = k ? &cache[ridx] : c;
        memset(e, 0, sizeof *e);
        e->used = 1; e->fam = fam; e->proto = proto; e->uid = uid; e->at = now;
        memcpy(e->a, k ? dst : src, 16); memcpy(e->b, k ? src : dst, 16);
        e->pa = k ? dp : sp; e->pb = k ? sp : dp;
        if (uid < 0) break;
    }
    return uid;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t le32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* Decide whether the captured frame belongs to [uid]. */
static int frame_matches(int nl, int linktype, const uint8_t *d, size_t len, int uid) {
    size_t off = 0;
    unsigned ethertype = 0;
    switch (linktype) {
    case 1:   /* Ethernet */
        if (len < 14) return 0;
        ethertype = rd16(d + 12); off = 14;
        if (ethertype == 0x8100 && len >= 18) { ethertype = rd16(d + 16); off = 18; }
        break;
    case 101: case 12: case 14: /* raw IP */
        if (len < 1) return 0;
        ethertype = (d[0] >> 4) == 4 ? 0x0800 : (d[0] >> 4) == 6 ? 0x86dd : 0;
        break;
    case 113: /* Linux cooked */
        if (len < 16) return 0;
        ethertype = rd16(d + 14); off = 16;
        break;
    case 276: /* Linux cooked v2 */
        if (len < 20) return 0;
        ethertype = rd16(d); off = 20;
        break;
    default:
        return 0;
    }
    const uint8_t *ip = d + off;
    size_t il = len - off;
    uint8_t fam, proto, a[16] = {0}, b[16] = {0};
    size_t hl;
    if (ethertype == 0x0800 && il >= 20 && (ip[0] >> 4) == 4) {
        hl = (size_t)(ip[0] & 15) * 4;
        if (hl < 20 || il < hl + 4 || (rd16(ip + 6) & 0x1fff) != 0) return 0;
        fam = AF_INET; proto = ip[9];
        memcpy(a, ip + 12, 4); memcpy(b, ip + 16, 4);
    } else if (ethertype == 0x86dd && il >= 44 && (ip[0] >> 4) == 6) {
        hl = 40; fam = AF_INET6; proto = ip[6];
        memcpy(a, ip + 8, 16); memcpy(b, ip + 24, 16);
    } else {
        return 0;
    }
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return 0;
    uint16_t sp = rd16(ip + hl), dp = rd16(ip + hl + 2);
    return lookup_uid(nl, fam, proto, a, sp, b, dp) == uid;
}

static int write_all(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        p += w; n -= (size_t)w;
    }
    return 0;
}

#define MAX_BLOCK (2u * 1024 * 1024)
#define MAX_IDB 64

/* pcapng block filter: copies every block except packets that do not belong to uid. */
static int filter_blocks(int in, int out, int uid, int stdin_fd, pid_t child) {
    int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (nl < 0) die("sock_diag netlink socket failed");
    struct timeval rcv_to = { 1, 0 };
    setsockopt(nl, SOL_SOCKET, SO_RCVTIMEO, &rcv_to, sizeof rcv_to);
    uint8_t *buf = malloc(MAX_BLOCK + 65536);
    if (!buf) die("out of memory");
    size_t len = 0;
    int idb_lt[MAX_IDB] = {0}, nidb = 0, stopping = 0, eof = 0;
    time_t stop_at = 0;
    while (!eof || len > 0) {
        /* parse what we have */
        while (len >= 8) {
            uint32_t type = le32(buf), total = le32(buf + 4);
            if (total < 12 || total > MAX_BLOCK || (total & 3)) die("corrupt pcapng stream");
            if (len < total) break;
            int keep = 1;
            if (type == 1 && total >= 16 && nidb < MAX_IDB) idb_lt[nidb++] = buf[8] | buf[9] << 8;
            else if (type == 6 && total >= 32) {
                uint32_t ifid = le32(buf + 8), cap = le32(buf + 20);
                if (cap > total - 32) cap = total - 32;
                keep = ifid < (uint32_t)nidb && frame_matches(nl, idb_lt[ifid], buf + 28, cap, uid);
            } else if (type == 2 || type == 3) keep = 0;
            if (keep && write_all(out, buf, total) < 0) return 1;
            memmove(buf, buf + total, len - total);
            len -= total;
        }
        if (eof) break;
        struct pollfd pf[2] = { { .fd = in, .events = POLLIN }, { .fd = stdin_fd, .events = stopping ? 0 : POLLIN } };
        int pr = poll(pf, 2, 500);
        if (stopping && time(NULL) - stop_at > 4) kill(child, SIGKILL);
        if (pr > 0 && (pf[1].revents & (POLLIN | POLLHUP)) && !stopping) {
            char c[64];
            ssize_t r = read(stdin_fd, c, sizeof c);
            int q = (r <= 0);
            for (ssize_t k = 0; k < r; k++) if (c[k] == 'q') q = 1;
            if (q) { kill(child, SIGTERM); stopping = 1; stop_at = time(NULL); }
        }
        if (pr > 0 && (pf[0].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(in, buf + len, MAX_BLOCK + 65536 - len);
            if (r > 0) len += (size_t)r; else if (r == 0) eof = 1;
        }
    }
    free(buf);
    return 0;
}

/* Run a child with stdout to our stdout (or through [filter_uid] >= 0), stop on 'q' / EOF on stdin. */
static int run_child(const char *path, const char *const *argv, int filter_uid) {
    int pfd[2] = { -1, -1 };
    if (filter_uid >= 0 && pipe2(pfd, O_CLOEXEC) != 0) die("pipe failed");
    pid_t pid = fork();
    if (pid < 0) die("fork failed");
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        int nul = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nul >= 0) dup2(nul, 0);
        if (filter_uid >= 0) dup2(pfd[1], 1);
        execv(path, (char *const *)argv);
        perror("wsexec: execv");
        _exit(127);
    }
    signal(SIGPIPE, SIG_IGN);
    int status = 0;
    if (filter_uid >= 0) {
        close(pfd[1]);
        filter_blocks(pfd[0], 1, filter_uid, 0, pid);
        close(pfd[0]);
        waitpid(pid, &status, 0);
    } else {
        int stopping = 0;
        time_t stop_at = 0;
        for (;;) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) break;
            if (stopping && time(NULL) - stop_at > 4) kill(pid, SIGKILL);
            struct pollfd pfd0 = { .fd = 0, .events = POLLIN };
            int pr = poll(&pfd0, 1, stopping ? 200 : 500);
            if (pr > 0 && !stopping) {
                char c[64];
                ssize_t r = read(0, c, sizeof c);
                int q = (r <= 0);
                for (ssize_t k = 0; k < r; k++) if (c[k] == 'q') q = 1;
                if (q) { kill(pid, SIGTERM); stopping = 1; stop_at = time(NULL); }
            }
        }
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

static int cmd_capture(char **tok, int ntok) {
    if (ntok != 5 && ntok != 6) die("capture: bad argument count");
    const char *ifn = tok[2], *filter = tok[3];
    long snap, uid = -1;
    if (!valid_ifname(ifn) || !iface_exists(ifn)) die("capture: invalid interface name");
    if (!valid_filter(filter)) die("capture: invalid capture filter (printable ASCII only, max 2048)");
    if (!valid_snaplen(tok[4], &snap)) die("capture: invalid snaplen");
    if (ntok == 6 && !valid_uid(tok[5], &uid)) die("capture: invalid uid");
    check_binary(dumpcap_path);

    char snapbuf[16];
    snprintf(snapbuf, sizeof snapbuf, "%ld", snap);
    const char *argv[16];
    int i = 0;
    argv[i++] = dumpcap_path; /* full path as argv[0] */
    argv[i++] = "-i"; argv[i++] = ifn;
    if (filter[0]) { argv[i++] = "-f"; argv[i++] = filter; }
    argv[i++] = "-s"; argv[i++] = snapbuf;
    argv[i++] = "-F"; argv[i++] = "pcapng";
    argv[i++] = "-q";
    argv[i++] = "-w"; argv[i++] = "-";
    argv[i] = NULL;
    return run_child(dumpcap_path, argv, (int)uid);
}

static int valid_pkg(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 200 || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.')) return 0;
    }
    return 1;
}

/* Agent script: absolute path inside an app data directory, regular file, no traversal. */
static int valid_agent(const char *s) {
    size_t n = strlen(s);
    if (n < 8 || n > 400) return 0;
    if (strncmp(s, "/data/data/", 11) != 0 && strncmp(s, "/data/user/", 11) != 0) return 0;
    if (strstr(s, "..") || strstr(s, "//")) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '/' || c == '-')) return 0;
    }
    struct stat st;
    return lstat(s, &st) == 0 && S_ISREG(st.st_mode);
}

/* The Frida host runs ART in-process and needs the Android runtime paths. They come from the
 * system-owned classpath exports, never from the caller's environment. */
static const char *const ART_VARS[] = { "BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH", "SYSTEMSERVERCLASSPATH",
    "STANDALONE_SYSTEMSERVER_JARS", NULL };

static size_t slurp(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t len = 0;
    ssize_t r;
    while (len < cap - 1 && (r = read(fd, buf + len, cap - 1 - len)) > 0) len += (size_t)r;
    close(fd);
    buf[len] = 0;
    return len;
}

static void set_art_var(const char *name, size_t n, const char *value) {
    for (int i = 0; ART_VARS[i]; i++)
        if (strlen(ART_VARS[i]) == n && !strncmp(name, ART_VARS[i], n)) setenv(ART_VARS[i], value, 1);
}

static void import_android_env(void) {
    static char buf[262144];
    setenv("ANDROID_ART_ROOT", "/apex/com.android.art", 1);
    setenv("ANDROID_I18N_ROOT", "/apex/com.android.i18n", 1);
    setenv("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata", 1);
    setenv("ANDROID_RUNTIME_ROOT", "/apex/com.android.runtime", 1);
    if (slurp("/data/system/environ/classpath", buf, sizeof buf)) {
        for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
            if (strncmp(line, "export ", 7)) continue;
            char *name = line + 7, *sp = strchr(name, ' ');
            if (sp) { *sp = 0; set_art_var(name, strlen(name), sp + 1); }
        }
    }
}

/* PID of the app's main process (cmdline equals the package name), or 0. */
static int find_app_pid(const char *pkg) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        char p[320], cmd[256];
        snprintf(p, sizeof p, "/proc/%s/cmdline", e->d_name);
        if (slurp(p, cmd, sizeof cmd) && !strcmp(cmd, pkg)) found = atoi(e->d_name);
    }
    closedir(d);
    return found;
}

/* Waits until the app runs; returns 0 when asked to stop (q or EOF on stdin) or on timeout. */
static int wait_for_app(const char *pkg) {
    printf("S waiting for app\n");
    fflush(stdout);
    for (int i = 0; i < 240; i++) {
        int pid = find_app_pid(pkg);
        if (pid) return pid;
        struct pollfd p0 = { .fd = 0, .events = POLLIN };
        if (poll(&p0, 1, 500) > 0) {
            char c[64];
            ssize_t r = read(0, c, sizeof c);
            int q = (r <= 0);
            for (ssize_t k = 0; k < r; k++) if (c[k] == 'q') q = 1;
            if (q) return 0;
        }
    }
    return 0;
}

/* Host options: comma-separated, each one of the known names. */
static int valid_hook_opts(const char *s) {
    char buf[64];
    if (strlen(s) >= sizeof buf) return 0;
    strcpy(buf, s);
    for (char *t = strtok(buf, ","); t; t = strtok(NULL, ","))
        if (strcmp(t, "scan") && strcmp(t, "socket")) return 0;
    return 1;
}

/* Which fridapatch renames to apply: comma-separated, each one of the names fridapatch.cpp
 * knows about, or empty to disable fridapatch entirely for this hook. Checked here too
 * (fridapatch re-checks its own list) so an unexpected token is rejected before we ever
 * exec anything. */
static int valid_renames(const char *s) {
    char buf[64];
    if (strlen(s) >= sizeof buf) return 0;
    if (!s[0]) return 1;
    strcpy(buf, s);
    for (char *t = strtok(buf, ","); t; t = strtok(NULL, ","))
        if (strcmp(t, "gum-js-loop") && strcmp(t, "gmain") && strcmp(t, "gdbus")) return 0;
    return 1;
}

static int cmd_hook(char **tok, int ntok) {
    if (ntok != 7) die("hook: bad argument count");
    const char *pkg = tok[2], *mode = tok[3], *agent = tok[4], *opts = tok[5], *renames = tok[6];
    if (!valid_pkg(pkg)) die("hook: invalid package name");
    if (strcmp(mode, "spawn") && strcmp(mode, "attach")) die("hook: invalid mode");
    if (!valid_agent(agent)) die("hook: invalid agent path");
    if (!valid_hook_opts(opts)) die("hook: invalid options");
    if (!valid_renames(renames)) die("hook: invalid renames");
    check_binary(frida_path);
    /* With no renames selected there is nothing for fridapatch to do, so skip it
     * entirely instead of parsing+rewriting the whole ELF for zero hits:
     * that round-trip is real added latency (worse the bigger libfridahost.so is),
     * and on "attach" it can by itself be enough to blow Frida's own handshake
     * timeout and produce the exact same "Error sending data: Broken pipe" a bad
     * rename does. Also what "all 3 Settings switches off" should be tested as: if
     * hooking still breaks with fridapatch out of the picture entirely, the cause
     * is elsewhere, not fridapatch. */
    int use_patch = renames[0] != '\0';
    if (use_patch) check_binary(fridapatch_path);
    /* The host needs a writable temp dir and the Android runtime paths that clearenv() removed. */
    setenv("TMPDIR", "/data/local/tmp", 1);
    setenv("ANDROID_ROOT", "/system", 1);
    setenv("ANDROID_DATA", "/data", 1);
    import_android_env();
    if (!getenv("BOOTCLASSPATH")) fprintf(stderr, "hook: BOOTCLASSPATH not found\n");
    /* fridapatch re-execs libfridahost.so after an in-memory LIEF rename pass (see
     * fridapatch.cpp); argv[1] is the trusted binary to patch, argv[2] is the comma
     * list of renames to apply, argv[3] is a plain placeholder for fridahost's own
     * argv[0] (fridahost ignores it), and the rest is forwarded unchanged. With no
     * renames selected we exec frida_path directly instead, with a real argv[0]. */
    const char *prog = use_patch ? fridapatch_path : frida_path;
    if (!strcmp(mode, "spawn")) {
        const char *argv_patch[] = { fridapatch_path, frida_path, renames, "fridahost", "--mode", "spawn",
            "--package", pkg, "--agent", agent, "--opts", opts, NULL };
        const char *argv_direct[] = { "fridahost", "--mode", "spawn",
            "--package", pkg, "--agent", agent, "--opts", opts, NULL };
        return run_child(prog, use_patch ? argv_patch : argv_direct, -1);
    }
    int pid = wait_for_app(pkg);
    if (!pid) { fprintf(stderr, "hook: app did not start\n"); return 3; }
    char pidbuf[16];
    snprintf(pidbuf, sizeof pidbuf, "%d", pid);
    const char *argv_patch[] = { fridapatch_path, frida_path, renames, "fridahost", "--mode", "attach",
        "--pid", pidbuf, "--agent", agent, "--opts", opts, NULL };
    const char *argv_direct[] = { "fridahost", "--mode", "attach",
        "--pid", pidbuf, "--agent", agent, "--opts", opts, NULL };
    return run_child(prog, use_patch ? argv_patch : argv_direct, -1);
}

int main(void) {
    umask(077);
    /* Minimal, known environment for anything we exec as root. */
    clearenv();
    setenv("PATH", "/system/bin", 1);
    setenv("HOME", "/data/local/tmp", 1);

    ssize_t n = readlink("/proc/self/exe", self_dir, sizeof self_dir - 1);
    if (n <= 0) die("readlink /proc/self/exe failed");
    self_dir[n] = 0;
    char *slash = strrchr(self_dir, '/');
    if (!slash) die("bad self path");
    *slash = 0;
    snprintf(dumpcap_path, sizeof dumpcap_path, "%s/libdumpcap.so", self_dir);
    snprintf(frida_path, sizeof frida_path, "%s/libfridahost.so", self_dir);
    snprintf(fridapatch_path, sizeof fridapatch_path, "%s/libfridapatch.so", self_dir);

    /* Read request: "WSX1\0<cmd>\0<argc>\0<arg>\0..." (exactly argc args, which may be
     * empty strings). Read byte-wise so that we never consume the stop byte that may
     * follow the request. */
    static char req[MAX_REQ];
    size_t len = 0;
    char *tok[MAX_TOKENS];
    int ntok = 0, want = 3;
    size_t tok_start = 0;
    while (ntok < want) {
        if (len >= sizeof req) die("request too large");
        ssize_t r = read(0, &req[len], 1);
        if (r <= 0) die("unexpected EOF in request");
        len++;
        if (req[len - 1] != 0) continue;
        if (ntok >= MAX_TOKENS) die("too many tokens");
        tok[ntok++] = &req[tok_start];
        tok_start = len;
        if (ntok == 1 && strcmp(tok[0], "WSX1") != 0) die("bad request magic");
        if (ntok == 3) {
            const char *a = tok[2];
            if (strlen(a) != 1 || a[0] < '0' || a[0] > '8') die("bad argc");
            want = 3 + (a[0] - '0');
        }
    }
    /* Re-pack as: tok[0]=magic, tok[1]=cmd, tok[2..]=args (drop the argc token). */
    for (int k = 2; k + 1 < ntok; k++) tok[k] = tok[k + 1];
    ntok--;
    if (ntok < 2 || strcmp(tok[0], "WSX1") != 0) die("bad request magic");
    const char *cmd = tok[1];

    if (strcmp(cmd, "id") == 0) {
        char ctx[256] = "?";
        int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { ssize_t r = read(fd, ctx, sizeof ctx - 1); if (r > 0) ctx[r] = 0; else strcpy(ctx, "?"); close(fd); }
        for (char *p = ctx; *p; p++) if (*p == '\n' || *p == '\0') *p = 0;
        printf("uid=%d euid=%d ctx=%s\n", getuid(), geteuid(), ctx);
        return 0;
    }
    if (strcmp(cmd, "list") == 0) return cmd_list();
    if (strcmp(cmd, "pcaplist") == 0) {
        check_binary(dumpcap_path);
        execl(dumpcap_path, dumpcap_path, "-D", (char *)NULL);
        perror("wsexec: execl dumpcap");
        return 127;
    }
    if (strcmp(cmd, "capture") == 0) return cmd_capture(tok, ntok);
    if (strcmp(cmd, "hook") == 0) return cmd_hook(tok, ntok);
    die("unknown command");
    return 2;
}
