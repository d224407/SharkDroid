/*
 * fridahost - Frida host for SharkDroid, built against the frida-core devkit.
 *
 * Loads the unmodified friTap agent into one app (spawn or attach) and answers its startup
 * handshake. Output on stdout, one record per line:
 *   K <keylog line>     TLS secret in NSS key log format
 *   S <text>            status (attached pid, hooked library, ...)
 * Diagnostics go to stderr.
 *
 * Usage: fridahost --mode spawn --package NAME --agent FILE [--opts a,b,c]
 *        fridahost --mode attach --pid PID --agent FILE [--opts a,b,c]
 *   opts: scan (scan for unknown TLS libraries), socket (socket tracing)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <frida-core.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static GMainLoop *loop;
static gboolean spawned, opt_scan, opt_socket;
static volatile sig_atomic_t stopping;

static const char CONFIG_BATCH[] =
    "{\"type\":\"config_batch\",\"payload\":{"
    "\"socket_tracing\":%s,\"defaultFD\":false,\"experimental\":false,"
    "\"protocol_select\":\"tls\",\"install_lsass_hook\":false,\"use_modern\":false,"
    "\"library_scan_enabled\":%s,\"ohttp_enabled\":false,\"quic_capture_mode\":\"stream\","
    "\"quic_only\":false,\"no_loader_hook\":false,\"spawned\":%s,\"lean_wine\":false,"
    "\"stealth_loader\":false,\"pairip_safe\":false,\"probe\":false,\"debug_output\":false,"
    "\"attribute_sdk\":false,\"pcap_enabled\":false,\"keylog_enabled\":true,\"extensions\":{}}}";

static const char ANTIROOT[] = "{\"type\":\"antiroot\",\"payload\":false}";

static const char *tf(gboolean v) { return v ? "true" : "false"; }

/* Value of the JSON string "key" in msg, unescaped, or NULL. */
static char *json_str(const char *msg, const char *key) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(msg, pat);
    if (!p) return NULL;
    p += strlen(pat);
    GString *out = g_string_new(NULL);
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': g_string_append_c(out, '\n'); break;
            case 't': g_string_append_c(out, '\t'); break;
            case 'r': break;
            case 'u': {
                unsigned v = 0;
                if (sscanf(p + 1, "%4x", &v) == 1) { if (v < 0x80) g_string_append_c(out, (char)v); p += 4; }
                break;
            }
            default: g_string_append_c(out, *p);
            }
        } else {
            g_string_append_c(out, *p);
        }
        p++;
    }
    return g_string_free(out, FALSE);
}

static void print_line(char tag, const char *text) {
    for (const char *s = text; *s; ) {
        const char *e = strchr(s, '\n');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        if (n > 0) printf("%c %.*s\n", tag, (int)n, s);
        if (!e) break;
        s = e + 1;
    }
    fflush(stdout);
}

static void on_message(FridaScript *s, const gchar *message, GBytes *data, gpointer user_data) {
    (void)data; (void)user_data;
    if (strstr(message, "\"payload\":\"config_batch\"")) {
        gchar *reply = g_strdup_printf(CONFIG_BATCH, tf(opt_socket), tf(opt_scan), tf(spawned));
        frida_script_post(s, reply, NULL);
        g_free(reply);
        return;
    }
    if (strstr(message, "\"payload\":\"anti\"")) {
        frida_script_post(s, ANTIROOT, NULL);
        return;
    }
    if (strstr(message, "\"type\":\"error\"")) {
        char *d = json_str(message, "description");
        fprintf(stderr, "agent error: %s\n", d ? d : message);
        g_free(d);
        return;
    }
    if (strstr(message, "\"contentType\":\"keylog\"")) {
        char *k = json_str(message, "keylog");
        if (k) { print_line('K', k); g_free(k); }
        return;
    }
    if (strstr(message, "\"contentType\":\"library_detected\"")) {
        char *l = json_str(message, "library");
        if (l) { char buf[300]; snprintf(buf, sizeof buf, "library %s", l); print_line('S', buf); g_free(l); }
        return;
    }
    if (strstr(message, "\"type\":\"log\"")) {
        char *l = json_str(message, "payload");
        if (l) { fprintf(stderr, "%s\n", l); g_free(l); }
    }
}

static void on_detached(FridaSession *session, FridaSessionDetachReason reason, FridaCrash *crash, gpointer user_data) {
    (void)session; (void)crash; (void)user_data;
    char buf[64];
    snprintf(buf, sizeof buf, "detached %d", (int)reason);
    print_line('S', buf);
    g_main_loop_quit(loop);
}

static void on_signal(int sig) {
    (void)sig;
    stopping = 1;
    if (loop) g_main_loop_quit(loop);
}

/* GLib on Android logs to logcat only; route it to stderr so the app can show it. */
static GLogWriterOutput on_log(GLogLevelFlags level, const GLogField *fields, gsize n, gpointer data) {
    (void)data;
    if (level & (G_LOG_LEVEL_DEBUG | G_LOG_LEVEL_INFO | G_LOG_LEVEL_MESSAGE)) return G_LOG_WRITER_HANDLED;
    for (gsize i = 0; i < n; i++)
        if (!strcmp(fields[i].key, "MESSAGE") && fields[i].value) fprintf(stderr, "glib: %s\n", (const char *)fields[i].value);
    return G_LOG_WRITER_HANDLED;
}

static void parse_opts(char *s) {
    for (char *t = strtok(s, ","); t; t = strtok(NULL, ",")) {
        if (!strcmp(t, "scan")) opt_scan = TRUE;
        else if (!strcmp(t, "socket")) opt_socket = TRUE;
    }
}

int main(int argc, char **argv) {
    const char *pkg = NULL, *mode = "spawn", *agent = NULL;
    char *opts = NULL;
    guint pid = 0;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--package")) pkg = argv[i + 1];
        else if (!strcmp(argv[i], "--mode")) mode = argv[i + 1];
        else if (!strcmp(argv[i], "--agent")) agent = argv[i + 1];
        else if (!strcmp(argv[i], "--pid")) pid = (guint)strtoul(argv[i + 1], NULL, 10);
        else if (!strcmp(argv[i], "--opts")) opts = g_strdup(argv[i + 1]);
    }
    gboolean attach = !strcmp(mode, "attach");
    if (!agent || (!attach && strcmp(mode, "spawn")) || (attach ? pid == 0 : pkg == NULL)) {
        fprintf(stderr, "usage: fridahost --mode spawn --package NAME --agent FILE [--opts LIST]\n"
                        "       fridahost --mode attach --pid PID --agent FILE [--opts LIST]\n");
        return 2;
    }
    if (opts) parse_opts(opts);

    gchar *source = NULL;
    GError *err = NULL;
    if (!g_file_get_contents(agent, &source, NULL, &err)) {
        fprintf(stderr, "cannot read agent: %s\n", err->message);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    g_log_set_writer_func(on_log, NULL, NULL);
    frida_init();
    loop = g_main_loop_new(NULL, FALSE);

    FridaDeviceManager *mgr = frida_device_manager_new();
    FridaDevice *dev = frida_device_manager_get_device_by_type_sync(mgr, FRIDA_DEVICE_TYPE_LOCAL, 0, NULL, &err);
    if (!dev) { fprintf(stderr, "local device: %s\n", err->message); return 1; }

    spawned = !attach;
    if (spawned) {
        FridaSpawnOptions *so = frida_spawn_options_new();
        pid = frida_device_spawn_sync(dev, pkg, so, NULL, &err);
        g_object_unref(so);
        if (err) { fprintf(stderr, "spawn: %s\n", err->message); return 1; }
    }

    FridaSessionOptions *sso = frida_session_options_new();
    FridaSession *session = frida_device_attach_sync(dev, pid, sso, NULL, &err);
    g_object_unref(sso);
    if (!session) { fprintf(stderr, "attach: %s\n", err->message); return 1; }
    g_signal_connect(session, "detached", G_CALLBACK(on_detached), NULL);

    FridaScriptOptions *sc = frida_script_options_new();
    frida_script_options_set_name(sc, "fritap");
    frida_script_options_set_runtime(sc, FRIDA_SCRIPT_RUNTIME_QJS);
    FridaScript *script = frida_session_create_script_sync(session, source, sc, NULL, &err);
    g_object_unref(sc);
    if (!script) { fprintf(stderr, "script: %s\n", err->message); return 1; }
    g_signal_connect(script, "message", G_CALLBACK(on_message), NULL);

    char buf[64];
    snprintf(buf, sizeof buf, "attached pid=%u", pid);
    print_line('S', buf);

    /* load_sync keeps the main context running, so the agent's startup handshake is answered here. */
    frida_script_load_sync(script, NULL, &err);
    if (err) { fprintf(stderr, "load: %s\n", err->message); return 1; }
    if (spawned) {
        frida_device_resume_sync(dev, pid, NULL, &err);
        if (err) { fprintf(stderr, "resume: %s\n", err->message); return 1; }
    }
    print_line('S', "hooked");

    if (!stopping) g_main_loop_run(loop);

    frida_script_unload_sync(script, NULL, NULL);
    frida_session_detach_sync(session, NULL, NULL);
    frida_device_manager_close_sync(mgr, NULL, NULL);
    return 0;
}
