/*
 * fridahost - minimal Frida host for SharkDroid (runs as root via wsexec).
 *
 * Loads the friTap agent into one app (spawn or attach) and prints the TLS key log
 * lines the agent reports. Output on stdout, one record per line:
 *   K <keylog line>     TLS secret in NSS key log format
 *   S <text>            status (attached pid, hooked library, ...)
 * Diagnostics go to stderr.
 *
 * Usage: fridahost --package <name> --mode spawn|attach --agent <file.js>
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <frida-core.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static GMainLoop *loop;
static FridaScript *script;
static gboolean spawned;

static const char CONFIG_BATCH[] =
    "{\"type\":\"config_batch\",\"payload\":{"
    "\"socket_tracing\":false,\"defaultFD\":false,\"experimental\":false,"
    "\"protocol_select\":\"tls\",\"install_lsass_hook\":false,\"use_modern\":false,"
    "\"library_scan_enabled\":false,\"ohttp_enabled\":false,\"quic_capture_mode\":\"stream\","
    "\"quic_only\":false,\"no_loader_hook\":false,\"spawned\":%s,\"lean_wine\":false,"
    "\"stealth_loader\":false,\"pairip_safe\":false,\"probe\":false,\"debug_output\":false,"
    "\"attribute_sdk\":false,\"pcap_enabled\":false,\"keylog_enabled\":true,\"extensions\":{}}}";

static const char ANTIROOT[] = "{\"type\":\"antiroot\",\"payload\":false}";

/* Extract the JSON string value of "key" from msg into a newly allocated, unescaped string. */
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
        gchar *reply = g_strdup_printf(CONFIG_BATCH, spawned ? "true" : "false");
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
    if (loop) g_main_loop_quit(loop);
}

static guint find_pid(FridaDevice *dev, const char *pkg, GError **err) {
    FridaProcessQueryOptions *qo = frida_process_query_options_new();
    FridaProcessList *list = frida_device_enumerate_processes_sync(dev, qo, NULL, err);
    g_object_unref(qo);
    if (!list) return 0;
    guint pid = 0;
    size_t plen = strlen(pkg);
    gint n = frida_process_list_size(list);
    for (gint i = 0; i < n; i++) {
        FridaProcess *p = frida_process_list_get(list, i);
        const char *name = frida_process_get_name(p);
        if (strcmp(name, pkg) == 0) { pid = frida_process_get_pid(p); g_object_unref(p); break; }
        if (!pid && strncmp(name, pkg, plen) == 0 && name[plen] == ':') pid = frida_process_get_pid(p);
        g_object_unref(p);
    }
    g_object_unref(list);
    return pid;
}

static char *read_file(const char *path) {
    gchar *content = NULL;
    gsize len = 0;
    GError *e = NULL;
    if (!g_file_get_contents(path, &content, &len, &e)) {
        fprintf(stderr, "cannot read agent: %s\n", e->message);
        g_error_free(e);
        return NULL;
    }
    return content;
}

/* GLib on Android logs to logcat only; route it to stderr so the app can show it. */
static GLogWriterOutput on_log(GLogLevelFlags level, const GLogField *fields, gsize n, gpointer data) {
    (void)level; (void)data;
    for (gsize i = 0; i < n; i++)
        if (!strcmp(fields[i].key, "MESSAGE") && fields[i].value) fprintf(stderr, "glib: %s\n", (const char *)fields[i].value);
    return G_LOG_WRITER_HANDLED;
}

int main(int argc, char **argv) {
    const char *pkg = NULL, *mode = "spawn", *agent = NULL;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--package")) pkg = argv[i + 1];
        else if (!strcmp(argv[i], "--mode")) mode = argv[i + 1];
        else if (!strcmp(argv[i], "--agent")) agent = argv[i + 1];
    }
    if (!pkg || !agent || (strcmp(mode, "spawn") && strcmp(mode, "attach"))) {
        fprintf(stderr, "usage: fridahost --package NAME --mode spawn|attach --agent FILE\n");
        return 2;
    }
    char *source = read_file(agent);
    if (!source) return 2;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    g_log_set_writer_func(on_log, NULL, NULL);
    frida_init();
    loop = g_main_loop_new(NULL, FALSE);

    GError *err = NULL;
    FridaDeviceManager *mgr = frida_device_manager_new();
    FridaDevice *dev = frida_device_manager_get_device_by_type_sync(mgr, FRIDA_DEVICE_TYPE_LOCAL, 0, NULL, &err);
    if (!dev) { fprintf(stderr, "local device: %s\n", err->message); return 1; }

    guint pid;
    spawned = !strcmp(mode, "spawn");
    if (spawned) {
        FridaSpawnOptions *so = frida_spawn_options_new();
        pid = frida_device_spawn_sync(dev, pkg, so, NULL, &err);
        g_object_unref(so);
        if (err) { fprintf(stderr, "spawn: %s\n", err->message); return 1; }
    } else {
        pid = find_pid(dev, pkg, &err);
        if (err) { fprintf(stderr, "enumerate: %s\n", err->message); return 1; }
        if (!pid) { fprintf(stderr, "process %s is not running\n", pkg); return 3; }
    }

    FridaSessionOptions *sso = frida_session_options_new();
    FridaSession *session = frida_device_attach_sync(dev, pid, sso, NULL, &err);
    g_object_unref(sso);
    if (!session) { fprintf(stderr, "attach: %s\n", err->message); return 1; }
    g_signal_connect(session, "detached", G_CALLBACK(on_detached), NULL);

    FridaScriptOptions *sc = frida_script_options_new();
    frida_script_options_set_name(sc, "fritap");
    frida_script_options_set_runtime(sc, FRIDA_SCRIPT_RUNTIME_QJS);
    script = frida_session_create_script_sync(session, source, sc, NULL, &err);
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

    g_main_loop_run(loop);

    frida_script_unload_sync(script, NULL, NULL);
    frida_session_detach_sync(session, NULL, NULL);
    frida_device_manager_close_sync(mgr, NULL, NULL);
    return 0;
}
