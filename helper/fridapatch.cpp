/*
 * fridapatch - re-exec libfridahost.so after renaming a few well-known Frida
 * thread/main-loop names with LIEF, so that passive scans on security-hardened
 * ROMs see less of Frida at a glance.
 *
 * Every rename is the SAME LENGTH as the original, so the patch is a pure byte
 * substitution: no section size, offset or relocation in the binary ever moves.
 *
 * Invoked by wsexec (root), which has already run check_binary() on argv[1]
 * (root/system owned, not group/other writable) before calling us, and is
 * itself installed by the package manager and checked the same way - so the
 * source binary we patch is always trusted. We re-check it here too, since
 * fridapatch could in principle be invoked directly.
 *
 * The patched image is written to a real path, not an anonymous memfd: an
 * exec'd binary with no resolvable path (as memfd/execveat would give it)
 * falls back to the bionic dynamic linker's generic "(default)" namespace,
 * which on some ROMs lacks the link to the ART apex's own dependencies
 * (libart.so needs libstatspull.so) - the Frida host dlopen's libart.so
 * itself to drive spawn gating, so it needs the same linker namespace a
 * normal /data/local/tmp exec would get. We reuse /data/local/tmp (already
 * wsexec's TMPDIR/HOME, and the conventional path frida-server itself has
 * always been run from) rather than invent a new location. The file is
 * root-owned (0700, created fresh by this already-root process right
 * before exec) and overwritten in place on every hook, so nothing
 * app-writable is ever exec'd and no stale copy lingers between versions.
 *
 * Usage: fridapatch <trusted-libfridahost.so> <renames-csv> <args...for the patched binary>
 * <renames-csv> is a comma list of names from RENAMES[] below to apply this run (possibly
 * empty, meaning skip patching and exec the trusted binary as-is); it is Settings-controlled
 * on the app side so a bad rename can be switched off without a new build.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <LIEF/LIEF.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

extern char **environ;

namespace {

const char *const OUT_PATH = "/data/local/tmp/.sharkdroid-fridahost";
const char *const STAMP_PATH = "/data/local/tmp/.sharkdroid-fridahost.src";

struct Rename { const char *from; const char *to; };

// Every pair MUST be the same length (checked again at runtime below).
// GDBusProxy/GLib-GIO/FridaScriptEngine/GumScript were tried here once (same-length
// renames) and pulled back out: they are GObject/GIO *type names*, not display text,
// and frida-core's host<->agent RPC channel is itself built on GDBusConnection in
// peer-to-peer mode. Renaming them broke that channel ("attach: Error sending data:
// Broken pipe" right after hooking) instead of just hiding a label. Thread names are
// plain strings with no type-system role, so only those are safe to rename this way.
const Rename RENAMES[] = {
    {"gum-js-loop", "wrk-js-loop"},
    {"gmain",       "wmain"},
    {"gdbus",       "wdbus"},
};

int replace_bounded(std::vector<uint8_t> &buf, const std::string &from, const std::string &to) {
  if (from.empty() || from.size() != to.size()) return 0;
  int n = 0;
  for (size_t pos = 0; pos + from.size() <= buf.size();) {
    bool match = std::memcmp(buf.data() + pos, from.data(), from.size()) == 0;
    bool left_ok = pos == 0 || buf[pos - 1] == 0;
    bool right_ok = pos + from.size() == buf.size() || buf[pos + from.size()] == 0;
    if (match && left_ok && right_ok) {
      std::memcpy(buf.data() + pos, to.data(), to.size());
      n++;
      pos += from.size();
    } else {
      pos++;
    }
  }
  return n;
}

// Same rule as wsexec's own check_binary(): root/system owned, not group/other
// writable. Defense in depth - wsexec already checked this before calling us.
bool trusted_binary(const char *path) {
  struct stat st;
  if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
  if (st.st_mode & (S_IWGRP | S_IWOTH)) return false;
  return st.st_uid == 0 || st.st_uid == 1000;
}

// Which of RENAMES[] the caller asked for this run, by exact name match against a
// comma-separated list (already validated by wsexec's own valid_renames()); an
// unrecognized token is just not found in RENAMES[] and is silently ignored here,
// not rejected again.
std::vector<Rename> active_renames(const char *csv) {
  std::vector<Rename> active;
  std::string s(csv);
  size_t start = 0;
  while (start <= s.size()) {
    size_t comma = s.find(',', start);
    std::string tok = s.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
    for (const Rename &r : RENAMES) if (tok == r.from) active.push_back(r);
    if (comma == std::string::npos) break;
    start = comma + 1;
  }
  return active;
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 4 || !trusted_binary(argv[1])) {
    std::fprintf(stderr, "fridapatch: usage: fridapatch <trusted-elf> <renames-csv> <args...>\n");
    return 2;
  }
  const char *renames_csv = argv[2];
  std::vector<Rename> active = active_renames(renames_csv);

  // Skip the parse/patch/write when neither the source nor the requested rename
  // set has changed since the last run (identified by size+mtime+csv, not content
  // - this is a same-uid cache, not a security check): re-patching identical bytes
  // on every single hook only adds latency. The stamp records what we last wrote
  // OUT_PATH from, csv included so flipping a Settings toggle takes effect on the
  // very next hook instead of reusing a stale cached copy.
  struct stat src_st;
  if (stat(argv[1], &src_st) == 0) {
    char stamp[128];
    int n = std::snprintf(stamp, sizeof stamp, "%jd:%jd:%s",
                           (intmax_t)src_st.st_size, (intmax_t)src_st.st_mtime, renames_csv);
    int sfd = open(STAMP_PATH, O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) {
      char prev[128] = {0};
      ssize_t r = read(sfd, prev, sizeof prev - 1);
      close(sfd);
      struct stat out_st;
      if (r > 0 && (int)r == n && std::memcmp(prev, stamp, (size_t)n) == 0 &&
          stat(OUT_PATH, &out_st) == 0 && out_st.st_uid == 0 && S_ISREG(out_st.st_mode)) {
        execve(OUT_PATH, argv + 3, environ);
        perror("fridapatch: execve (cached)");
        return 1;
      }
    }
  }

  std::unique_ptr<LIEF::ELF::Binary> bin = LIEF::ELF::Parser::parse(argv[1]);
  if (!bin) {
    std::fprintf(stderr, "fridapatch: failed to parse %s\n", argv[1]);
    return 1;
  }

  int total = 0;
  for (LIEF::ELF::Section &sec : bin->sections()) {
    std::string name = sec.name();
    if (name.rfind(".debug", 0) == 0 || name == ".comment" || name == ".symtab" ||
        name == ".strtab" || name == ".dynsym" || name == ".dynstr") {
      continue;
    }
    auto view = sec.content();
    if (view.empty()) continue;
    std::vector<uint8_t> content(view.begin(), view.end());
    int hits = 0;
    for (const Rename &r : active) hits += replace_bounded(content, r.from, r.to);
    if (hits > 0) {
      sec.content(content);
      total += hits;
    }
  }
  std::fprintf(stderr, "fridapatch: %d replacement(s)\n", total);

  std::vector<uint8_t> image = bin->raw();

  // O_EXCL would be safer against a symlink race, but we always want to
  // overwrite our own previous copy, and only root can write this path
  // anyway (checked below).
  unlink(OUT_PATH);
  int fd = open(OUT_PATH, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0700);
  if (fd < 0) { perror("fridapatch: open"); return 1; }

  // Refuse to write through a symlink or a file some other uid planted.
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0) {
    std::fprintf(stderr, "fridapatch: refusing to write %s (unexpected owner/type)\n", OUT_PATH);
    close(fd);
    return 1;
  }

  size_t off = 0;
  while (off < image.size()) {
    ssize_t w = write(fd, image.data() + off, image.size() - off);
    if (w <= 0) { perror("fridapatch: write"); close(fd); return 1; }
    off += (size_t)w;
  }
  close(fd);

  if (stat(argv[1], &src_st) == 0) {
    char stamp[128];
    int n = std::snprintf(stamp, sizeof stamp, "%jd:%jd:%s",
                           (intmax_t)src_st.st_size, (intmax_t)src_st.st_mtime, renames_csv);
    unlink(STAMP_PATH);
    int sfd = open(STAMP_PATH, O_CREAT | O_WRONLY | O_TRUNC, 0700);
    if (sfd >= 0) { write(sfd, stamp, (size_t)n); close(sfd); }
  }

  execve(OUT_PATH, argv + 3, environ);
  perror("fridapatch: execve");
  return 1;
}
