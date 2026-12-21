// Linux fanotify guard for direct executable opens. No shell or path lookup
// in the decision loop. The kernel supplies a descriptor for the actual file.
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

static const char *risk(int fd, struct stat *st) {
    if (fstat(fd, st) < 0) return "metadata-unavailable";
    if (!S_ISREG(st->st_mode)) return "non-regular";
    if (st->st_mode & S_IWOTH) return "other-writable";
    if (st->st_mode & S_IWGRP) return "group-writable";
    if ((st->st_mode & S_ISUID) && st->st_uid != 0) return "non-root-setuid";
    return NULL;
}

static int decide(int listener, const struct fanotify_event_metadata *event,
                  bool enforce) {
    struct stat st = {0};
    const char *reason = risk(event->fd, &st);
    if (enforce) {
        struct fanotify_response answer = {
            .fd = event->fd, .response = reason ? FAN_DENY : FAN_ALLOW
        };
        ssize_t sent;
        do {
            sent = write(listener, &answer, sizeof(answer));
        } while (sent < 0 && errno == EINTR);
        if (sent != sizeof(answer)) {
            perror("fanotify response");
            return -1;
        }
    }
    // Report after answering. Log identity, never attacker-controlled path text.
    if (reason) {
        fprintf(stderr, "%s reason=%s pid=%d device=%ju inode=%ju uid=%ju mode=%04o\n",
                enforce ? "BLOCK" : "WOULD_BLOCK", reason, event->pid,
                (uintmax_t)st.st_dev, (uintmax_t)st.st_ino,
                (uintmax_t)st.st_uid, (unsigned)(st.st_mode & 07777));
    }
    return 0;
}

static int serve(int listener, bool enforce) {
    struct fanotify_event_metadata buf[128];
    for (;;) {
        ssize_t left = read(listener, buf, sizeof(buf));
        if (left < 0 && errno == EINTR) continue;
        if (left <= 0) {
            perror("fanotify read");
            return 1;
        }
        struct fanotify_event_metadata *event = buf;
        while (FAN_EVENT_OK(event, left)) {
            if (event->vers != FANOTIFY_METADATA_VERSION ||
                event->event_len < sizeof(*event)) {
                fputs("Unsupported fanotify event format\n", stderr);
                return 1;
            }
            if (event->mask & FAN_Q_OVERFLOW) {
                fputs("WARNING: fanotify overflow, coverage incomplete\n", stderr);
            } else if (event->fd >= 0) {
                int rc = decide(listener, event, enforce);
                close(event->fd);
                if (rc) return 1;
            } else {
                fputs("fanotify event missing a descriptor\n", stderr);
                return 1;
            }
            event = FAN_EVENT_NEXT(event, left);
        }
        if (left != 0) {
            fputs("Short fanotify event\n", stderr);
            return 1;
        }
    }
}

int main(int argc, char **argv) {
    static const char *defaults[] = {
        "/", "/usr", "/usr/local", "/home", "/opt", "/srv", "/tmp",
        "/var", "/var/tmp", "/dev/shm", NULL
    };
    if (argc < 2 || (strcmp(argv[1], "audit") && strcmp(argv[1], "enforce"))) {
        fputs("Usage: kaliprevsecd audit|enforce [filesystem-path ...]\n", stderr);
        return argc == 2 && !strcmp(argv[1], "--help") ? 0 : 2;
    }
    bool enforce = strcmp(argv[1], "enforce") == 0;
    unsigned int flags = FAN_CLOEXEC | (enforce ? FAN_CLASS_CONTENT : FAN_CLASS_NOTIF);
    int listener = fanotify_init(flags, O_RDONLY | O_CLOEXEC | O_LARGEFILE);
    if (listener < 0) {
        perror("fanotify_init (requires CAP_SYS_ADMIN and kernel fanotify support)");
        return 1;
    }
    for (int i = 0; ; ++i) {
        const char *path = argc == 2 ? defaults[i] : argv[i + 2];
        if (!path) break;
        if (*path != '/') {
            fputs("Use an absolute filesystem path\n", stderr);
            return 2;
        }
        if (fanotify_mark(listener, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                          enforce ? FAN_OPEN_EXEC_PERM : FAN_OPEN_EXEC,
                          AT_FDCWD, path) < 0) {
            if (argc == 2 && i > 0 && errno == ENOENT) continue;
            perror(path);
            return 1;
        }
        fprintf(stderr, "Watching filesystem containing %s\n", path);
    }
    fprintf(stderr, "READY %s\n", argv[1]);
    return serve(listener, enforce);
}
