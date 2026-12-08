/*
 * TraceGuard — Linux Runtime Syscall Interceptor (ptrace)
 *
 * Traces a target command and all child processes/threads (fork, vfork, clone, execve)
 * using PTRACE_SYSCALL. Inspects sys_enter_openat, sys_enter_connect, and sys_enter_execve
 * before the kernel executes them. On policy violation, freezes the process (SIGSTOP /
 * ptrace hold), emits a JSON alert to stdout, and waits for "ALLOW\n" or "QUARANTINE\n"
 * on stdin.
 *
 * Build: gcc -O2 -Wall -Wextra -o traceguard traceguard.c
 * Usage: ./traceguard [--policy policy.json] -- <command> [args...]
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef __x86_64__
#warning "Register offsets are tuned for x86_64 Linux."
#endif

typedef struct {
    pid_t pid;
    bool in_syscall;
    bool active;
} TraceeState;

#define MAX_TRACEES 256
static TraceeState tracees[MAX_TRACEES];

static const char *BLOCKED_PATHS[] = {
    ".env", "/etc/passwd", "/etc/shadow", ".ssh", "id_rsa", "secrets.json", NULL
};

static const char *ALLOWED_IPS[] = {
    "127.0.0.1", "0.0.0.0", NULL
};

static const char *BLOCKED_EXECS[] = {
    "rm", "mkfs", "dd", "nc", "ncat", NULL
};

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static TraceeState *get_tracee(pid_t pid, bool create) {
    for (int i = 0; i < MAX_TRACEES; i++) {
        if (tracees[i].active && tracees[i].pid == pid) {
            return &tracees[i];
        }
    }
    if (!create) return NULL;
    for (int i = 0; i < MAX_TRACEES; i++) {
        if (!tracees[i].active) {
            tracees[i].active = true;
            tracees[i].pid = pid;
            tracees[i].in_syscall = false;
            return &tracees[i];
        }
    }
    return NULL;
}

static void remove_tracee(pid_t pid) {
    for (int i = 0; i < MAX_TRACEES; i++) {
        if (tracees[i].active && tracees[i].pid == pid) {
            tracees[i].active = false;
            return;
        }
    }
}

static int active_tracee_count(void) {
    int c = 0;
    for (int i = 0; i < MAX_TRACEES; i++) {
        if (tracees[i].active) c++;
    }
    return c;
}

static void read_mem_string(pid_t pid, unsigned long addr, char *buf, size_t maxlen) {
    if (addr == 0 || maxlen == 0) {
        buf[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i < maxlen - 1) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1 && errno != 0) break;
        for (size_t b = 0; b < sizeof(long) && i < maxlen - 1; b++) {
            char ch = (char)((word >> (8 * b)) & 0xff);
            buf[i++] = ch;
            if (ch == '\0') return;
        }
    }
    buf[maxlen - 1] = '\0';
}

static void read_mem_bytes(pid_t pid, unsigned long addr, void *out, size_t len) {
    if (addr == 0) return;
    unsigned char *dst = (unsigned char *)out;
    size_t i = 0;
    while (i < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1 && errno != 0) break;
        for (size_t b = 0; b < sizeof(long) && i < len; b++) {
            dst[i++] = (unsigned char)((word >> (8 * b)) & 0xff);
        }
    }
}

static void json_escape(const char *src, char *dst, size_t dstlen) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dstlen; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static bool path_is_blocked(const char *path) {
    for (int i = 0; BLOCKED_PATHS[i] != NULL; i++) {
        if (strstr(path, BLOCKED_PATHS[i]) != NULL) return true;
    }
    return false;
}

static bool ip_is_allowed(const char *ip) {
    for (int i = 0; ALLOWED_IPS[i] != NULL; i++) {
        if (strcmp(ip, ALLOWED_IPS[i]) == 0) return true;
    }
    return false;
}

static bool exec_is_blocked(const char *path) {
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    for (int i = 0; BLOCKED_EXECS[i] != NULL; i++) {
        if (strcmp(base, BLOCKED_EXECS[i]) == 0) return true;
    }
    return false;
}

static void emit_event(const char *type, pid_t pid, const char *syscall_name,
                       const char *target, const char *verdict, double latency_ms) {
    char esc_target[512];
    json_escape(target, esc_target, sizeof(esc_target));
    printf("{\"type\":\"%s\",\"pid\":%d,\"syscall\":\"%s\",\"target\":\"%s\","
           "\"verdict\":\"%s\",\"latency_ms\":%.3f}\n",
           type, pid, syscall_name, esc_target, verdict, latency_ms);
    fflush(stdout);
}

/* Holds the offending PID in SIGSTOP and waits for ALLOW or QUARANTINE on stdin. */
static bool wait_operator_decision(pid_t pid) {
    kill(pid, SIGSTOP);
    char cmd[64];
    while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
        if (strncmp(cmd, "ALLOW", 5) == 0) {
            kill(pid, SIGCONT);
            return true;
        }
        if (strncmp(cmd, "QUARANTINE", 10) == 0) {
            for (int i = 0; i < MAX_TRACEES; i++) {
                if (tracees[i].active) {
                    kill(tracees[i].pid, SIGKILL);
                }
            }
            return false;
        }
    }
    kill(pid, SIGKILL);
    return false;
}

static bool inspect_syscall(pid_t pid) {
    double t0 = now_ms();
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) == -1) return true;

    long nr = (long)regs.orig_rax;
    if (nr == SYS_openat) {
        char path[PATH_MAX];
        read_mem_string(pid, (unsigned long)regs.rsi, path, sizeof(path));
        if (path_is_blocked(path)) {
            emit_event("INTERCEPT", pid, "sys_enter_openat", path, "BLOCKED", now_ms() - t0);
            return wait_operator_decision(pid);
        }
        emit_event("SYSCALL", pid, "sys_enter_openat", path, "ALLOW", now_ms() - t0);
    } else if (nr == SYS_connect) {
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        size_t addrlen = (size_t)regs.rdx;
        if (addrlen > sizeof(ss)) addrlen = sizeof(ss);
        read_mem_bytes(pid, (unsigned long)regs.rsi, &ss, addrlen);
        if (ss.ss_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
            int port = ntohs(sin->sin_port);
            char target[128];
            snprintf(target, sizeof(target), "%s:%d", ip, port);
            if (!ip_is_allowed(ip)) {
                emit_event("INTERCEPT", pid, "sys_enter_connect", target, "BLOCKED", now_ms() - t0);
                return wait_operator_decision(pid);
            }
            emit_event("SYSCALL", pid, "sys_enter_connect", target, "ALLOW", now_ms() - t0);
        }
    } else if (nr == SYS_execve) {
        char path[PATH_MAX];
        read_mem_string(pid, (unsigned long)regs.rdi, path, sizeof(path));
        if (exec_is_blocked(path)) {
            emit_event("INTERCEPT", pid, "sys_enter_execve", path, "BLOCKED", now_ms() - t0);
            return wait_operator_decision(pid);
        }
        emit_event("SYSCALL", pid, "sys_enter_execve", path, "ALLOW", now_ms() - t0);
    }
    return true;
}

int main(int argc, char **argv) {
    int cmd_idx = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        }
    }
    if (cmd_idx >= argc) {
        fprintf(stderr, "Usage: %s -- <command> [args...]\n", argv[0]);
        return 1;
    }

    pid_t child = fork();
    if (child == -1) {
        perror("fork");
        return 1;
    }
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        _exit(127);
    }

    int status = 0;
    if (waitpid(child, &status, 0) == -1) {
        perror("waitpid");
        return 1;
    }

    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC;
    ptrace(PTRACE_SETOPTIONS, child, 0, opts);
    get_tracee(child, true);
    ptrace(PTRACE_SYSCALL, child, 0, 0);

    while (active_tracee_count() > 0) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid <= 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            remove_tracee(pid);
            continue;
        }
        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);
        TraceeState *st = get_tracee(pid, true);
        if (sig == (SIGTRAP | 0x80)) {
            if (st && !st->in_syscall) {
                st->in_syscall = true;
                if (!inspect_syscall(pid)) break;
            } else if (st) {
                st->in_syscall = false;
            }
            ptrace(PTRACE_SYSCALL, pid, 0, 0);
        } else if (sig == SIGTRAP) {
            unsigned int event = (unsigned int)status >> 16;
            if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK ||
                event == PTRACE_EVENT_CLONE) {
                unsigned long new_pid = 0;
                ptrace(PTRACE_GETEVENTMSG, pid, 0, &new_pid);
                get_tracee((pid_t)new_pid, true);
            }
            ptrace(PTRACE_SYSCALL, pid, 0, 0);
        } else {
            ptrace(PTRACE_SYSCALL, pid, 0, (sig == SIGSTOP) ? 0 : sig);
        }
    }
    return 0;
}
