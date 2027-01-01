/*
 * PocketSec first-party POSIX PTY core implementation (MIT License).
 *
 * Uses standard Bionic/glibc POSIX libc only (zero third-party libraries) and
 * executes explicit argument vectors via execve() with zero shell invocation.
 */

#define _GNU_SOURCE

#include "pocketsec_pty_core.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

struct pocketsec_child_error {
    int32_t step;
    int32_t err_num;
};

struct pocketsec_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[1];
};

static int clamp_int(int value, int min_val, int max_val) {
    if (value < min_val) {
        return min_val;
    }
    if (value > max_val) {
        return max_val;
    }
    return value;
}

static void set_error(
    struct pocketsec_pty_error *out_error,
    int32_t step,
    int err_num,
    const char *prefix
) {
    if (out_error == NULL) {
        return;
    }
    out_error->step = step;
    out_error->err_num = err_num;
    const char *src = (prefix != NULL) ? prefix : "PTY error";
    size_t max_copy = sizeof(out_error->prefix) - 1U;
    size_t copy_len = strnlen(src, max_copy);
    memcpy(out_error->prefix, src, copy_len);
    out_error->prefix[copy_len] = '\0';
}

static int parse_nonneg_fd(const char *name, int *out_fd) {
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    int value = 0;
    for (size_t i = 0; name[i] != '\0'; ++i) {
        char c = name[i];
        if (c < '0' || c > '9') {
            return -1;
        }
        int digit = (int)(c - '0');
        if (value > (INT_MAX - digit) / 10) {
            return -1;
        }
        value = value * 10 + digit;
    }
    *out_fd = value;
    return 0;
}

/*
 * Direct SYS_close syscall for forked child processes only.
 * Bypasses Bionic fdsan so inherited ART/Binder-owned fds never trigger SIGABRT/SIGSEGV.
 */
static void raw_close_fd(int fd) {
    if (fd >= 0) {
        (void)syscall(SYS_close, fd);
    }
}

const char *pocketsec_pty_step_name(int32_t step) {
    switch (step) {
        case POCKETSEC_STEP_SETSID:
            return "setsid";
        case POCKETSEC_STEP_OPEN_SLAVE:
            return "open_slave";
        case POCKETSEC_STEP_TIOCSCTTY:
            return "tiocsctty";
        case POCKETSEC_STEP_DUP2:
            return "dup2";
        case POCKETSEC_STEP_CHDIR:
            return "chdir";
        case POCKETSEC_STEP_EXECVE:
            return "execve";
        default:
            return "unknown";
    }
}

static void report_child_error(int err_fd, int32_t step, int err_num) {
    if (err_fd < 0) {
        return;
    }
    struct pocketsec_child_error payload;
    payload.step = step;
    payload.err_num = (int32_t)err_num;
    const uint8_t *ptr = (const uint8_t *)&payload;
    size_t total = 0;
    while (total < sizeof(payload)) {
        ssize_t n = write(err_fd, ptr + total, sizeof(payload) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
}

/* Async-signal-safe helper executed only inside the forked child before execve(). */
static void close_inherited_fds_from(int min_fd, int keep_fd) {
    int dir_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        char buf[4096];
        for (;;) {
            long nread = syscall(SYS_getdents64, dir_fd, buf, (unsigned int)sizeof(buf));
            if (nread <= 0) {
                break;
            }
            long pos = 0;
            while (pos < nread) {
                unsigned short reclen = 0;
                if ((size_t)(nread - pos) < offsetof(struct pocketsec_dirent64, d_name)) {
                    break;
                }
                memcpy(&reclen,
                       buf + pos + offsetof(struct pocketsec_dirent64, d_reclen),
                       sizeof(reclen));
                if ((size_t)reclen < offsetof(struct pocketsec_dirent64, d_name) || pos + (long)reclen > nread) {
                    break;
                }
                const char *d_name = buf + pos + offsetof(struct pocketsec_dirent64, d_name);
                int fd = -1;
                if (parse_nonneg_fd(d_name, &fd) == 0 && fd >= min_fd && fd != dir_fd && fd != keep_fd) {
                    raw_close_fd(fd);
                }
                pos += (long)reclen;
            }
        }
        raw_close_fd(dir_fd);
        return;
    }

    int max_fd = 1024;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        if (rl.rlim_cur > (rlim_t)POCKETSEC_MAX_FALLBACK_FD) {
            max_fd = POCKETSEC_MAX_FALLBACK_FD;
        } else {
            max_fd = (int)rl.rlim_cur;
        }
    }
    for (int fd = min_fd; fd < max_fd; ++fd) {
        if (fd != keep_fd) {
            raw_close_fd(fd);
        }
    }
}

int pocketsec_pty_spawn(
    const char *executable_path,
    char *const argv[],
    char *const envp[],
    const char *working_dir,
    int rows,
    int cols,
    struct pocketsec_pty_spawn_result *out_result,
    struct pocketsec_pty_error *out_error
) {
    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }
    if (out_result == NULL) {
        set_error(out_error, POCKETSEC_STEP_NONE, EINVAL, "out_result must not be null");
        return -1;
    }
    out_result->master_fd = -1;
    out_result->pid = -1;
    out_result->wakeup_fd = -1;

    if (executable_path == NULL || executable_path[0] == '\0') {
        set_error(out_error, POCKETSEC_STEP_NONE, EINVAL, "Invalid executablePath");
        return -1;
    }
    if (argv == NULL || argv[0] == NULL) {
        set_error(out_error, POCKETSEC_STEP_NONE, EINVAL, "Invalid argv array");
        return -1;
    }

    static char *const empty_envp[] = { NULL };
    char *const *effective_envp = (envp != NULL) ? envp : empty_envp;

    int master_fd = open("/dev/ptmx", O_RDWR | O_CLOEXEC);
    if (master_fd < 0) {
        set_error(out_error, POCKETSEC_STEP_NONE, errno, "open(/dev/ptmx) failed");
        return -1;
    }

    if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
        int saved = errno;
        close(master_fd);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "grantpt/unlockpt failed");
        return -1;
    }

    char slave_name[128];
    memset(slave_name, 0, sizeof(slave_name));
    int pts_rc = ptsname_r(master_fd, slave_name, sizeof(slave_name));
    if (pts_rc != 0 || slave_name[0] == '\0') {
        int saved = (pts_rc > 0) ? pts_rc : errno;
        close(master_fd);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "ptsname_r failed");
        return -1;
    }

    int master_flags = fcntl(master_fd, F_GETFL, 0);
    if (master_flags < 0 || fcntl(master_fd, F_SETFL, master_flags | O_NONBLOCK) != 0) {
        int saved = errno;
        close(master_fd);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "fcntl(O_NONBLOCK) failed");
        return -1;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)clamp_int(rows, POCKETSEC_MIN_ROWS, POCKETSEC_MAX_ROWS);
    ws.ws_col = (unsigned short)clamp_int(cols, POCKETSEC_MIN_COLS, POCKETSEC_MAX_COLS);
    (void)ioctl(master_fd, TIOCSWINSZ, &ws);

    int wakeup_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wakeup_fd < 0) {
        int saved = errno;
        close(master_fd);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "eventfd() failed");
        return -1;
    }

    int err_pipe[2] = { -1, -1 };
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        int saved = errno;
        close(master_fd);
        close(wakeup_fd);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "pipe2() failed");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(master_fd);
        close(wakeup_fd);
        close(err_pipe[0]);
        close(err_pipe[1]);
        set_error(out_error, POCKETSEC_STEP_NONE, saved, "fork() failed");
        return -1;
    }

    if (pid == 0) {
        /* Child process: async-signal-safe operations only, raw SYS_close to bypass Bionic fdsan. */
        raw_close_fd(master_fd);
        raw_close_fd(wakeup_fd);
        raw_close_fd(err_pipe[0]);

        int err_pipe_wr = err_pipe[1];
        if (err_pipe_wr <= STDERR_FILENO) {
            int moved = fcntl(err_pipe_wr, F_DUPFD_CLOEXEC, 3);
            if (moved >= 3) {
                raw_close_fd(err_pipe_wr);
                err_pipe_wr = moved;
            }
        }

        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_flags = SS_DISABLE;
        (void)sigaltstack(&ss, NULL);

        sigset_t empty_set;
        sigemptyset(&empty_set);
        sigprocmask(SIG_SETMASK, &empty_set, NULL);

        static const int reset_sigs[] = {
            SIGABRT, SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGHUP, SIGILL,
            SIGINT, SIGPIPE, SIGQUIT, SIGSEGV, SIGSYS, SIGTERM, SIGTRAP, SIGTSTP,
            SIGTTIN, SIGTTOU, SIGUSR1, SIGUSR2, SIGXCPU, SIGXFSZ
        };
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        for (size_t i = 0; i < sizeof(reset_sigs) / sizeof(reset_sigs[0]); ++i) {
            sigaction(reset_sigs[i], &sa, NULL);
        }

        if (setsid() < 0) {
            report_child_error(err_pipe_wr, POCKETSEC_STEP_SETSID, errno);
            _exit(127);
        }

        int slave_fd = open(slave_name, O_RDWR);
        if (slave_fd < 0) {
            report_child_error(err_pipe_wr, POCKETSEC_STEP_OPEN_SLAVE, errno);
            _exit(127);
        }

        (void)ioctl(slave_fd, TIOCSCTTY, 0);

        int dup_rc;
        do {
            dup_rc = dup2(slave_fd, STDIN_FILENO);
        } while (dup_rc < 0 && errno == EINTR);
        if (dup_rc < 0) {
            report_child_error(err_pipe_wr, POCKETSEC_STEP_DUP2, errno);
            _exit(127);
        }
        do {
            dup_rc = dup2(slave_fd, STDOUT_FILENO);
        } while (dup_rc < 0 && errno == EINTR);
        if (dup_rc < 0) {
            report_child_error(err_pipe_wr, POCKETSEC_STEP_DUP2, errno);
            _exit(127);
        }
        do {
            dup_rc = dup2(slave_fd, STDERR_FILENO);
        } while (dup_rc < 0 && errno == EINTR);
        if (dup_rc < 0) {
            report_child_error(err_pipe_wr, POCKETSEC_STEP_DUP2, errno);
            _exit(127);
        }
        if (slave_fd > STDERR_FILENO) {
            raw_close_fd(slave_fd);
        }

        close_inherited_fds_from(3, err_pipe_wr);

        if (working_dir != NULL && working_dir[0] != '\0') {
            if (chdir(working_dir) != 0) {
                report_child_error(err_pipe_wr, POCKETSEC_STEP_CHDIR, errno);
                _exit(127);
            }
        }

        execve(executable_path, argv, effective_envp);
        report_child_error(err_pipe_wr, POCKETSEC_STEP_EXECVE, errno);
        _exit(127);
    }

    /* Parent process: close write end, wait for O_CLOEXEC EOF or child error payload. */
    close(err_pipe[1]);

    struct pocketsec_child_error child_err;
    memset(&child_err, 0, sizeof(child_err));
    uint8_t *err_ptr = (uint8_t *)&child_err;
    size_t err_bytes = 0;
    while (err_bytes < sizeof(child_err)) {
        ssize_t n = read(err_pipe[0], err_ptr + err_bytes, sizeof(child_err) - err_bytes);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        err_bytes += (size_t)n;
    }
    close(err_pipe[0]);

    if (err_bytes == sizeof(child_err)) {
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        close(master_fd);
        close(wakeup_fd);
        char prefix[128];
        snprintf(prefix, sizeof(prefix), "PTY child failed at '%s'", pocketsec_pty_step_name(child_err.step));
        set_error(out_error, child_err.step, (int)child_err.err_num, prefix);
        return -1;
    }

    out_result->master_fd = master_fd;
    out_result->pid = pid;
    out_result->wakeup_fd = wakeup_fd;
    return 0;
}

ssize_t pocketsec_pty_read(
    int master_fd,
    int wakeup_fd,
    void *buf,
    size_t len,
    int *out_errno
) {
    if (out_errno != NULL) {
        *out_errno = 0;
    }
    if (master_fd < 0 || wakeup_fd < 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        if (out_errno != NULL) {
            *out_errno = EINVAL;
        }
        return -2;
    }

    size_t to_read = (len < (size_t)POCKETSEC_IO_CHUNK) ? len : (size_t)POCKETSEC_IO_CHUNK;
    for (;;) {
        struct pollfd fds[2];
        fds[0].fd = master_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = wakeup_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int poll_rc;
        do {
            poll_rc = poll(fds, 2, -1);
        } while (poll_rc < 0 && errno == EINTR);

        if (poll_rc < 0) {
            if (errno == EBADF) {
                return -1;
            }
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return -2;
        }

        if ((fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            return -1;
        }
        if ((fds[0].revents & POLLIN) == 0) {
            if ((fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                return -1;
            }
            return 0;
        }

        ssize_t n;
        do {
            n = read(master_fd, buf, to_read);
        } while (n < 0 && errno == EINTR);

        if (n == 0) {
            return -1;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if ((fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                    return -1;
                }
                continue;
            }
            if (errno == EIO || errno == EBADF) {
                return -1;
            }
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return -2;
        }

        return n;
    }
}

void pocketsec_pty_wakeup(int wakeup_fd) {
    if (wakeup_fd < 0) {
        return;
    }
    uint64_t one = 1;
    ssize_t n;
    do {
        n = write(wakeup_fd, &one, sizeof(one));
    } while (n < 0 && errno == EINTR);
    (void)n;
}

ssize_t pocketsec_pty_write(
    int master_fd,
    int wakeup_fd,
    const void *buf,
    size_t len,
    int *out_errno
) {
    if (out_errno != NULL) {
        *out_errno = 0;
    }
    if (master_fd < 0 || wakeup_fd < 0) {
        if (out_errno != NULL) {
            *out_errno = EBADF;
        }
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        if (out_errno != NULL) {
            *out_errno = EINVAL;
        }
        return -1;
    }

    const uint8_t *ptr = (const uint8_t *)buf;
    size_t total_written = 0;
    while (total_written < len) {
        struct pollfd fds[2];
        fds[0].fd = master_fd;
        fds[0].events = POLLOUT;
        fds[0].revents = 0;
        fds[1].fd = wakeup_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int poll_rc;
        do {
            poll_rc = poll(fds, 2, -1);
        } while (poll_rc < 0 && errno == EINTR);

        if (poll_rc < 0) {
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return -1;
        }

        if ((fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
            if (out_errno != NULL) {
                *out_errno = ECANCELED;
            }
            return -1;
        }

        if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            if (out_errno != NULL) {
                *out_errno = ((fds[0].revents & POLLNVAL) != 0) ? EBADF : EIO;
            }
            return -1;
        }

        if ((fds[0].revents & POLLOUT) == 0) {
            continue;
        }

        size_t remaining = len - total_written;
        size_t chunk = (remaining < (size_t)POCKETSEC_IO_CHUNK) ? remaining : (size_t)POCKETSEC_IO_CHUNK;
        ssize_t n;
        do {
            n = write(master_fd, ptr + total_written, chunk);
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return -1;
        }
        if (n == 0) {
            if (out_errno != NULL) {
                *out_errno = EIO;
            }
            return -1;
        }
        total_written += (size_t)n;
    }

    return (ssize_t)total_written;
}

int pocketsec_pty_is_echo_disabled(int master_fd) {
    if (master_fd < 0) {
        return 0;
    }
    struct termios tio;
    if (tcgetattr(master_fd, &tio) != 0) {
        return 0;
    }
    /*
     * Canonical password prompts (readpassphrase/getpass/sudo/su/stty -echo) clear ECHO while
     * keeping ICANON enabled. Interactive raw/line-editing prompts (libedit/readline/ssh raw
     * mode) clear BOTH ECHO and ICANON and must NOT trigger password masking.
     */
    return ((tio.c_lflag & ECHO) == 0 && (tio.c_lflag & ICANON) != 0) ? 1 : 0;
}

int pocketsec_pty_set_window_size(int master_fd, int rows, int cols) {
    if (master_fd < 0) {
        return 0;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)clamp_int(rows, POCKETSEC_MIN_ROWS, POCKETSEC_MAX_ROWS);
    ws.ws_col = (unsigned short)clamp_int(cols, POCKETSEC_MIN_COLS, POCKETSEC_MAX_COLS);
    return (ioctl(master_fd, TIOCSWINSZ, &ws) == 0) ? 1 : 0;
}

int pocketsec_pty_signal_group(pid_t pid, int sig) {
    if (pid <= 1) {
        return -1;
    }
    if (kill(-pid, sig) == 0) {
        return 0;
    }
    if (errno == ESRCH && kill(pid, sig) == 0) {
        return 0;
    }
    return -1;
}

int pocketsec_pty_wait(pid_t pid, int no_hang) {
    if (pid <= 1) {
        return -2;
    }
    int status = 0;
    int options = (no_hang != 0) ? WNOHANG : 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, options);
    } while (r < 0 && errno == EINTR);

    if (r == 0) {
        return -1;
    }
    if (r < 0) {
        return -2;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 0;
}

void pocketsec_pty_close_fd(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}
