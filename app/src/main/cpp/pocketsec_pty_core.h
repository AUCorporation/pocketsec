/*
 * PocketSec first-party POSIX PTY core header (MIT License).
 *
 * Pure POSIX/Linux PTY lifecycle helpers with zero JNI dependency so the core
 * can be compiled into libpocketsec_pty.so (Android NDK) and tested directly on
 * Linux hosts under AddressSanitizer + UndefinedBehaviorSanitizer.
 */

#ifndef POCKETSEC_PTY_CORE_H
#define POCKETSEC_PTY_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define POCKETSEC_MIN_ROWS 10
#define POCKETSEC_MAX_ROWS 500
#define POCKETSEC_MIN_COLS 20
#define POCKETSEC_MAX_COLS 500
#define POCKETSEC_IO_CHUNK 4096
#define POCKETSEC_MAX_FALLBACK_FD 4096

#define POCKETSEC_STEP_NONE       0
#define POCKETSEC_STEP_SETSID     1
#define POCKETSEC_STEP_OPEN_SLAVE 2
#define POCKETSEC_STEP_TIOCSCTTY  3
#define POCKETSEC_STEP_DUP2       4
#define POCKETSEC_STEP_CHDIR      5
#define POCKETSEC_STEP_EXECVE     6

struct pocketsec_pty_spawn_result {
    int master_fd;
    pid_t pid;
    int wakeup_fd;
};

struct pocketsec_pty_error {
    int32_t step;
    int err_num;
    char prefix[128];
};

const char *pocketsec_pty_step_name(int32_t step);

int pocketsec_pty_spawn(
    const char *executable_path,
    char *const argv[],
    char *const envp[],
    const char *working_dir,
    int rows,
    int cols,
    struct pocketsec_pty_spawn_result *out_result,
    struct pocketsec_pty_error *out_error
);

/*
 * Polls master_fd and wakeup_fd and reads up to len bytes into buf.
 * Returns:
 *   >0 : number of bytes read
 *    0 : len == 0 or poll returned without POLLIN/hangup
 *   -1 : EOF, EIO, EBADF, hangup, or wakeup triggered
 *   -2 : unexpected poll/read error (*out_errno populated)
 */
ssize_t pocketsec_pty_read(
    int master_fd,
    int wakeup_fd,
    void *buf,
    size_t len,
    int *out_errno
);

void pocketsec_pty_wakeup(int wakeup_fd);

/*
 * Polls master_fd (POLLOUT) and wakeup_fd (POLLIN) and writes len bytes from buf
 * to master_fd in POCKETSEC_IO_CHUNK loops without blocking indefinitely.
 * Returns (ssize_t)len on success, or -1 on wakeup/hangup/error (*out_errno populated;
 * *out_errno is ECANCELED when unblocked via wakeup_fd).
 */
ssize_t pocketsec_pty_write(
    int master_fd,
    int wakeup_fd,
    const void *buf,
    size_t len,
    int *out_errno
);

/* Returns 1 if ECHO is disabled on master_fd, 0 otherwise. */
int pocketsec_pty_is_echo_disabled(int master_fd);

/* Returns 1 if TIOCSWINSZ succeeded, 0 otherwise. */
int pocketsec_pty_set_window_size(int master_fd, int rows, int cols);

/* Returns 0 on success, -1 on failure (rejects pid <= 1; falls back on ESRCH). */
int pocketsec_pty_signal_group(pid_t pid, int sig);

/*
 * Waits for pid (rejects pid <= 1 returning -2).
 * Returns -1 when no_hang != 0 and process is still running, -2 on error,
 * 0..255 on normal exit, or 128 + WTERMSIG when terminated by a signal.
 */
int pocketsec_pty_wait(pid_t pid, int no_hang);

void pocketsec_pty_close_fd(int fd);

#endif /* POCKETSEC_PTY_CORE_H */
