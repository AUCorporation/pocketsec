/*
 * PocketSec standalone Linux host test suite for pocketsec_pty_core.c (MIT License).
 *
 * Self-re-execs via /proc/self/exe with --helper=<mode> flags (zero shell invocation,
 * zero external binary path dependencies). Designed for gcc/clang under:
 *   -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -pthread
 */

#define _GNU_SOURCE

#include "../pocketsec_pty_core.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define ASSERT_TRUE(cond, msg)                                                           \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg));            \
            return 1;                                                                    \
        }                                                                                \
    } while (0)

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(long ms) {
    struct timespec req;
    req.tv_sec = ms / 1000L;
    req.tv_nsec = (ms % 1000L) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {}
}

static int write_all_fd(int fd, const char *str) {
    size_t len = strlen(str);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, str + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int read_line_with_timeout(int fd, char *buf, size_t buf_size, int timeout_ms) {
    if (buf_size == 0) {
        return -1;
    }
    size_t pos = 0;
    int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
    while (pos + 1U < buf_size) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0) {
            return -1;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)rem);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (prc == 0) {
            return -1;
        }
        char ch = '\0';
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        if (ch == '\n') {
            break;
        }
        if (ch != '\r') {
            buf[pos++] = ch;
        }
    }
    buf[pos] = '\0';
    return 0;
}

/*
 * Reads from master_fd via pocketsec_pty_read() using a bounded poll deadline until
 * needle appears in out_buf. Returns 0 on match, -1 on timeout/EOF/error.
 */
static int read_until_substr(
    int master_fd,
    int wakeup_fd,
    char *out_buf,
    size_t out_buf_size,
    size_t *io_len,
    const char *needle,
    int timeout_ms
) {
    int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
    if (strstr(out_buf, needle) != NULL) {
        return 0;
    }

    while (*io_len + 1U < out_buf_size) {
        int64_t rem = deadline - monotonic_ms();
        if (rem <= 0) {
            return -1;
        }

        struct pollfd pfd;
        pfd.fd = master_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc;
        do {
            prc = poll(&pfd, 1, (int)rem);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0) {
            return -1;
        }

        int err_num = 0;
        ssize_t n = pocketsec_pty_read(
            master_fd,
            wakeup_fd,
            out_buf + *io_len,
            out_buf_size - 1U - *io_len,
            &err_num
        );
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            continue;
        }
        *io_len += (size_t)n;
        out_buf[*io_len] = '\0';
        if (strstr(out_buf, needle) != NULL) {
            return 0;
        }
    }
    return -1;
}

/* ============================================================================
 * Child helper modes (invoked via /proc/self/exe --helper=<mode>)
 * ============================================================================ */

static int helper_env_check(int argc, char **argv) {
    if (argc < 5) {
        return 2;
    }
    int extra_fd = atoi(argv[2]);
    int expected_rows = atoi(argv[3]);
    int expected_cols = atoi(argv[4]);

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO) || !isatty(STDERR_FILENO)) {
        (void)write_all_fd(STDOUT_FILENO, "ERR:NOT_TTY\n");
        return 10;
    }

    errno = 0;
    if (fcntl(extra_fd, F_GETFD) != -1 || errno != EBADF) {
        (void)write_all_fd(STDOUT_FILENO, "ERR:FD_LEAKED\n");
        return 11;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    if (sigaction(SIGUSR1, NULL, &sa) != 0 || sa.sa_handler != SIG_DFL) {
        (void)write_all_fd(STDOUT_FILENO, "ERR:SIGUSR1_NOT_DFL\n");
        return 12;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) != 0) {
        (void)write_all_fd(STDOUT_FILENO, "ERR:TIOCGWINSZ_FAIL\n");
        return 13;
    }
    if ((int)ws.ws_row != expected_rows || (int)ws.ws_col != expected_cols) {
        char msg[128];
        snprintf(msg, sizeof(msg), "ERR:WINSZ:%u:%u\n", (unsigned int)ws.ws_row, (unsigned int)ws.ws_col);
        (void)write_all_fd(STDOUT_FILENO, msg);
        return 14;
    }

    char ok_msg[128];
    snprintf(ok_msg, sizeof(ok_msg), "ENV_CHECK_OK:%u:%u\n", (unsigned int)ws.ws_row, (unsigned int)ws.ws_col);
    (void)write_all_fd(STDOUT_FILENO, ok_msg);
    return 0;
}

static int helper_prompt(void) {
    if (write_all_fd(STDOUT_FILENO, "prompt> ") != 0) {
        return 20;
    }
    char line[256];
    if (read_line_with_timeout(STDIN_FILENO, line, sizeof(line), 5000) != 0) {
        return 21;
    }
    char reply[300];
    snprintf(reply, sizeof(reply), "GOT:%s\n", line);
    if (write_all_fd(STDOUT_FILENO, reply) != 0) {
        return 22;
    }
    return 0;
}

static int helper_echo_toggle(void) {
    struct termios orig;
    if (tcgetattr(STDIN_FILENO, &orig) != 0) {
        return 30;
    }
    struct termios noecho = orig;
    noecho.c_lflag &= ~(tcflag_t)ECHO;
    noecho.c_lflag |= (tcflag_t)ICANON;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &noecho) != 0) {
        return 31;
    }

    if (write_all_fd(STDOUT_FILENO, "password: ") != 0) {
        return 32;
    }

    char secret[128];
    if (read_line_with_timeout(STDIN_FILENO, secret, sizeof(secret), 5000) != 0) {
        return 33;
    }
    if (strcmp(secret, "secret") != 0) {
        return 34;
    }

    /* Enter raw/non-canonical mode (~(ECHO | ICANON)) like libedit/readline/ssh interactive mode. */
    struct termios raw = orig;
    raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
        return 38;
    }
    if (write_all_fd(STDOUT_FILENO, "RAW_MODE_READY\n") != 0) {
        return 39;
    }
    char raw_ack[64];
    if (read_line_with_timeout(STDIN_FILENO, raw_ack, sizeof(raw_ack), 5000) != 0) {
        return 40;
    }

    if (tcsetattr(STDIN_FILENO, TCSANOW, &orig) != 0) {
        return 35;
    }
    if (write_all_fd(STDOUT_FILENO, "DONE_ECHO_ON\n") != 0) {
        return 36;
    }

    /* Wait for parent acknowledgement so tcgetattr(master_fd) runs before slave closes. */
    char ack[64];
    if (read_line_with_timeout(STDIN_FILENO, ack, sizeof(ack), 5000) != 0) {
        return 37;
    }
    return 0;
}

static int helper_sleep(void) {
    (void)write_all_fd(STDOUT_FILENO, "SLEEPING\n");
    (void)poll(NULL, 0, 10000);
    return 0;
}

static int helper_ignore_sigterm(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0) {
        return 40;
    }
    if (getpgrp() != getpid()) {
        (void)write_all_fd(STDOUT_FILENO, "ERR:NOT_PGRP_LEADER\n");
        return 41;
    }
    (void)write_all_fd(STDOUT_FILENO, "READY\n");
    int64_t deadline = monotonic_ms() + 15000LL;
    while (monotonic_ms() < deadline) {
        (void)poll(NULL, 0, 200);
    }
    return 42;
}

static int helper_ignore_stdin(void) {
    (void)write_all_fd(STDOUT_FILENO, "STALLED\n");
    int64_t deadline = monotonic_ms() + 15000LL;
    while (monotonic_ms() < deadline) {
        (void)poll(NULL, 0, 200);
    }
    return 0;
}

/* ============================================================================
 * Test Cases
 * ============================================================================ */

static int test_1_spawn_fd_cleanup_signal_reset_winsize(const char *self_exe) {
    int extra_pipe[2] = { -1, -1 };
    ASSERT_TRUE(pipe(extra_pipe) == 0, "pipe() for extra inherited fd failed");
    int extra_fd = fcntl(extra_pipe[0], F_DUPFD, 50);
    close(extra_pipe[0]);
    close(extra_pipe[1]);
    ASSERT_TRUE(extra_fd >= 50, "fcntl(F_DUPFD, 50) for non-CLOEXEC test fd failed");

    struct sigaction ign_sa;
    struct sigaction prev_sa;
    memset(&ign_sa, 0, sizeof(ign_sa));
    ign_sa.sa_handler = SIG_IGN;
    sigemptyset(&ign_sa.sa_mask);
    ASSERT_TRUE(sigaction(SIGUSR1, &ign_sa, &prev_sa) == 0, "sigaction(SIGUSR1, SIG_IGN) failed");

    char fd_arg[32];
    snprintf(fd_arg, sizeof(fd_arg), "%d", extra_fd);
    char *argv[] = { (char *)self_exe, "--helper=env_check", fd_arg, "42", "132", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    int rc = pocketsec_pty_spawn(self_exe, argv, envp, "/tmp", 42, 132, &res, &err);

    (void)sigaction(SIGUSR1, &prev_sa, NULL);
    close(extra_fd);

    ASSERT_TRUE(rc == 0, "pocketsec_pty_spawn failed");
    ASSERT_TRUE(res.master_fd >= 0 && res.wakeup_fd >= 0 && res.pid > 1, "invalid spawn result");

    char out_buf[1024];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    int match_rc = read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "ENV_CHECK_OK:42:132", 5000);
    ASSERT_TRUE(match_rc == 0, "did not observe ENV_CHECK_OK:42:132 from child helper");

    /* Also verify TIOCSWINSZ clamping via pocketsec_pty_set_window_size (5->10, 999->500). */
    ASSERT_TRUE(pocketsec_pty_set_window_size(res.master_fd, 5, 999) == 1, "set_window_size failed");
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ASSERT_TRUE(ioctl(res.master_fd, TIOCGWINSZ, &ws) == 0, "ioctl(TIOCGWINSZ) failed");
    ASSERT_TRUE(ws.ws_row == POCKETSEC_MIN_ROWS && ws.ws_col == POCKETSEC_MAX_COLS, "winsize clamp mismatch");

    int exit_code = pocketsec_pty_wait(res.pid, 0);
    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);
    ASSERT_TRUE(exit_code == 0, "child helper did not exit with code 0");

    printf("PASS test_1_spawn_fd_cleanup_signal_reset_winsize\n");
    return 0;
}

static int test_2_err_pipe_execve_and_chdir_reporting(const char *self_exe) {
    /* 2a: Nonexistent executable -> POCKETSEC_STEP_EXECVE + ENOENT. */
    char *missing_argv[] = { "/nonexistent/pocketsec_missing_binary", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };
    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    int rc = pocketsec_pty_spawn(
        "/nonexistent/pocketsec_missing_binary",
        missing_argv,
        envp,
        NULL,
        24,
        80,
        &res,
        &err
    );
    ASSERT_TRUE(rc == -1, "expected spawn failure for nonexistent binary");
    ASSERT_TRUE(err.step == POCKETSEC_STEP_EXECVE, "expected POCKETSEC_STEP_EXECVE");
    ASSERT_TRUE(err.err_num == ENOENT, "expected ENOENT for nonexistent binary");
    ASSERT_TRUE(res.master_fd == -1 && res.wakeup_fd == -1 && res.pid == -1, "expected clean failure result");

    /* 2b: Invalid working_dir -> POCKETSEC_STEP_CHDIR + ENOENT. */
    char *sleep_argv[] = { (char *)self_exe, "--helper=sleep", NULL };
    rc = pocketsec_pty_spawn(
        self_exe,
        sleep_argv,
        envp,
        "/nonexistent/pocketsec_missing_dir",
        24,
        80,
        &res,
        &err
    );
    ASSERT_TRUE(rc == -1, "expected spawn failure for nonexistent working_dir");
    ASSERT_TRUE(err.step == POCKETSEC_STEP_CHDIR, "expected POCKETSEC_STEP_CHDIR");
    ASSERT_TRUE(err.err_num == ENOENT, "expected ENOENT for nonexistent working_dir");

    /* Confirm no unreaped zombie children remain. */
    int st = 0;
    pid_t zombie = waitpid(-1, &st, WNOHANG);
    ASSERT_TRUE(zombie <= 0, "unexpected unreaped child process left behind");

    printf("PASS test_2_err_pipe_execve_and_chdir_reporting\n");
    return 0;
}

static int test_3_incomplete_prompt_and_interactive_roundtrip(const char *self_exe) {
    char *argv[] = { (char *)self_exe, "--helper=prompt", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    ASSERT_TRUE(pocketsec_pty_spawn(self_exe, argv, envp, NULL, 24, 80, &res, &err) == 0, "spawn failed");

    char out_buf[1024];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "prompt> ", 5000) == 0,
        "incomplete prompt without newline was not received promptly"
    );
    ASSERT_TRUE(strchr(out_buf, '\n') == NULL, "prompt should arrive without trailing newline");

    int write_err = 0;
    const char *input = "hello_pty\n";
    ssize_t written = pocketsec_pty_write(res.master_fd, res.wakeup_fd, input, strlen(input), &write_err);
    ASSERT_TRUE(written == (ssize_t)strlen(input) && write_err == 0, "pocketsec_pty_write failed");

    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "GOT:hello_pty", 5000) == 0,
        "expected GOT:hello_pty reply from helper"
    );

    int exit_code = pocketsec_pty_wait(res.pid, 0);
    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);
    ASSERT_TRUE(exit_code == 0, "prompt helper did not exit 0");

    printf("PASS test_3_incomplete_prompt_and_interactive_roundtrip\n");
    return 0;
}

static int test_4_termios_echo_off_and_on_detection(const char *self_exe) {
    char *argv[] = { (char *)self_exe, "--helper=echo_toggle", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    ASSERT_TRUE(pocketsec_pty_spawn(self_exe, argv, envp, NULL, 24, 80, &res, &err) == 0, "spawn failed");

    char out_buf[1024];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "password: ", 5000) == 0,
        "did not receive password prompt"
    );
    ASSERT_TRUE(pocketsec_pty_is_echo_disabled(res.master_fd) == 1, "expected ECHO disabled during password prompt");

    int write_err = 0;
    const char *secret_line = "secret\n";
    ASSERT_TRUE(
        pocketsec_pty_write(res.master_fd, res.wakeup_fd, secret_line, strlen(secret_line), &write_err) == (ssize_t)strlen(secret_line),
        "failed to write secret line"
    );

    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "RAW_MODE_READY", 5000) == 0,
        "did not receive RAW_MODE_READY"
    );
    ASSERT_TRUE(
        pocketsec_pty_is_echo_disabled(res.master_fd) == 0,
        "raw/non-canonical mode (~ECHO & ~ICANON) must NOT report echo-disabled password masking"
    );

    const char *raw_ack = "raw\n";
    ASSERT_TRUE(
        pocketsec_pty_write(res.master_fd, res.wakeup_fd, raw_ack, strlen(raw_ack), &write_err) == (ssize_t)strlen(raw_ack),
        "failed to write raw mode ack"
    );

    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "DONE_ECHO_ON", 5000) == 0,
        "did not receive DONE_ECHO_ON"
    );
    ASSERT_TRUE(strstr(out_buf, "secret") == NULL, "password must not be echoed when ECHO is disabled");
    ASSERT_TRUE(pocketsec_pty_is_echo_disabled(res.master_fd) == 0, "expected ECHO re-enabled after password prompt");

    const char *ack = "ack\n";
    ASSERT_TRUE(
        pocketsec_pty_write(res.master_fd, res.wakeup_fd, ack, strlen(ack), &write_err) == (ssize_t)strlen(ack),
        "failed to write ack"
    );

    int exit_code = pocketsec_pty_wait(res.pid, 0);
    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);
    ASSERT_TRUE(exit_code == 0, "echo_toggle helper did not exit 0");

    printf("PASS test_4_termios_echo_off_and_on_detection\n");
    return 0;
}

struct wakeup_reader_ctx {
    int master_fd;
    int wakeup_fd;
    ssize_t read_rc;
    int read_errno;
};

static void *wakeup_reader_thread(void *arg) {
    struct wakeup_reader_ctx *ctx = (struct wakeup_reader_ctx *)arg;
    char buf[256];
    ctx->read_rc = pocketsec_pty_read(ctx->master_fd, ctx->wakeup_fd, buf, sizeof(buf), &ctx->read_errno);
    return NULL;
}

static int test_5_eventfd_poll_race_free_wakeup(const char *self_exe) {
    char *argv[] = { (char *)self_exe, "--helper=sleep", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    ASSERT_TRUE(pocketsec_pty_spawn(self_exe, argv, envp, NULL, 24, 80, &res, &err) == 0, "spawn failed");

    char out_buf[256];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "SLEEPING", 5000) == 0,
        "sleep helper did not print SLEEPING"
    );

    struct wakeup_reader_ctx ctx;
    ctx.master_fd = res.master_fd;
    ctx.wakeup_fd = res.wakeup_fd;
    ctx.read_rc = 0;
    ctx.read_errno = 0;

    pthread_t tid;
    ASSERT_TRUE(pthread_create(&tid, NULL, wakeup_reader_thread, &ctx) == 0, "pthread_create failed");

    /* Give reader thread time to enter poll() on {master_fd, wakeup_fd}. */
    sleep_ms(60);

    int64_t t0 = monotonic_ms();
    pocketsec_pty_wakeup(res.wakeup_fd);
    ASSERT_TRUE(pthread_join(tid, NULL) == 0, "pthread_join failed");
    int64_t elapsed = monotonic_ms() - t0;

    ASSERT_TRUE(ctx.read_rc == -1, "expected pocketsec_pty_read to return -1 on wakeup");
    ASSERT_TRUE(elapsed < 2000LL, "reader thread did not unblock promptly after wakeup");

    ASSERT_TRUE(pocketsec_pty_signal_group(res.pid, SIGKILL) == 0, "SIGKILL failed");
    int exit_code = pocketsec_pty_wait(res.pid, 0);
    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);
    ASSERT_TRUE(exit_code == 128 + SIGKILL, "expected 128+SIGKILL after terminating sleep helper");

    printf("PASS test_5_eventfd_poll_race_free_wakeup\n");
    return 0;
}

static int test_6_sigterm_to_sigkill_process_group_teardown(const char *self_exe) {
    /* Verify invalid PID guards first. */
    ASSERT_TRUE(pocketsec_pty_signal_group(0, SIGTERM) == -1, "pid=0 must be rejected");
    ASSERT_TRUE(pocketsec_pty_signal_group(1, SIGTERM) == -1, "pid=1 must be rejected");
    ASSERT_TRUE(pocketsec_pty_signal_group(-10, SIGTERM) == -1, "negative pid must be rejected");
    ASSERT_TRUE(pocketsec_pty_wait(0, 1) == -2, "wait(pid=0) must be rejected");
    ASSERT_TRUE(pocketsec_pty_wait(1, 0) == -2, "wait(pid=1) must be rejected");

    char *argv[] = { (char *)self_exe, "--helper=ignore_sigterm", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    ASSERT_TRUE(pocketsec_pty_spawn(self_exe, argv, envp, NULL, 24, 80, &res, &err) == 0, "spawn failed");

    char out_buf[256];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "READY", 5000) == 0,
        "ignore_sigterm helper did not print READY"
    );

    ASSERT_TRUE(pocketsec_pty_signal_group(res.pid, SIGTERM) == 0, "SIGTERM failed");
    sleep_ms(60);
    ASSERT_TRUE(pocketsec_pty_wait(res.pid, 1) == -1, "process ignoring SIGTERM should still be running");

    ASSERT_TRUE(pocketsec_pty_signal_group(res.pid, SIGKILL) == 0, "SIGKILL failed");
    int exit_code = pocketsec_pty_wait(res.pid, 0);
    ASSERT_TRUE(exit_code == 128 + SIGKILL, "expected exit code 137 (128 + SIGKILL)");

    errno = 0;
    int pgrp_probe = kill(-res.pid, 0);
    ASSERT_TRUE(pgrp_probe == -1 && errno == ESRCH, "process group still exists after SIGKILL + reap");

    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);

    printf("PASS test_6_sigterm_to_sigkill_process_group_teardown\n");
    return 0;
}

struct wakeup_writer_ctx {
    int master_fd;
    int wakeup_fd;
    ssize_t write_rc;
    int write_errno;
    int completed;
};

static void *wakeup_writer_thread(void *arg) {
    struct wakeup_writer_ctx *ctx = (struct wakeup_writer_ctx *)arg;
    uint8_t payload[65536];
    memset(payload, 'A', sizeof(payload));
    for (int i = 0; i < 64; ++i) {
        ctx->write_rc = pocketsec_pty_write(
            ctx->master_fd,
            ctx->wakeup_fd,
            payload,
            sizeof(payload),
            &ctx->write_errno
        );
        if (ctx->write_rc < 0) {
            break;
        }
    }
    ctx->completed = 1;
    return NULL;
}

static int test_7_blocked_write_wakeup(const char *self_exe) {
    char *argv[] = { (char *)self_exe, "--helper=ignore_stdin", NULL };
    char *envp[] = { "POCKETSEC_HOST_TEST=1", NULL };

    struct pocketsec_pty_spawn_result res;
    struct pocketsec_pty_error err;
    ASSERT_TRUE(pocketsec_pty_spawn(self_exe, argv, envp, NULL, 24, 80, &res, &err) == 0, "spawn failed");

    char out_buf[256];
    memset(out_buf, 0, sizeof(out_buf));
    size_t out_len = 0;
    ASSERT_TRUE(
        read_until_substr(res.master_fd, res.wakeup_fd, out_buf, sizeof(out_buf), &out_len, "STALLED", 5000) == 0,
        "ignore_stdin helper did not print STALLED"
    );

    struct wakeup_writer_ctx ctx;
    ctx.master_fd = res.master_fd;
    ctx.wakeup_fd = res.wakeup_fd;
    ctx.write_rc = 0;
    ctx.write_errno = 0;
    ctx.completed = 0;

    pthread_t tid;
    ASSERT_TRUE(pthread_create(&tid, NULL, wakeup_writer_thread, &ctx) == 0, "pthread_create failed");

    /* Give writer thread time to fill kernel PTY input buffer and block in poll(POLLOUT). */
    sleep_ms(120);

    int64_t t0 = monotonic_ms();
    pocketsec_pty_wakeup(res.wakeup_fd);
    ASSERT_TRUE(pthread_join(tid, NULL) == 0, "pthread_join failed");
    int64_t elapsed = monotonic_ms() - t0;

    ASSERT_TRUE(ctx.completed == 1, "writer thread did not finish");
    ASSERT_TRUE(ctx.write_rc == -1, "expected pocketsec_pty_write to return -1 on wakeup");
    ASSERT_TRUE(ctx.write_errno == ECANCELED, "expected ECANCELED when unblocked by wakeup_fd");
    ASSERT_TRUE(elapsed < 2000LL, "writer thread did not unblock promptly after wakeup");

    ASSERT_TRUE(pocketsec_pty_signal_group(res.pid, SIGKILL) == 0, "SIGKILL failed");
    int exit_code = pocketsec_pty_wait(res.pid, 0);
    pocketsec_pty_close_fd(res.master_fd);
    pocketsec_pty_close_fd(res.wakeup_fd);
    ASSERT_TRUE(exit_code == 128 + SIGKILL, "expected 128+SIGKILL after terminating ignore_stdin helper");

    printf("PASS test_7_blocked_write_wakeup\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2) {
        if (strcmp(argv[1], "--helper=env_check") == 0) {
            return helper_env_check(argc, argv);
        }
        if (strcmp(argv[1], "--helper=prompt") == 0) {
            return helper_prompt();
        }
        if (strcmp(argv[1], "--helper=echo_toggle") == 0) {
            return helper_echo_toggle();
        }
        if (strcmp(argv[1], "--helper=sleep") == 0) {
            return helper_sleep();
        }
        if (strcmp(argv[1], "--helper=ignore_sigterm") == 0) {
            return helper_ignore_sigterm();
        }
        if (strcmp(argv[1], "--helper=ignore_stdin") == 0) {
            return helper_ignore_stdin();
        }
    }

    char self_exe[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
    if (len <= 0) {
        fprintf(stderr, "FAIL: readlink(/proc/self/exe) failed: %s\n", strerror(errno));
        return 1;
    }
    self_exe[(size_t)len] = '\0';

    int failures = 0;
    failures += test_1_spawn_fd_cleanup_signal_reset_winsize(self_exe);
    failures += test_2_err_pipe_execve_and_chdir_reporting(self_exe);
    failures += test_3_incomplete_prompt_and_interactive_roundtrip(self_exe);
    failures += test_4_termios_echo_off_and_on_detection(self_exe);
    failures += test_5_eventfd_poll_race_free_wakeup(self_exe);
    failures += test_6_sigterm_to_sigkill_process_group_teardown(self_exe);
    failures += test_7_blocked_write_wakeup(self_exe);

    if (failures == 0) {
        printf("ALL 7 POCKETSEC PTY HOST TESTS PASSED\n");
        return 0;
    }
    fprintf(stderr, "POCKETSEC PTY HOST TESTS FAILED (%d failure(s))\n", failures);
    return 1;
}
