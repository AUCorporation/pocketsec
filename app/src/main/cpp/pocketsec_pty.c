/*
 * PocketSec first-party POSIX PTY JNI bridge (MIT License).
 *
 * Uses standard Bionic/POSIX libc only (zero third-party libraries) and executes
 * explicit argument vectors via execve() with zero shell invocation.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <jni.h>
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

#define POCKETSEC_MIN_ROWS 10
#define POCKETSEC_MAX_ROWS 500
#define POCKETSEC_MIN_COLS 20
#define POCKETSEC_MAX_COLS 500
#define POCKETSEC_IO_CHUNK 4096
#define POCKETSEC_MAX_FALLBACK_FD 4096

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

static void throw_exception(JNIEnv *env, const char *class_name, const char *prefix, int err_num) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    char msg[256];
    if (err_num != 0) {
        snprintf(msg, sizeof(msg), "%s: %s (errno=%d)", prefix, strerror(err_num), err_num);
    } else {
        snprintf(msg, sizeof(msg), "%s", prefix);
    }
    jclass ex_cls = (*env)->FindClass(env, class_name);
    if (ex_cls != NULL) {
        (*env)->ThrowNew(env, ex_cls, msg);
        (*env)->DeleteLocalRef(env, ex_cls);
    }
}

static void throw_io_exception(JNIEnv *env, const char *prefix, int err_num) {
    throw_exception(env, "java/io/IOException", prefix, err_num);
}

static void free_string_array(char **arr) {
    if (arr == NULL) {
        return;
    }
    for (size_t i = 0; arr[i] != NULL; ++i) {
        free(arr[i]);
    }
    free(arr);
}

static int dup_jstring_utf8(JNIEnv *env, jstring jstr, char **out_str) {
    if (jstr == NULL) {
        *out_str = NULL;
        return 0;
    }
    const char *utf = (*env)->GetStringUTFChars(env, jstr, NULL);
    if (utf == NULL) {
        return -1;
    }
    char *copy = strdup(utf);
    (*env)->ReleaseStringUTFChars(env, jstr, utf);
    if (copy == NULL) {
        errno = ENOMEM;
        return -1;
    }
    *out_str = copy;
    return 0;
}

static int dup_jstring_array(JNIEnv *env, jobjectArray jarr, char ***out_arr) {
    if (jarr == NULL) {
        char **empty = (char **)calloc(1, sizeof(char *));
        if (empty == NULL) {
            errno = ENOMEM;
            return -1;
        }
        *out_arr = empty;
        return 0;
    }

    jsize len = (*env)->GetArrayLength(env, jarr);
    if (len < 0) {
        errno = EINVAL;
        return -1;
    }
    size_t count = (size_t)len;
    if (count > (SIZE_MAX / sizeof(char *)) - 1U) {
        errno = ENOMEM;
        return -1;
    }

    char **arr = (char **)calloc(count + 1U, sizeof(char *));
    if (arr == NULL) {
        errno = ENOMEM;
        return -1;
    }

    for (jsize i = 0; i < len; ++i) {
        jstring elem = (jstring)(*env)->GetObjectArrayElement(env, jarr, i);
        if ((*env)->ExceptionCheck(env)) {
            if (elem != NULL) {
                (*env)->DeleteLocalRef(env, elem);
            }
            free_string_array(arr);
            return -1;
        }
        if (elem == NULL) {
            free_string_array(arr);
            errno = EINVAL;
            return -1;
        }
        int rc = dup_jstring_utf8(env, elem, &arr[(size_t)i]);
        (*env)->DeleteLocalRef(env, elem);
        if (rc != 0) {
            free_string_array(arr);
            return -1;
        }
    }
    arr[count] = NULL;
    *out_arr = arr;
    return 0;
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

/* Async-signal-safe helper executed only inside the forked child before execve(). */
static void close_inherited_fds_from(int min_fd) {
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
                if (parse_nonneg_fd(d_name, &fd) == 0 && fd >= min_fd && fd != dir_fd) {
                    close(fd);
                }
                pos += (long)reclen;
            }
        }
        close(dir_fd);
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
        close(fd);
    }
}

JNIEXPORT jintArray JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeSpawnPty(
    JNIEnv *env,
    jclass clazz,
    jstring executablePath,
    jobjectArray argv,
    jobjectArray envp,
    jstring workingDir,
    jint rows,
    jint cols
) {
    (void)clazz;

    if (executablePath == NULL || argv == NULL) {
        throw_io_exception(env, "executablePath and argv must not be null", 0);
        return NULL;
    }

    char *c_exec = NULL;
    char *c_cwd = NULL;
    char **c_argv = NULL;
    char **c_envp = NULL;
    int master_fd = -1;

    if (dup_jstring_utf8(env, executablePath, &c_exec) != 0 || c_exec == NULL || c_exec[0] == '\0') {
        int saved = errno;
        free(c_exec);
        throw_io_exception(env, "Invalid executablePath", saved);
        return NULL;
    }

    if (workingDir != NULL && dup_jstring_utf8(env, workingDir, &c_cwd) != 0) {
        int saved = errno;
        free(c_exec);
        free(c_cwd);
        throw_io_exception(env, "Failed to copy workingDir", saved);
        return NULL;
    }

    if (dup_jstring_array(env, argv, &c_argv) != 0 || c_argv[0] == NULL) {
        int saved = errno;
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        throw_io_exception(env, "Invalid argv array", saved);
        return NULL;
    }

    if (dup_jstring_array(env, envp, &c_envp) != 0) {
        int saved = errno;
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "Invalid envp array", saved);
        return NULL;
    }

    master_fd = open("/dev/ptmx", O_RDWR | O_CLOEXEC);
    if (master_fd < 0) {
        int saved = errno;
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "open(/dev/ptmx) failed", saved);
        return NULL;
    }

    if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
        int saved = errno;
        close(master_fd);
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "grantpt/unlockpt failed", saved);
        return NULL;
    }

    char slave_name[128];
    memset(slave_name, 0, sizeof(slave_name));
    int pts_rc = ptsname_r(master_fd, slave_name, sizeof(slave_name));
    if (pts_rc != 0 || slave_name[0] == '\0') {
        int saved = (pts_rc > 0) ? pts_rc : errno;
        close(master_fd);
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "ptsname_r failed", saved);
        return NULL;
    }

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)clamp_int((int)rows, POCKETSEC_MIN_ROWS, POCKETSEC_MAX_ROWS);
    ws.ws_col = (unsigned short)clamp_int((int)cols, POCKETSEC_MIN_COLS, POCKETSEC_MAX_COLS);
    (void)ioctl(master_fd, TIOCSWINSZ, &ws);

    int wakeup_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (wakeup_fd < 0) {
        int saved = errno;
        close(master_fd);
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "eventfd() failed", saved);
        return NULL;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(master_fd);
        close(wakeup_fd);
        free(c_exec);
        free(c_cwd);
        free_string_array(c_argv);
        free_string_array(c_envp);
        throw_io_exception(env, "fork() failed", saved);
        return NULL;
    }

    if (pid == 0) {
        /* Child process: async-signal-safe operations only. */
        close(master_fd);
        close(wakeup_fd);

        sigset_t empty_set;
        sigemptyset(&empty_set);
        sigprocmask(SIG_SETMASK, &empty_set, NULL);

        static const int reset_sigs[] = {
            SIGINT, SIGQUIT, SIGTERM, SIGPIPE, SIGCHLD, SIGTSTP, SIGTTIN, SIGTTOU
        };
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        for (size_t i = 0; i < sizeof(reset_sigs) / sizeof(reset_sigs[0]); ++i) {
            sigaction(reset_sigs[i], &sa, NULL);
        }

        if (setsid() < 0) {
            _exit(127);
        }

        int slave_fd = open(slave_name, O_RDWR);
        if (slave_fd < 0) {
            _exit(127);
        }

        (void)ioctl(slave_fd, TIOCSCTTY, 0);

        while (dup2(slave_fd, STDIN_FILENO) < 0 && errno == EINTR) {}
        while (dup2(slave_fd, STDOUT_FILENO) < 0 && errno == EINTR) {}
        while (dup2(slave_fd, STDERR_FILENO) < 0 && errno == EINTR) {}
        if (slave_fd > STDERR_FILENO) {
            close(slave_fd);
        }

        close_inherited_fds_from(3);

        if (c_cwd != NULL && c_cwd[0] != '\0') {
            if (chdir(c_cwd) != 0) {
                _exit(127);
            }
        }

        execve(c_exec, c_argv, c_envp);
        _exit(127);
    }

    /* Parent process: free pre-fork C buffers and return [masterFd, childPid, wakeupFd]. */
    free(c_exec);
    free(c_cwd);
    free_string_array(c_argv);
    free_string_array(c_envp);

    jintArray result = (*env)->NewIntArray(env, 3);
    if (result == NULL) {
        if (kill(-pid, SIGKILL) != 0 && errno == ESRCH) {
            kill(pid, SIGKILL);
        }
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        close(master_fd);
        close(wakeup_fd);
        return NULL;
    }

    jint triple[3];
    triple[0] = (jint)master_fd;
    triple[1] = (jint)pid;
    triple[2] = (jint)wakeup_fd;
    (*env)->SetIntArrayRegion(env, result, 0, 3, triple);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeRead(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jint wakeupFd,
    jbyteArray buffer,
    jint offset,
    jint length
) {
    (void)clazz;

    if (fd < 0 || wakeupFd < 0) {
        return -1;
    }
    if (buffer == NULL || offset < 0 || length < 0) {
        throw_exception(env, "java/lang/IllegalArgumentException", "Invalid read buffer parameters", 0);
        return -1;
    }
    jsize buf_len = (*env)->GetArrayLength(env, buffer);
    if ((jlong)offset + (jlong)length > (jlong)buf_len) {
        throw_exception(env, "java/lang/IndexOutOfBoundsException", "Read range exceeds buffer length", 0);
        return -1;
    }
    if (length == 0) {
        return 0;
    }

    struct pollfd fds[2];
    fds[0].fd = (int)fd;
    fds[0].events = POLLIN;
    fds[0].revents = 0;
    fds[1].fd = (int)wakeupFd;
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
        throw_io_exception(env, "PTY poll failed", errno);
        return -1;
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

    jbyte tmp[POCKETSEC_IO_CHUNK];
    size_t to_read = ((size_t)length < sizeof(tmp)) ? (size_t)length : sizeof(tmp);
    ssize_t n;
    do {
        n = read((int)fd, tmp, to_read);
    } while (n < 0 && errno == EINTR);

    if (n == 0) {
        return -1;
    }
    if (n < 0) {
        if (errno == EIO || errno == EBADF) {
            return -1;
        }
        throw_io_exception(env, "PTY read failed", errno);
        return -1;
    }

    (*env)->SetByteArrayRegion(env, buffer, offset, (jsize)n, tmp);
    return (jint)n;
}

JNIEXPORT void JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeWakeup(
    JNIEnv *env,
    jclass clazz,
    jint wakeupFd
) {
    (void)env;
    (void)clazz;

    if (wakeupFd < 0) {
        return;
    }
    uint64_t one = 1;
    ssize_t n;
    do {
        n = write((int)wakeupFd, &one, sizeof(one));
    } while (n < 0 && errno == EINTR);
    (void)n;
}

JNIEXPORT jint JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeWrite(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jbyteArray buffer,
    jint offset,
    jint length
) {
    (void)clazz;

    if (fd < 0) {
        throw_io_exception(env, "PTY master fd is closed", EBADF);
        return -1;
    }
    if (buffer == NULL || offset < 0 || length < 0) {
        throw_exception(env, "java/lang/IllegalArgumentException", "Invalid write buffer parameters", 0);
        return -1;
    }
    jsize buf_len = (*env)->GetArrayLength(env, buffer);
    if ((jlong)offset + (jlong)length > (jlong)buf_len) {
        throw_exception(env, "java/lang/IndexOutOfBoundsException", "Write range exceeds buffer length", 0);
        return -1;
    }
    if (length == 0) {
        return 0;
    }

    jbyte tmp[POCKETSEC_IO_CHUNK];
    jint total_written = 0;
    while (total_written < length) {
        jint remaining = length - total_written;
        jint chunk = (remaining < (jint)sizeof(tmp)) ? remaining : (jint)sizeof(tmp);
        (*env)->GetByteArrayRegion(env, buffer, offset + total_written, chunk, tmp);
        if ((*env)->ExceptionCheck(env)) {
            return -1;
        }

        size_t chunk_written = 0;
        while (chunk_written < (size_t)chunk) {
            ssize_t n = write((int)fd, tmp + chunk_written, (size_t)chunk - chunk_written);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw_io_exception(env, "PTY write failed", errno);
                return -1;
            }
            if (n == 0) {
                throw_io_exception(env, "PTY write returned 0 bytes", EIO);
                return -1;
            }
            chunk_written += (size_t)n;
        }
        total_written += chunk;
    }

    return total_written;
}

JNIEXPORT jboolean JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeIsEchoDisabled(
    JNIEnv *env,
    jclass clazz,
    jint fd
) {
    (void)env;
    (void)clazz;

    if (fd < 0) {
        return JNI_FALSE;
    }
    struct termios tio;
    if (tcgetattr((int)fd, &tio) != 0) {
        return JNI_FALSE;
    }
    return ((tio.c_lflag & ECHO) == 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeSetWindowSize(
    JNIEnv *env,
    jclass clazz,
    jint fd,
    jint rows,
    jint cols
) {
    (void)env;
    (void)clazz;

    if (fd < 0) {
        return JNI_FALSE;
    }
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)clamp_int((int)rows, POCKETSEC_MIN_ROWS, POCKETSEC_MAX_ROWS);
    ws.ws_col = (unsigned short)clamp_int((int)cols, POCKETSEC_MIN_COLS, POCKETSEC_MAX_COLS);
    return (ioctl((int)fd, TIOCSWINSZ, &ws) == 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeSignalProcessGroup(
    JNIEnv *env,
    jclass clazz,
    jint pid,
    jint sig
) {
    (void)env;
    (void)clazz;

    if (pid <= 1) {
        return -1;
    }
    if (kill(-(pid_t)pid, (int)sig) == 0) {
        return 0;
    }
    if (errno == ESRCH && kill((pid_t)pid, (int)sig) == 0) {
        return 0;
    }
    return -1;
}

JNIEXPORT jint JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeWaitFor(
    JNIEnv *env,
    jclass clazz,
    jint pid,
    jboolean noHang
) {
    (void)env;
    (void)clazz;

    if (pid <= 1) {
        return -2;
    }
    int status = 0;
    int options = (noHang == JNI_TRUE) ? WNOHANG : 0;
    pid_t r;
    do {
        r = waitpid((pid_t)pid, &status, options);
    } while (r < 0 && errno == EINTR);

    if (r == 0) {
        return -1;
    }
    if (r < 0) {
        return -2;
    }
    if (WIFEXITED(status)) {
        return (jint)WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return (jint)(128 + WTERMSIG(status));
    }
    return 0;
}

JNIEXPORT void JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeCloseFd(
    JNIEnv *env,
    jclass clazz,
    jint fd
) {
    (void)env;
    (void)clazz;

    if (fd >= 0) {
        close((int)fd);
    }
}
