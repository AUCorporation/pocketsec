/*
 * PocketSec first-party POSIX PTY JNI bridge (MIT License).
 *
 * Thin JNI wrapper delegating all POSIX PTY operations to pocketsec_pty_core.c.
 * Exports only the 9 JNIEXPORT methods for NativePtyBridge when built with -fvisibility=hidden.
 */

#define _GNU_SOURCE

#include "pocketsec_pty_core.h"

#include <errno.h>
#include <jni.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

    struct pocketsec_pty_spawn_result spawn_res;
    struct pocketsec_pty_error spawn_err;
    int rc = pocketsec_pty_spawn(
        c_exec,
        c_argv,
        c_envp,
        c_cwd,
        (int)rows,
        (int)cols,
        &spawn_res,
        &spawn_err
    );

    free(c_exec);
    free(c_cwd);
    free_string_array(c_argv);
    free_string_array(c_envp);

    if (rc != 0) {
        throw_io_exception(env, spawn_err.prefix, spawn_err.err_num);
        return NULL;
    }

    jintArray result = (*env)->NewIntArray(env, 3);
    if (result == NULL) {
        (void)pocketsec_pty_signal_group(spawn_res.pid, SIGKILL);
        (void)pocketsec_pty_wait(spawn_res.pid, 0);
        pocketsec_pty_close_fd(spawn_res.master_fd);
        pocketsec_pty_close_fd(spawn_res.wakeup_fd);
        return NULL;
    }

    jint triple[3];
    triple[0] = (jint)spawn_res.master_fd;
    triple[1] = (jint)spawn_res.pid;
    triple[2] = (jint)spawn_res.wakeup_fd;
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

    jbyte tmp[POCKETSEC_IO_CHUNK];
    size_t to_read = ((size_t)length < sizeof(tmp)) ? (size_t)length : sizeof(tmp);
    int err_num = 0;
    ssize_t n = pocketsec_pty_read((int)fd, (int)wakeupFd, tmp, to_read, &err_num);
    if (n == -2) {
        throw_io_exception(env, "PTY read failed", err_num);
        return -1;
    }
    if (n <= 0) {
        return (jint)n;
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

    pocketsec_pty_wakeup((int)wakeupFd);
}

JNIEXPORT jint JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeWrite(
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

        int err_num = 0;
        ssize_t written = pocketsec_pty_write((int)fd, (int)wakeupFd, tmp, (size_t)chunk, &err_num);
        if (written < 0) {
            throw_io_exception(env, "PTY write failed", err_num);
            return -1;
        }
        total_written += (jint)written;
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

    return pocketsec_pty_is_echo_disabled((int)fd) ? JNI_TRUE : JNI_FALSE;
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

    return pocketsec_pty_set_window_size((int)fd, (int)rows, (int)cols) ? JNI_TRUE : JNI_FALSE;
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

    return (jint)pocketsec_pty_signal_group((pid_t)pid, (int)sig);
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

    return (jint)pocketsec_pty_wait((pid_t)pid, (noHang == JNI_TRUE) ? 1 : 0);
}

JNIEXPORT void JNICALL
Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_nativeCloseFd(
    JNIEnv *env,
    jclass clazz,
    jint fd
) {
    (void)env;
    (void)clazz;

    pocketsec_pty_close_fd((int)fd);
}
