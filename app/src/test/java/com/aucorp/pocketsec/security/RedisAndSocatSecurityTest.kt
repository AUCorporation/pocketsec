package com.aucorp.pocketsec.security

import com.aucorp.pocketsec.core.ExecutionConfig
import com.aucorp.pocketsec.core.ExecutionMode
import com.aucorp.pocketsec.core.execution.ProotExecutionBackend
import com.aucorp.pocketsec.core.execution.RootChrootExecutionBackend
import com.aucorp.pocketsec.domain.CommandBuildException
import com.aucorp.pocketsec.domain.ModuleCategory
import com.aucorp.pocketsec.domain.RedisClientPolicy
import com.aucorp.pocketsec.domain.SafeCommandBuilder
import com.aucorp.pocketsec.domain.SocatCommandPolicy
import com.aucorp.pocketsec.domain.model.InputFormat
import com.aucorp.pocketsec.domain.model.InstallSource
import com.aucorp.pocketsec.domain.model.LegalDistribution
import com.aucorp.pocketsec.domain.model.ModuleLegal
import com.aucorp.pocketsec.domain.model.ParameterType
import com.aucorp.pocketsec.domain.model.ToolExecutionMode
import com.aucorp.pocketsec.domain.model.ToolManifest
import com.aucorp.pocketsec.domain.model.ToolParameter
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class RedisAndSocatSecurityTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val redisManifest = ToolManifest(
        id = "redis-cli",
        name = "Redis CLI",
        executionMode = ToolExecutionMode.HYBRID,
        category = ModuleCategory.DATABASE,
        binary = "redis-cli",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("redis"),
        estimatedSizeMb = 4.0,
        guidePath = "guides/redis-cli.md",
        legal = ModuleLegal(
            licenseSpdx = "BSD-3-Clause",
            upstreamUrl = "https://redis.io/",
            licenseUrl = "https://github.com/redis/redis/blob/unstable/COPYING",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter("host", "Host", flag = "-h", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST, required = true),
            ToolParameter("port", "Port", flag = "-p", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("user", "User", flag = "--user", type = ParameterType.TEXT),
            ToolParameter("db_index", "DB", flag = "-n", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("tls", "TLS", flag = "--tls", type = ParameterType.TOGGLE),
            ToolParameter("insecure", "Insecure", flag = "--insecure", type = ParameterType.TOGGLE, requiresParams = listOf("tls")),
            ToolParameter("command", "Command", type = ParameterType.TEXT, position = 1),
        ),
    )

    private val socatManifest = ToolManifest(
        id = "socat",
        name = "Socat",
        executionMode = ToolExecutionMode.HYBRID,
        category = ModuleCategory.NETWORK,
        binary = "socat",
        installSource = InstallSource.ALPINE_APK,
        packages = listOf("socat"),
        estimatedSizeMb = 1.0,
        guidePath = "guides/socat.md",
        legal = ModuleLegal(
            licenseSpdx = "GPL-2.0-only",
            upstreamUrl = "http://www.dest-unreach.org/socat/",
            licenseUrl = "https://repo.or.cz/socat.git/blob/HEAD:/COPYING",
            distribution = LegalDistribution.RUNTIME_DOWNLOAD,
        ),
        parameters = listOf(
            ToolParameter(
                id = "mode",
                label = "Mode",
                type = ParameterType.SELECT,
                options = listOf("tcp_connect", "tcp_listen", "tls_connect", "udp_connect", "tcp_forward"),
                required = true,
            ),
            ToolParameter("host", "Host", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST),
            ToolParameter("port", "Port", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER, required = true),
            ToolParameter("forward_host", "Forward Host", type = ParameterType.TEXT, inputFormat = InputFormat.IP_OR_HOST),
            ToolParameter("forward_port", "Forward Port", type = ParameterType.NUMBER, inputFormat = InputFormat.INTEGER),
            ToolParameter("reuseaddr", "Reuse Addr", type = ParameterType.TOGGLE),
            ToolParameter("tls_no_verify", "TLS No Verify", type = ParameterType.TOGGLE),
            ToolParameter("verbose", "Verbose", flag = "-d", type = ParameterType.TOGGLE),
        ),
    )

    @Test
    fun redisPolicyTokenizesSafeCommandsRejectsInjectionAndNeverLeaksPassword(): Unit {
        assertEquals(listOf("INFO", "server"), RedisClientPolicy.tokenizeCommand("INFO server"))
        assertEquals(listOf("KEYS", "*"), RedisClientPolicy.tokenizeCommand("KEYS *"))
        assertEquals(listOf("LRANGE", "mylist", "0", "-1"), RedisClientPolicy.tokenizeCommand("LRANGE mylist 0 -1"))

        val argv = SafeCommandBuilder.build(
            manifest = redisManifest,
            values = mapOf(
                "host" to "10.10.10.10",
                "port" to "6379",
                "tls" to true,
                "command" to "INFO server",
            ),
            executionMode = ExecutionMode.PROOT,
        )
        assertEquals(listOf("redis-cli", "-h", "10.10.10.10", "-p", "6379", "--tls", "INFO", "server"), argv)

        // Display redaction never exposes password or -a flag.
        val secret = "SuperRedisPass!42"
        val env = RedisClientPolicy.buildEnvironment(secret)
        assertEquals(mapOf("REDISCLI_AUTH" to secret), env)
        val preview = RedisClientPolicy.formatDisplayCommand(argv, hasPassword = true)
        assertTrue(preview.startsWith(RedisClientPolicy.REDACTED_REDIS_AUTH_ENV))
        assertFalse(secret in preview)
        assertFalse("-a" in argv)
        assertFalse("--pass" in argv)

        // Reject shell metachars, quotes, control chars, and CLI flag injection inside command.
        for (badCmd in listOf(
            "PING; id",
            "PING | cat /etc/passwd",
            "GET \$(whoami)",
            "GET `id`",
            "GET \"secret\"",
            "-a leaked",
            "INFO --eval evil.lua",
            "PING\nFLUSHALL",
        )) {
            assertThrows("Expected rejection for '$badCmd'", CommandBuildException.InvalidInputException::class.java) {
                SafeCommandBuilder.build(
                    manifest = redisManifest,
                    values = mapOf("host" to "10.10.10.10", "command" to badCmd),
                    executionMode = ExecutionMode.PROOT,
                )
            }
        }

        // Reject newlines/NUL in password without echoing secret.
        val pwEx = assertThrows(IllegalArgumentException::class.java) {
            RedisClientPolicy.validateAuthPassword("mySecret\nPWN")
        }
        assertFalse(pwEx.message.orEmpty().contains("mySecret"))
    }

    @Test
    fun socatPolicyBuildsAllFiveStructuredModesAndBlocksExecSystemShell(): Unit {
        assertEquals(
            listOf("socat", "-d", "-", "TCP:10.10.10.10:8080"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf("mode" to "tcp_connect", "host" to "10.10.10.10", "port" to "8080", "verbose" to true),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        assertEquals(
            listOf("socat", "-", "TCP-LISTEN:4444,reuseaddr"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf("mode" to "tcp_listen", "port" to "4444", "reuseaddr" to true),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // TLS defaults to verify=1; verify=0 only when tls_no_verify is explicitly true.
        assertEquals(
            listOf("socat", "-", "OPENSSL:[2001:db8::1]:443,verify=1"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf("mode" to "tls_connect", "host" to "2001:db8::1", "port" to "443"),
                executionMode = ExecutionMode.PROOT,
            ),
        )
        assertEquals(
            listOf("socat", "-", "OPENSSL:example.com:8443,verify=0"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf("mode" to "tls_connect", "host" to "example.com", "port" to "8443", "tls_no_verify" to true),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        assertEquals(
            listOf("socat", "-", "UDP:10.10.10.10:53"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf("mode" to "udp_connect", "host" to "10.10.10.10", "port" to "53"),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        assertEquals(
            listOf("socat", "TCP-LISTEN:8080,reuseaddr,fork", "TCP:10.10.10.5:80"),
            SafeCommandBuilder.build(
                manifest = socatManifest,
                values = mapOf(
                    "mode" to "tcp_forward",
                    "port" to "8080",
                    "forward_host" to "10.10.10.5",
                    "forward_port" to "80",
                    "reuseaddr" to true,
                ),
                executionMode = ExecutionMode.PROOT,
            ),
        )

        // Strictly reject EXEC:, SYSTEM:, SHELL:, exec=, system=, shell= directives.
        for (forbidden in listOf(
            "EXEC:/bin/sh",
            "SYSTEM:id",
            "SHELL:/bin/ash",
            "exec=/bin/sh",
            "system=id",
            "TCP:10.0.0.1:80,exec:/bin/sh",
            "shell=/bin/sh",
        )) {
            assertThrows(CommandBuildException.InvalidInputException::class.java) {
                SocatCommandPolicy.rejectForbiddenAddressTokens(forbidden)
            }
        }
    }

    @Test
    fun executionConfigAndBackendsEnforceStrictExtraEnvAllowlist(): Unit {
        val nativeLibDir = tempFolder.newFolder("native-env")
        val cacheDir = tempFolder.newFolder("cache-env")
        val rootfsDir = tempFolder.newFolder("rootfs-env")
        File(nativeLibDir, ProotExecutionBackend.PROOT_BINARY_NAME).apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }
        val fakeSu = tempFolder.newFile("fake-su-env").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }

        val allowedEnv = mapOf(
            "PGPASSFILE" to "/tmp/pocketsec-pgpass-1234",
            "PGOPTIONS" to "-c default_transaction_read_only=on",
            "REDISCLI_AUTH" to "s3cr3t",
        )

        val prootBackend = ProotExecutionBackend(nativeLibDir, cacheDir, rootfsDir)
        val prootInv = prootBackend.buildInvocation(
            command = listOf("psql", "-h", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.PROOT,
                rootfsPath = rootfsDir.absolutePath,
                extraEnvironment = allowedEnv,
            ),
        )
        assertEquals("/tmp/pocketsec-pgpass-1234", prootInv.environment["PGPASSFILE"])
        assertEquals("-c default_transaction_read_only=on", prootInv.environment["PGOPTIONS"])
        assertEquals("s3cr3t", prootInv.environment["REDISCLI_AUTH"])
        assertFalse("Secrets must stay in envp, never proot argv", prootInv.command.any { "s3cr3t" in it })

        val rootBackend = RootChrootExecutionBackend(
            isRootModeEnabled = { true },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
        )
        val rootInv = rootBackend.buildInvocation(
            command = listOf("psql", "-h", "10.10.10.10"),
            config = ExecutionConfig(
                mode = ExecutionMode.ROOT,
                rootfsPath = rootfsDir.absolutePath,
                extraEnvironment = mapOf("PGPASSFILE" to "/tmp/pocketsec-pgpass-1234"),
            ),
        )
        assertTrue("PGPASSFILE=/tmp/pocketsec-pgpass-1234" in rootInv.command)

        // Disallowed env keys must be rejected unconditionally.
        for (badKey in listOf("LD_PRELOAD", "LD_LIBRARY_PATH", "PATH", "HOME", "PROOT_TMP_DIR", "BASH_ENV")) {
            assertThrows("Expected rejection for disallowed env key '$badKey'", IllegalArgumentException::class.java) {
                ExecutionConfig(extraEnvironment = mapOf(badKey to "/evil"))
            }
        }

        // Control chars in allowed env values must be rejected without leaking secret value.
        val badValEx = assertThrows(IllegalArgumentException::class.java) {
            ExecutionConfig(extraEnvironment = mapOf("REDISCLI_AUTH" to "secret\nLD_PRELOAD=/evil.so"))
        }
        assertFalse(badValEx.message.orEmpty().contains("secret"))
    }

    @Test
    fun rootBackendNeverLeaksRedisAuthInArgvAndCleansUpTempSidecarEvenOnFailure(): Unit = runTest {
        val rootfsDir = tempFolder.newFolder("rootfs-redis-root")
        val fakeSu = tempFolder.newFile("fake-su-redis").apply {
            writeText("#!/bin/sh\n")
            setExecutable(true, true)
        }
        val secretPassword = "UltraSecretRedisPassword!99"

        val rootBackend = RootChrootExecutionBackend(
            isRootModeEnabled = { true },
            suBinaryPath = { fakeSu.absolutePath },
            defaultRootfsDir = rootfsDir,
            privilegedCommandRunner = { 0 to emptyList() },
        )

        val config = ExecutionConfig(
            mode = ExecutionMode.ROOT,
            workingDirectory = "/work",
            rootfsPath = rootfsDir.absolutePath,
            extraEnvironment = mapOf(
                "REDISCLI_AUTH" to secretPassword,
                "PGOPTIONS" to "-c default_transaction_read_only=on",
            ),
        )

        // Direct buildInvocation() must NEVER include REDISCLI_AUTH plaintext in argv.
        val directInv = rootBackend.buildInvocation(listOf("redis-cli", "-h", "10.10.10.10"), config)
        assertFalse("Direct buildInvocation must never leak REDISCLI_AUTH in argv", directInv.command.any { secretPassword in it })
        assertFalse("Direct buildInvocation must not emit REDISCLI_AUTH= token", directInv.command.any { it.startsWith("REDISCLI_AUTH=") })
        assertTrue("Non-secret PGOPTIONS must remain in env -i argv", "PGOPTIONS=-c default_transaction_read_only=on" in directInv.command)

        // withPreparedSession() stages a 0600 file + 0700 helper, never puts secret in argv,
        // and deletes the staged secret file even when the session block throws an exception.
        var stagedGuestPath: String? = null
        var stagedHostFile: File? = null
        val thrown = runCatching {
            rootBackend.withPreparedSession(
                command = listOf("redis-cli", "-h", "10.10.10.10", "PING"),
                config = config,
            ) { inv ->
                assertFalse("withPreparedSession argv must never contain plaintext secret", inv.command.any { secretPassword in it })
                assertFalse("withPreparedSession argv must never emit REDISCLI_AUTH=", inv.command.any { it.startsWith("REDISCLI_AUTH=") })

                val helperIdx = inv.command.indexOf(RootChrootExecutionBackend.REDIS_AUTH_HELPER_CONTAINER_PATH)
                assertTrue("Expected pocketsec-redis-auth helper in chroot argv", helperIdx >= 0)
                val guestPath = inv.command[helperIdx + 1]
                assertTrue(guestPath.startsWith("/tmp/pocketsec-redis-auth-"))
                stagedGuestPath = guestPath

                val hostFile = File(rootfsDir.canonicalFile, guestPath.removePrefix("/"))
                stagedHostFile = hostFile
                assertTrue("Staged 0600 Redis secret file must exist during session", hostFile.isFile)
                assertEquals("$secretPassword\n", hostFile.readText(Charsets.UTF_8))

                val helperHostFile = File(rootfsDir.canonicalFile, RootChrootExecutionBackend.REDIS_AUTH_HELPER_RELATIVE_PATH)
                assertTrue("Helper script must exist and be executable", helperHostFile.isFile && helperHostFile.canExecute())

                assertEquals(
                    listOf("redis-cli", "-h", "10.10.10.10", "PING"),
                    inv.command.subList(helperIdx + 2, inv.command.size),
                )

                throw IllegalStateException("Simulated execution failure")
            }
        }

        assertTrue(thrown.isFailure)
        assertTrue(stagedGuestPath != null)
        assertFalse(
            "Staged 0600 Redis secret file MUST be deleted in finally even on failure",
            stagedHostFile!!.exists(),
        )
    }
}
