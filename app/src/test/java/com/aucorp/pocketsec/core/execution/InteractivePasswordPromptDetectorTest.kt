package com.aucorp.pocketsec.core.execution

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InteractivePasswordPromptDetectorTest {

    @Test
    fun detectsKnownPasswordPassphrasePinAndOtpPromptsIncludingAnsiColors(): Unit {
        val prompts = listOf(
            "u0_a194@127.0.0.1's password:",
            "u0_a194@127.0.0.1's password: ",
            "demo@10.10.10.10's password: ",
            "Password:",
            "Password: ",
            "Enter password:",
            "Enter password: ",
            "[sudo] password for user:",
            "[sudo] password for demo: ",
            "Password for user postgres: ",
            "Password for [WORKGROUP\\user]:",
            "Enter passphrase for key '/work/id_ed25519': ",
            "Verification code: ",
            "One-time password: ",
            "Enter PIN: ",
            "Current password: ",
            "New password: ",
            "Retype new password: ",
            "\u001B[1;33mu0_a194@127.0.0.1's password: \u001B[0m",
            "\u001B[36m[sudo] password for root:\u001B[0m ",
        )

        for (prompt in prompts) {
            assertTrue(
                "Expected password prompt match for '$prompt'",
                InteractivePasswordPromptDetector.isPasswordPromptLine(prompt),
            )
        }
    }

    @Test
    fun rejectsNormalInteractivePromptsBannersAndErrorLines(): Unit {
        val nonPrompts = listOf(
            "",
            "   ",
            "Connected to 127.0.0.1.",
            "sftp> ",
            "$ ",
            "# ",
            "demo@lab:~$ ",
            "root@box:~# ",
            "MariaDB [(none)]> ",
            "mysql> ",
            "postgres=# ",
            "postgres=> ",
            "smb: \\> ",
            "sqlite> ",
            "penelope> ",
            "[0x00000000]> ",
            "127.0.0.1:6379> ",
            "Permission denied (publickey,password).",
            "Password authentication failed",
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "ERROR: password authentication failed for user \"postgres\":",
            "\u001B[32msftp> \u001B[0m",
        )

        for (line in nonPrompts) {
            assertFalse(
                "Expected non-password line for '$line'",
                InteractivePasswordPromptDetector.isPasswordPromptLine(line),
            )
        }
    }

    @Test
    fun prefixAdjectiveRegexHandlesConfirmRetypeAndAdversarialRepetitionWithoutBacktracking(): Unit {
        assertTrue(InteractivePasswordPromptDetector.isPasswordPromptLine("Retype new password:"))
        assertTrue(InteractivePasswordPromptDetector.isPasswordPromptLine("Confirm new password: "))

        val adversarial = "confirm new ".repeat(21) + "x:"
        val startNs = System.nanoTime()
        val matched = InteractivePasswordPromptDetector.isPasswordPromptLine(adversarial)
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        assertFalse("Adversarial repeated prefix must not match", matched)
        assertTrue("Expected sub-second evaluation (took ${elapsedMs}ms)", elapsedMs < 500L)
    }
}
