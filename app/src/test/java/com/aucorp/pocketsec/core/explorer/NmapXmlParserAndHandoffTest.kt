package com.aucorp.pocketsec.core.explorer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NmapXmlParserAndHandoffTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun parsesMultiHostMultiPortRealNmapXmlCleanly(): Unit {
        val xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun>
            <?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
            <nmaprun scanner="nmap" args="nmap --unprivileged -sT -sV 10.10.10.10">
              <host>
                <status state="up" reason="syn-ack"/>
                <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
                <address addr="10.10.10.10" addrtype="ipv4"/>
                <hostnames>
                  <hostname name="lab.htb" type="PTR"/>
                </hostnames>
                <ports>
                  <port protocol="tcp" portid="22">
                    <state state="open" reason="syn-ack"/>
                    <service name="ssh" product="OpenSSH" version="8.9p1"/>
                  </port>
                  <port protocol="tcp" portid="80">
                    <state state="open" reason="syn-ack"/>
                    <service name="http" product="Apache httpd" version="2.4.52"/>
                  </port>
                  <port protocol="tcp" portid="443">
                    <state state="filtered" reason="no-response"/>
                    <service name="https"/>
                  </port>
                </ports>
              </host>
              <host>
                <status state="up" reason="conn-refused"/>
                <address addr="2001:db8::10" addrtype="ipv6"/>
                <hostnames/>
                <ports>
                  <port protocol="tcp" portid="8443">
                    <state state="open" reason="syn-ack"/>
                    <service name="https-alt" product="nginx" version="1.24.0"/>
                  </port>
                  <port protocol="udp" portid="161">
                    <state state="open" reason="udp-response"/>
                    <service name="snmp"/>
                  </port>
                </ports>
              </host>
            </nmaprun>
        """.trimIndent()

        val summary = NmapXmlParser.parse(xml)
        assertNull(summary.parseError)
        assertFalse(summary.truncated)
        assertEquals(2, summary.hosts.size)

        val host1 = summary.hosts[0]
        assertEquals("10.10.10.10", host1.address)
        assertEquals("lab.htb", host1.hostname)
        assertEquals("up", host1.status)
        assertEquals(3, host1.ports.size)

        val sshPort = host1.ports[0]
        assertEquals(22, sshPort.port)
        assertEquals("tcp", sshPort.protocol)
        assertTrue(sshPort.isOpen)
        assertEquals("ssh OpenSSH 8.9p1", sshPort.serviceSummary)

        val filteredPort = host1.ports[2]
        assertFalse(filteredPort.isOpen)

        val host2 = summary.hosts[1]
        assertEquals("2001:db8::10", host2.address)
        assertNull(host2.hostname)
        assertEquals(2, host2.ports.size)
        assertEquals("udp", host2.ports[1].protocol)
    }

    @Test
    fun rejectsXxeAndExternalDtdPayloadsStrictly(): Unit {
        val xxePayloads = listOf(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <nmaprun><host><status state="up"/><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>
            """.trimIndent(),
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <nmaprun><host><status state="up"/><address addr="&xxe;" addrtype="ipv4"/></host></nmaprun>
            """.trimIndent(),
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun SYSTEM "http://127.0.0.1:9999/evil.dtd">
            <nmaprun><host><status state="up"/><address addr="10.10.10.10" addrtype="ipv4"/></host></nmaprun>
            """.trimIndent(),
        )

        for (payload in xxePayloads) {
            val summary = NmapXmlParser.parse(payload)
            assertTrue("XXE payload must yield zero hosts", summary.hosts.isEmpty())
            assertNotNull("XXE payload must populate parseError", summary.parseError)
        }
    }

    @Test
    fun rejectsOver4MiBPayloadWithoutOom(): Unit {
        val oversized = ByteArray(NmapXmlParser.MAX_XML_BYTES + 1) { ' '.code.toByte() }
        val summary = NmapXmlParser.parseBytes(oversized)
        assertTrue(summary.hosts.isEmpty())
        assertNotNull(summary.parseError)
        assertTrue(summary.parseError!!.contains("4 MiB"))

        val oversizedFile = tempFolder.newFile("oversized.xml")
        oversizedFile.writeBytes(oversized)
        val fileSummary = NmapXmlParser.parseFile(oversizedFile)
        assertTrue(fileSummary.hosts.isEmpty())
        assertNotNull(fileSummary.parseError)
    }

    @Test
    fun sidecarPreparesConfinedTempXmlSkipsExistingOxAndCleansUp(): Unit {
        val rootfsDir = tempFolder.newFolder("rootfs")
        val baseArgv = listOf("nmap", "--unprivileged", "-sT", "10.10.10.10")

        val sidecar = NmapXmlSidecar.prepare(baseArgv, rootfsDir)
        assertTrue(sidecar.isActive)
        assertNotNull(sidecar.hostXmlFile)
        assertNotNull(sidecar.guestXmlPath)
        assertTrue(sidecar.guestXmlPath!!.startsWith("/tmp/pocketsec-nmap-"))
        assertTrue(sidecar.guestXmlPath!!.endsWith(".xml"))
        assertEquals(baseArgv + listOf("-oX", sidecar.guestXmlPath!!), sidecar.effectiveArgv)

        // Simulate Nmap writing XML into the sidecar file, then parseAndCleanup deletes it.
        sidecar.hostXmlFile!!.writeText(
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE nmaprun>
            <nmaprun>
              <host>
                <status state="up"/>
                <address addr="10.10.10.10" addrtype="ipv4"/>
                <ports>
                  <port protocol="tcp" portid="22">
                    <state state="open"/>
                    <service name="ssh" product="OpenSSH" version="9.6"/>
                  </port>
                </ports>
              </host>
            </nmaprun>
            """.trimIndent(),
            Charsets.UTF_8,
        )
        assertTrue(sidecar.hostXmlFile!!.exists())

        val parsed = sidecar.parseAndCleanup()
        assertNotNull(parsed)
        assertEquals(1, parsed!!.hosts.size)
        assertEquals(22, parsed.hosts[0].ports[0].port)
        assertFalse("Sidecar temp XML must be deleted after parseAndCleanup()", sidecar.hostXmlFile!!.exists())

        // Skips adding -oX when caller already specified -oX or -oA.
        val existingOx = NmapXmlSidecar.prepare(listOf("nmap", "-oX", "/work/out.xml", "10.10.10.10"), rootfsDir)
        assertFalse(existingOx.isActive)
        assertEquals(listOf("nmap", "-oX", "/work/out.xml", "10.10.10.10"), existingOx.effectiveArgv)

        val existingOa = NmapXmlSidecar.prepare(listOf("nmap", "-oA", "/work/all", "10.10.10.10"), rootfsDir)
        assertFalse(existingOa.isActive)
    }

    @Test
    fun portHandoffPlannerGeneratesExactSafePrefillsAndSkipsClosedOrUnsafeInputs(): Unit {
        val ipv4Host = NmapHostResult(address = "10.10.10.10", hostname = "lab.htb", status = "up", ports = emptyList())
        val ipv6Host = NmapHostResult(address = "2001:db8::10", hostname = null, status = "up", ports = emptyList())

        // 1. Open SSH port 22 with product/version -> ssh, sftp, netcat, searchsploit.
        val sshHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(22, "tcp", "open", "ssh", "OpenSSH", "8.9p1"),
        )
        assertEquals(listOf("ssh", "sftp", "netcat", "searchsploit"), sshHandoffs.map { it.toolId })
        assertEquals(mapOf("target" to "10.10.10.10", "port" to "22"), sshHandoffs[0].prefillValues)
        assertEquals("SFTP", sshHandoffs[1].label)
        assertEquals(mapOf("host" to "10.10.10.10", "port" to "22"), sshHandoffs[1].prefillValues)
        assertEquals(mapOf("target" to "10.10.10.10", "port" to "22"), sshHandoffs[2].prefillValues)
        assertEquals(mapOf("query" to "OpenSSH 8.9p1"), sshHandoffs[3].prefillValues)

        // 2. Open HTTP port 80 -> nikto (force_ssl=false), ffuf (http://host/FUZZ), nuclei (http://host), netcat.
        val httpHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(80, "tcp", "open", "http", "", ""),
        )
        assertEquals(listOf("nikto", "ffuf", "nuclei", "netcat"), httpHandoffs.map { it.toolId })
        assertEquals(
            mapOf("target" to "10.10.10.10", "port" to "80", "force_ssl" to "false"),
            httpHandoffs[0].prefillValues,
        )
        assertEquals(mapOf("url" to "http://10.10.10.10/FUZZ"), httpHandoffs[1].prefillValues)
        assertEquals("Scan with Nuclei", httpHandoffs[2].label)
        assertEquals(mapOf("target_url" to "http://10.10.10.10"), httpHandoffs[2].prefillValues)

        // 3. Open HTTPS port 8443 on IPv6 -> nikto (force_ssl=true), ffuf, nuclei, sslscan, netcat, searchsploit.
        val httpsIpv6Handoffs = PortHandoffPlanner.planHandoffs(
            ipv6Host,
            NmapPortResult(8443, "tcp", "open", "https-alt", "nginx", "1.24.0"),
        )
        assertEquals(listOf("nikto", "ffuf", "nuclei", "sslscan", "netcat", "searchsploit"), httpsIpv6Handoffs.map { it.toolId })
        assertEquals(
            mapOf("target" to "2001:db8::10", "port" to "8443", "force_ssl" to "true"),
            httpsIpv6Handoffs[0].prefillValues,
        )
        assertEquals(mapOf("url" to "https://[2001:db8::10]:8443/FUZZ"), httpsIpv6Handoffs[1].prefillValues)
        assertEquals(mapOf("target_url" to "https://[2001:db8::10]:8443"), httpsIpv6Handoffs[2].prefillValues)
        assertEquals(mapOf("target" to "[2001:db8::10]:8443"), httpsIpv6Handoffs[3].prefillValues)

        // 4. Open UDP port -> netcat with udp_mode=true.
        val udpHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(161, "udp", "open", "snmp", "", ""),
        )
        assertEquals(listOf("netcat"), udpHandoffs.map { it.toolId })
        assertEquals(
            mapOf("target" to "10.10.10.10", "port" to "161", "udp_mode" to "true"),
            udpHandoffs[0].prefillValues,
        )

        // 4b. Open MySQL/MariaDB port 3306 -> mariadb, netcat, searchsploit.
        val dbHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(3306, "tcp", "open", "mysql", "MariaDB", "10.11.6"),
        )
        assertEquals(listOf("mariadb", "netcat", "searchsploit"), dbHandoffs.map { it.toolId })
        assertEquals(
            mapOf("host" to "10.10.10.10", "port" to "3306"),
            dbHandoffs[0].prefillValues,
        )

        // 4c. Open SMB port 445 (microsoft-ds) -> smbclient, netcat.
        val smbHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(445, "tcp", "open", "microsoft-ds", "", ""),
        )
        assertEquals(listOf("smbclient", "netcat"), smbHandoffs.map { it.toolId })
        assertEquals(
            mapOf("list_host" to "10.10.10.10", "port" to "445"),
            smbHandoffs[0].prefillValues,
        )

        // 4d. Open PostgreSQL port 5432 -> psql, netcat, searchsploit.
        val pgHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(5432, "tcp", "open", "postgresql", "PostgreSQL", "16.2"),
        )
        assertEquals(listOf("psql", "netcat", "searchsploit"), pgHandoffs.map { it.toolId })
        assertEquals("PostgreSQL (psql)", pgHandoffs[0].label)
        assertEquals(mapOf("host" to "10.10.10.10", "port" to "5432"), pgHandoffs[0].prefillValues)

        // 4e. Open Redis port 6379 -> redis-cli, netcat, searchsploit.
        val redisHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(6379, "tcp", "open", "redis", "Redis", "7.2.4"),
        )
        assertEquals(listOf("redis-cli", "netcat", "searchsploit"), redisHandoffs.map { it.toolId })
        assertEquals("Redis CLI", redisHandoffs[0].label)
        assertEquals(mapOf("host" to "10.10.10.10", "port" to "6379"), redisHandoffs[0].prefillValues)

        // 5. Sanitization strips metacharacters and leading '-' from SearchSploit banner query.
        val maliciousBannerHandoffs = PortHandoffPlanner.planHandoffs(
            ipv4Host,
            NmapPortResult(8080, "tcp", "open", "http", "--evil;id\$(whoami)", "2.4`cat /etc/passwd`"),
        )
        val ssTarget = maliciousBannerHandoffs.first { it.toolId == "searchsploit" }
        val query = ssTarget.prefillValues.getValue("query")
        assertFalse("Query must not start with '-'", query.startsWith("-"))
        assertFalse("Query must not contain ';'", ';' in query)
        assertFalse("Query must not contain '$'", '$' in query)
        assertFalse("Query must not contain '`'", '`' in query)
        assertTrue(query.startsWith("evil"))

        // 6. Closed or filtered ports yield empty handoffs; malicious host yields empty handoffs.
        assertTrue(
            PortHandoffPlanner.planHandoffs(
                ipv4Host,
                NmapPortResult(22, "tcp", "closed", "ssh", "OpenSSH", "8.9p1"),
            ).isEmpty()
        )
        assertTrue(
            PortHandoffPlanner.planHandoffs(
                ipv4Host,
                NmapPortResult(80, "tcp", "filtered", "http", "", ""),
            ).isEmpty()
        )
        val badHost = NmapHostResult(address = "--evil;id", hostname = "-bad host", status = "up", ports = emptyList())
        assertTrue(
            PortHandoffPlanner.planHandoffs(
                badHost,
                NmapPortResult(22, "tcp", "open", "ssh", "OpenSSH", "8.9p1"),
            ).isEmpty()
        )
    }
}
