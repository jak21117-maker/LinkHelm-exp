// LH-Mux/1 golden-vector unit tests (JVM; CI only).
// Wire contract shared with tests/mux_test.cpp - do not edit one side alone.
package com.linkhelm.exp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MuxProtocolGoldenTest {
    @Test
    fun tcpOpenGoldenBytes() {
        val wire = MuxProtocol.writeTcpOpen(0L, 0x7F000001, 80)
        assertEquals(
            listOf<Byte>(0, 0, 0, 0, 0, 0, 0, 0, 0x7F, 0x00, 0x00, 0x01, 0x00, 0x50),
            wire.toList()
        )
        val env = MuxProtocol.Envelope(MuxProtocol.Msg.TCP_OPEN, payload = wire)
        val t = MuxProtocol.readTcpOpen(env)
        assertNotNull(t)
        assertEquals(0x7F000001, t!!.second)  // 127.0.0.1 host numeric
        assertEquals(80, t.third)
    }

    @Test
    fun dnsQueryHeaderIs18Bytes() {
        val wire = ByteArray(12) { (it + 1).toByte() }
        val payload = MuxProtocol.writeDnsQuery(0x0102030405060708L, 0x08080808, 53, wire)
        assertNotNull(payload)
        assertEquals(18 + wire.size, payload!!.size)
        // Legal 18+12 frame must decode (v0.6.6 subtracted 19 and rejected it).
        val env = MuxProtocol.Envelope(MuxProtocol.Msg.DNS_QUERY, payload = payload)
        val q = MuxProtocol.readDnsQuery(env)
        assertNotNull(q)
        assertEquals(0x08080808, q!!.second)
        assertEquals(53, q.third)
        assertTrue(q.fourth.contentEquals(wire))
    }

    @Test
    fun datagramGoldenBytes() {
        val payload = byteArrayOf(0xDE.toByte(), 0xAD.toByte())
        val wire = MuxProtocol.writeDatagram(42L, 0x01020304, 443, payload, 1200)
        assertEquals(
            listOf<Byte>(0, 0, 0, 0, 0, 0, 0, 42, 0x01,
                         0x01, 0x02, 0x03, 0x04, 0x01, 0xBB, 0xDE.toByte(), 0xAD.toByte()),
            wire!!.toList()
        )
        val d = MuxProtocol.readDatagram(wire!!)
        assertNotNull(d)
        assertEquals(42L, d!!.first)
        assertEquals(0x01020304, d.second)
        assertEquals(443, d.third)
    }

    @Test
    fun loopbackAddressIsNeverSwapped() {
        // The exact v0.6.6 defect: 127.0.0.1 decoded as 1.0.0.127.
        val wire = MuxProtocol.writeTcpOpen(7L, 0x7F000001, 20480 shr 0)
        val t = MuxProtocol.readTcpOpen(
            MuxProtocol.Envelope(MuxProtocol.Msg.TCP_OPEN, payload = wire))!!
        assertEquals(0x7F000001, t.second)
        // UDP reply direction: host writes, host reads, same values.
        val dg = MuxProtocol.writeDatagram(1L, 0x7F000001, 53, byteArrayOf(1), 1200)!!
        val d = MuxProtocol.readDatagram(dg)!!
        assertEquals(0x7F000001, d.second)
        assertEquals(53, d.third)
        assertNull(MuxProtocol.readTcpOpen(MuxProtocol.Envelope(
            MuxProtocol.Msg.AUTH, payload = wire)))
    }
}
