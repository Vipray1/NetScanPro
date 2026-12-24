package com.netscanpro.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class PcapParserTest {
    @Test fun acceptsEmptyClassicEthernetPcap() {
        val header = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        header.put(byteArrayOf(0xd4.toByte(), 0xc3.toByte(), 0xb2.toByte(), 0xa1.toByte()))
        header.putShort(2); header.putShort(4)
        header.putInt(0); header.putInt(0); header.putInt(65535); header.putInt(1)
        assertTrue(PcapParser.parse(header.array()).isEmpty())
    }

    @Test fun rejectsUnknownFileFormat() {
        val bytes = ByteArray(24)
        try {
            PcapParser.parse(bytes)
            throw AssertionError("Expected unsupported format error")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("PCAP"))
        }
    }
}
