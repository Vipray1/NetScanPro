package com.netscanpro.app

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Classic PCAP reader for Ethernet (DLT_EN10MB) and raw IPv4/IPv6 (DLT_RAW). */
data class PacketRecord(
    val timestamp: String,
    val sourceIp: String,
    val sourcePort: String,
    val destinationIp: String,
    val destinationPort: String,
    val protocol: String,
    val length: Int,
    val info: String
) {
    fun searchable(): String = "$timestamp $sourceIp $sourcePort $destinationIp $destinationPort $protocol $length $info"
}

object PcapParser {
    fun parse(bytes: ByteArray, maxPackets: Int = 20_000): List<PacketRecord> {
        require(bytes.size >= 24) { "Datei ist zu kurz für einen PCAP-Header." }
        val magic = bytes.copyOfRange(0, 4).joinToString("") { "%02x".format(it) }
        val order = when (magic) {
            "d4c3b2a1", "4d3cb2a1" -> ByteOrder.LITTLE_ENDIAN
            "a1b2c3d4", "a1b23c4d" -> ByteOrder.BIG_ENDIAN
            else -> throw IllegalArgumentException("Kein unterstütztes klassisches PCAP-Format. PCAPNG wird in dieser Version nicht unterstützt.")
        }
        val header = ByteBuffer.wrap(bytes).order(order)
        val linkType = header.getInt(20)
        if (linkType != 1 && linkType != 101 && linkType != 228 && linkType != 229) {
            throw IllegalArgumentException("Nicht unterstützter Link-Typ: $linkType. Unterstützt: Ethernet oder Raw IP.")
        }
        var offset = 24
        val result = ArrayList<PacketRecord>()
        val formatter = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault())
        while (offset + 16 <= bytes.size && result.size < maxPackets) {
            val recordHeader = ByteBuffer.wrap(bytes, offset, 16).order(order)
            val seconds = recordHeader.int.toLong() and 0xffffffffL
            val fraction = recordHeader.int.toLong() and 0xffffffffL
            val captured = recordHeader.int
            val original = recordHeader.int
            offset += 16
            if (captured < 0 || captured > bytes.size - offset) break
            val packet = bytes.copyOfRange(offset, offset + captured)
            offset += captured
            val timeMs = seconds * 1000 + if (magic == "4d3cb2a1" || magic == "a1b23c4d") fraction / 1000 else fraction / 1000
            parsePacket(packet, linkType, formatter.format(Date(timeMs)), original).let { if (it != null) result.add(it) }
        }
        return result
    }

    private fun parsePacket(data: ByteArray, linkType: Int, time: String, originalLength: Int): PacketRecord? {
        var offset = 0
        var etherType = -1
        if (linkType == 1) {
            if (data.size < 14) return null
            etherType = u16(data, 12)
            offset = 14
            if (etherType == 0x8100 || etherType == 0x88a8) {
                if (data.size < 18) return null
                etherType = u16(data, 16); offset = 18
            }
        } else {
            if (data.isEmpty()) return null
            etherType = when ((data[0].toInt() ushr 4) and 0x0f) { 4 -> 0x0800; 6 -> 0x86dd; else -> return null }
        }
        if (etherType == 0x0800) {
            if (data.size < offset + 20) return null
            val ihl = (data[offset].toInt() and 0x0f) * 4
            if (ihl < 20 || data.size < offset + ihl) return null
            val proto = data[offset + 9].toInt() and 0xff
            val src = ipv4(data, offset + 12); val dst = ipv4(data, offset + 16)
            return transport(data, offset + ihl, proto, src, dst, time, originalLength)
        }
        if (etherType == 0x86dd) {
            if (data.size < offset + 40) return null
            val next = data[offset + 6].toInt() and 0xff
            val src = ipv6(data, offset + 8); val dst = ipv6(data, offset + 24)
            return transport(data, offset + 40, next, src, dst, time, originalLength)
        }
        return null
    }

    private fun transport(data: ByteArray, offset: Int, proto: Int, src: String, dst: String, time: String, length: Int): PacketRecord? {
        val name = when (proto) { 6 -> "TCP"; 17 -> "UDP"; 1, 58 -> "ICMP"; else -> "IP/$proto" }
        val ports = if ((proto == 6 || proto == 17) && data.size >= offset + 4) "${u16(data, offset)}" to "${u16(data, offset + 2)}" else "—" to "—"
        val info = when (proto) {
            6 -> if (data.size >= offset + 14) "TCP-Header" else "TCP"
            17 -> "UDP-Datagram"
            1, 58 -> "ICMP-Nachricht"
            else -> "IP-Protokoll $proto"
        }
        return PacketRecord(time, src, ports.first, dst, ports.second, name, length, info)
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
    private fun ipv4(b: ByteArray, i: Int) = (0..3).joinToString(".") { (b[i + it].toInt() and 0xff).toString() }
    private fun ipv6(b: ByteArray, i: Int): String = (0..7).joinToString(":") { "%x".format(u16(b, i + it * 2)) }
}
