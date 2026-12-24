package com.netscanpro.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.launch
import java.io.BufferedWriter
import java.io.OutputStreamWriter

private val Bg = Color(0xFF090B14)
private val Panel = Color(0xFF14182A)
private val Purple = Color(0xFF9B7BFF)
private val Cyan = Color(0xFF4CC9F0)
private val Muted = Color(0xFF9CA3B8)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { NetScanApp() }
    }
}

@Composable
fun NetScanApp() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableStateOf("Übersicht") }
    var search by remember { mutableStateOf("") }
    var protocol by remember { mutableStateOf("Alle") }
    var portFilter by remember { mutableStateOf("") }
    var importedName by remember { mutableStateOf("") }
    var errorMessage by remember { mutableStateOf("") }
    var records by remember { mutableStateOf<List<PacketRecord>>(emptyList()) }
    var isReading by remember { mutableStateOf(false) }

    val openCapture = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                isReading = true
                errorMessage = ""
                try {
                    val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: throw IllegalArgumentException("Datei konnte nicht geöffnet werden.")
                    records = PcapParser.parse(bytes)
                    importedName = uri.lastPathSegment?.substringAfterLast('/') ?: "PCAP-Datei"
                    tab = "Verbindungen"
                } catch (e: Exception) {
                    errorMessage = e.message ?: "Datei konnte nicht analysiert werden."
                } finally { isReading = false }
            }
        }
    }
    val saveCsv = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/csv")) { uri: Uri? ->
        if (uri != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { stream ->
                    BufferedWriter(OutputStreamWriter(stream, Charsets.UTF_8)).use { writer ->
                        writer.write("timestamp,source_ip,source_port,destination_ip,destination_port,protocol,length,info\n")
                        records.forEach { p ->
                            val values = listOf(p.timestamp, p.sourceIp, p.sourcePort, p.destinationIp, p.destinationPort, p.protocol, p.length.toString(), p.info)
                            writer.write(values.joinToString(",") { "\"${it.replace("\"", "\"\"")}\"" } + "\n")
                        }
                    }
                }
                errorMessage = "CSV-Export gespeichert."
            } catch (e: Exception) { errorMessage = "Export fehlgeschlagen: ${e.message}" }
        }
    }

    val filtered = records.filter { p ->
        (protocol == "Alle" || p.protocol == protocol) &&
        (portFilter.isBlank() || p.sourcePort == portFilter.trim() || p.destinationPort == portFilter.trim()) &&
        (search.isBlank() || p.searchable().contains(search.trim(), ignoreCase = true))
    }

    MaterialTheme(colorScheme = darkColorScheme(background = Bg, surface = Panel, primary = Purple, secondary = Cyan, onBackground = Color.White, onSurface = Color.White)) {
        Scaffold(containerColor = Bg, bottomBar = {
            NavigationBar(containerColor = Color(0xFF101322), contentColor = Purple) {
                listOf("Übersicht", "Verbindungen", "Import", "Info").forEach { item ->
                    NavigationBarItem(selected = tab == item, onClick = { tab = item },
                        icon = { Icon(when (item) { "Übersicht" -> Icons.Default.Dashboard; "Verbindungen" -> Icons.Default.Share; "Import" -> Icons.Default.FileOpen; else -> Icons.Default.Info }, contentDescription = item) },
                        label = { Text(item, fontSize = 10.sp) },
                        colors = NavigationBarItemDefaults.colors(selectedIconColor = Purple, indicatorColor = Color(0xFF292044), selectedTextColor = Purple))
                }
            }
        }) { padding ->
            LazyColumn(Modifier.fillMaxSize().background(Bg).padding(padding), contentPadding = PaddingValues(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                item {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Box(Modifier.size(44.dp).background(Brush.linearGradient(listOf(Purple, Color(0xFF5135B8))), RoundedCornerShape(14.dp)), contentAlignment = Alignment.Center) {
                            Icon(Icons.Default.Radar, contentDescription = null, tint = Color.White, modifier = Modifier.size(27.dp))
                        }
                        Column(Modifier.weight(1f)) {
                            Text("NetScan Pro", fontSize = 23.sp, fontWeight = FontWeight.Bold)
                            Text("Network & Packet Analyzer", color = Muted, fontSize = 12.sp)
                        }
                        Icon(Icons.Default.Shield, contentDescription = "Lokale Analyse", tint = Cyan)
                    }
                }
                if (tab == "Übersicht") {
                    item {
                        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(22.dp)) {
                            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.SportsEsports, contentDescription = null, tint = Purple, modifier = Modifier.size(30.dp)); Spacer(Modifier.width(10.dp))
                                    Column { Text("PlayStation-Netzwerk", fontSize = 18.sp, fontWeight = FontWeight.SemiBold); Text("Analyse deiner erfassten Verbindungen", color = Muted, fontSize = 12.sp) }
                                }
                                Row(Modifier.fillMaxWidth().background(Color(0xFF27203E), RoundedCornerShape(12.dp)).padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Default.Info, contentDescription = null, tint = Purple); Spacer(Modifier.width(8.dp))
                                    Text(if (records.isEmpty()) "Noch keine PCAP-Datei geladen" else "${records.size} Pakete aus Datei analysiert", fontSize = 13.sp, color = Color(0xFFE0D7FF))
                                }
                                Text("Importiere einen PCAP-Mitschnitt aus einer von dir kontrollierten Netzwerk-Messstation. Android kann den gesamten PlayStation-Verkehr des Handy-Hotspots nicht automatisch mitschneiden.", color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
                                Button(onClick = { openCapture.launch(arrayOf("application/vnd.tcpdump.pcap", "application/octet-stream", "*/*")) }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = Purple), shape = RoundedCornerShape(12.dp)) {
                                    Icon(Icons.Default.FileOpen, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("PCAP-Datei importieren", fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                    item {
                        Text("Analyse-Module", fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            FeatureCard("IP Explorer", "IP · Port · Protokoll", Icons.Default.Public, Modifier.weight(1f))
                            FeatureCard("Packet Logs", "Zeit · Größe · Header", Icons.Default.ListAlt, Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            FeatureCard("Filter", "IP · TCP/UDP · Port", Icons.Default.FilterList, Modifier.weight(1f))
                            FeatureCard("Export", "CSV-Datei", Icons.Default.FileDownload, Modifier.weight(1f))
                        }
                    }
                    item { Text("GeoIP-Hinweis", fontSize = 17.sp, fontWeight = FontWeight.SemiBold); Text("Stadt und Land werden in dieser Version nicht erfunden oder automatisch ergänzt. Für eine spätere GeoIP-Funktion braucht es eine Datenquelle; die Stadt ist nur eine ungefähre IP-Zuordnung.", color = Muted, fontSize = 12.sp, lineHeight = 17.sp) }
                } else if (tab == "Verbindungen") {
                    item {
                        Text("Paket- und Verbindungsübersicht", fontSize = 19.sp, fontWeight = FontWeight.Bold)
                        Text(if (importedName.isBlank()) "Keine Datei geladen" else "Quelle: $importedName", color = Muted, fontSize = 12.sp)
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(value = search, onValueChange = { search = it }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("IP, Protokoll oder Zeit suchen…", color = Muted) }, leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) }, singleLine = true, shape = RoundedCornerShape(14.dp))
                        Spacer(Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) { listOf("Alle", "TCP", "UDP", "ICMP").forEach { p -> FilterChip(selected = protocol == p, onClick = { protocol = p }, label = { Text(p) }) } }
                        OutlinedTextField(value = portFilter, onValueChange = { portFilter = it.filter(Char::isDigit).take(5) }, modifier = Modifier.fillMaxWidth(), placeholder = { Text("Optionaler Port-Filter, z. B. 443") }, singleLine = true, shape = RoundedCornerShape(12.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("${filtered.size} / ${records.size} Pakete", color = Muted, fontSize = 12.sp, modifier = Modifier.weight(1f))
                            TextButton(onClick = { saveCsv.launch("netscan-export.csv") }, enabled = records.isNotEmpty()) { Icon(Icons.Default.FileDownload, contentDescription = null); Spacer(Modifier.width(4.dp)); Text("CSV exportieren") }
                        }
                    }
                    if (filtered.isEmpty()) item {
                        Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(16.dp)) {
                            Column(Modifier.fillMaxWidth().padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Default.Radar, contentDescription = null, tint = Muted, modifier = Modifier.size(34.dp))
                                Text(if (records.isEmpty()) "Noch keine Daten" else "Keine Treffer", fontWeight = FontWeight.SemiBold)
                                Text("Lade eine PCAP-Datei oder ändere deine Filter.", color = Muted, fontSize = 12.sp)
                            }
                        }
                    }
                    items(filtered.take(2000)) { p -> PacketCard(p) }
                    if (filtered.size > 2000) item { Text("Anzeige auf 2.000 Treffer begrenzt. Export enthält alle geladenen und passenden Pakete nicht gefiltert.", color = Muted, fontSize = 11.sp) }
                } else if (tab == "Import") {
                    item {
                        Text("Mitschnitt importieren", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Text("Unterstützt: klassisches PCAP mit Ethernet oder Raw IP. PCAPNG wird in dieser Version nicht unterstützt.", color = Muted, fontSize = 13.sp, lineHeight = 18.sp)
                        Button(onClick = { openCapture.launch(arrayOf("application/octet-stream", "application/vnd.tcpdump.pcap", "*/*")) }, modifier = Modifier.fillMaxWidth(), colors = ButtonDefaults.buttonColors(containerColor = Purple)) { Icon(Icons.Default.FolderOpen, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Datei auswählen") }
                        if (isReading) LinearProgressIndicator(Modifier.fillMaxWidth())
                        if (errorMessage.isNotBlank()) Text(errorMessage, color = Color(0xFFFF9E9E), fontSize = 13.sp)
                        if (records.isNotEmpty()) Text("Geladen: ${records.size} Pakete", color = Cyan)
                        Spacer(Modifier.height(10.dp))
                        Text("So erhältst du einen Mitschnitt", fontWeight = FontWeight.SemiBold)
                        Text("Erfasse den Verkehr über einen Router oder eine Messstation, die den Verkehr deiner eigenen Konsole tatsächlich sieht. Exportiere ihn als klassisches PCAP und öffne die Datei hier.", color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
                    }
                } else {
                    item {
                        Text("Technische Hinweise", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        InfoRow("Hotspot", "Android-Apps erhalten keinen universellen Mitschnitt aller Pakete verbundener Geräte.")
                        InfoRow("GeoIP", "Länder/Städte können später über eine GeoIP-Datenbank ergänzt werden; Ergebnisse sind Schätzungen.")
                        InfoRow("Datenschutz", "Importierte PCAP-Dateien werden in dieser Version lokal verarbeitet und nicht hochgeladen.")
                        InfoRow("Format", "Classic PCAP: Ethernet, Raw IPv4/IPv6; erste 20.000 Pakete pro Datei.")
                        InfoRow("Grenzen", "IP-Adressen in einem Mitschnitt beweisen nicht, dass es sich um einzelne Party-Mitglieder handelt.")
                    }
                }
                if (errorMessage.isNotBlank() && tab != "Import") item { Text(errorMessage, color = Color(0xFFFF9E9E), fontSize = 12.sp) }
            }
        }
    }
}

@Composable
private fun PacketCard(p: PacketRecord) {
    Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.fillMaxWidth().padding(13.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(p.protocol, color = if (p.protocol == "TCP") Cyan else Purple, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                Spacer(Modifier.weight(1f)); Text("${p.length} B", color = Muted, fontSize = 11.sp); Spacer(Modifier.width(8.dp)); Text(p.timestamp, color = Muted, fontSize = 11.sp)
            }
            Text("${p.sourceIp}:${p.sourcePort}  →", fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Text("${p.destinationIp}:${p.destinationPort}", fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Text(p.info, color = Muted, fontSize = 11.sp)
        }
    }
}

@Composable
private fun FeatureCard(title: String, subtitle: String, icon: androidx.compose.ui.graphics.vector.ImageVector, modifier: Modifier = Modifier) {
    Card(modifier = modifier, colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(16.dp)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Icon(icon, contentDescription = null, tint = Purple, modifier = Modifier.size(24.dp))
            Text(title, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            Text(subtitle, color = Muted, fontSize = 11.sp)
        }
    }
}

@Composable
private fun InfoRow(title: String, description: String) {
    Card(colors = CardDefaults.cardColors(containerColor = Panel), shape = RoundedCornerShape(14.dp)) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(description, color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
        }
    }
}
