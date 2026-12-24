# NetScan Pro — Android Packet Analyzer

A native Kotlin + Jetpack Compose Android app for **local analysis of packet captures you own or are authorized to inspect**.

## Current implementation

- Dark dashboard and navigation
- Import classic `.pcap` files via Android's document picker
- Parse Ethernet (DLT_EN10MB) and raw IPv4/IPv6 (DLT_RAW) packet headers
- Extract timestamps, source/destination IP addresses, TCP/UDP ports, protocol and original packet length
- Search by packet fields; filter by TCP/UDP/ICMP and port
- Export loaded packet metadata to CSV
- Processes imported capture data locally; does not upload it
- Handles malformed/unsupported files with a visible error instead of inventing results

## Important limitations

- **This app does not currently capture live traffic.** It analyzes a capture file supplied by the user.
- Android does not expose all forwarded mobile-hotspot traffic to an ordinary app. `VpnService` generally observes traffic routed through that app's own VPN interface, not automatically traffic from a PlayStation connected to the phone's hotspot.
- For a real PlayStation capture, use a router or authorized measurement device that can capture that console's traffic, export classic PCAP, and import the file here.
- PCAPNG, IPv6 extension-header traversal, deep protocol decoding, live scanning and GeoIP lookups are not implemented yet.
- Country/city are intentionally not guessed. GeoIP results, when added, will be approximate and will be clearly labelled as estimates.
- A remote IP address alone does not establish that it belongs to a particular party member.

## Build an APK

### GitHub Actions (recommended)

1. Push this folder to a GitHub repository on `main` or `master`.
2. Open **Actions → Build Android APK → Run workflow** (or push a commit).
3. Open the completed workflow run and download the `NetScanPro-debug-apk` artifact.
4. Extract `app-debug.apk` and install it on your Android phone. Android may ask you to allow installation from that source.

The workflow installs Java, Android SDK packages and Gradle, then runs `gradle assembleDebug`.

### Android Studio

Open this directory as a project, allow Gradle sync, then choose **Build → Build APK(s)**. The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

## Tech stack

- Kotlin
- Jetpack Compose / Material 3
- Android SDK 35, minSdk 26
- Room is not required in the current version; captures are held in memory and not retained after the app closes.

## PCAP support

Supported classic PCAP link types: Ethernet, Raw IP, Raw IPv4, Raw IPv6. Maximum parsed records per import: 20,000. The app extracts packet metadata only; it does not display payload contents.
