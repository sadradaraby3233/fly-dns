# Fly DNS 1.0

Fly DNS is an Android VPN and public connection finder based on [v2rayNG 2.4.9](https://github.com/2dust/v2rayNG/releases/tag/2.4.9). This repository contains the corresponding source for the signed 1.0 ARM64 build, including the pinned Xray and tunnel sources.

- **Find and connect** tests public connection links and asks Android to start the VPN after a link passes. It tests again after starting and disconnects if verification fails.
- **Just find** copies the first link that passes without starting the Android VPN.
- **Settings** has DNS, network and manual profile options. Upstream version checks are informational.

Requires Android 10 or newer on a 64-bit ARM device. Public endpoints can stop working or be unreachable from some networks. A successful test does not establish that a public server is trustworthy.

See [release details and APK checksums](RELEASE.txt), [build instructions and dependency credits](docs/Fly-DNS.md), and [source revisions](source-revisions.txt). The app is under the [GNU General Public License, version 3](LICENSE); bundled dependencies retain their own licenses and notices. The upstream README and inactive workflow definitions are in [docs/upstream-v2rayNG](docs/upstream-v2rayNG/).
