#!/usr/bin/env python3
"""Write a tiny IPA with a high-severity finding, for the Action smoke test.

Usage: scripts/smoke-ipa.py Smoke.ipa
Built here so the test doesn't depend on another project's downloads.
"""
import struct
import sys
import zipfile

PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Smoke</string>
  <key>CFBundleIdentifier</key><string>app.pavise.smoke</string>
  <key>CFBundleName</key><string>Smoke</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>MinimumOSVersion</key><string>16.0</string>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>
"""

# Header-only arm64 Mach-O: MH_MAGIC_64, CPU_TYPE_ARM64, MH_EXECUTE, MH_PIE.
MACHO = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0x200000, 0)

with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as ipa:
    ipa.writestr("Payload/Smoke.app/Info.plist", PLIST)
    ipa.writestr("Payload/Smoke.app/Smoke", MACHO)
