rule Sightlines_contacted_54ee21c6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-54ee21c6"
        date = "2026-12-01"
        campaign = "contacted-54ee21c6"
        family = ""
        hash = "4c5d362814ee12e9d5f5647e876400e10406455a097a184d81876e425ebc18c9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-54ee21c6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "I-export sa XML (XSD Validated)" wide
        $s4 = "69 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 76 65 72" wide
        $s5 = "5 76 65 7269 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 " wide
        $s6 = "Segoe UI Semibold" wide
        $s7 = "btnBuksanUlat" wide
        $s8 = "btnExportXml" wide
        $s9 = "colKatayuan" wide
        $s10 = "Copyright " ascii
        $s11 = "btnSimulan" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5331968 and 12 of them
}
