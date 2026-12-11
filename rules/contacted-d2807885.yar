rule Sightlines_contacted_d2807885_snakekeylogger
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-d2807885"
        date = "2026-11-26"
        campaign = "contacted-d2807885"
        family = "snakekeylogger"
        hash = "6fb0876a533f0bd631ac90d253eeffcf96e35b8f9de08e8cc1975b0e28ff435c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-d2807885.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Segoe UI" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 2162688 and 4 of them
}
