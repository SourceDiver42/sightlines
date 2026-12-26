rule Sightlines_contacted_ca0d8ee2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-ca0d8ee2"
        date = "2026-12-22"
        campaign = "contacted-ca0d8ee2"
        family = ""
        hash = "17bf0f7ca4a2db242997571768c552a024a442ffca13a0b72c42d3f91b388596"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-ca0d8ee2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $s1 = "GCC: (GNU) 10-win32 20220113" ascii
        $s2 = "CheckRemoteDebuggerPresent" ascii
        $s3 = "WinHttpReceiveResponse" ascii
        $s4 = "rundll32 \"%s\",Run %s" ascii
        $s5 = "WinHttpSendRequest" ascii
        $s6 = "WinHttpOpenRequest" ascii
        $s7 = "/cx/report?v=" wide
        $s8 = "7#65=34)t63,?" wide
        $s9 = "WinHttpConnect" ascii
        $s10 = "Local\\gxsvc1" ascii
        $s11 = "gxcrypt.dll" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
