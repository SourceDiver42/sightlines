rule Sightlines_contacted_81d1c8b5_winosstager
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-81d1c8b5"
        date = "2026-12-23"
        campaign = "contacted-81d1c8b5"
        family = "winosstager"
        hash = "0752bdc6f1625f7230aadc94082d94c64a58a44508c155a3ecd847d6885076ba"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-81d1c8b5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AV?$CArqSessionT@VCUdpSocket@@V1@@@" ascii
        $s1 = "- inconsistent onexit begin-end variables" wide
        $s2 = "SOFTWARE\\Microsoft\\Cryptography" ascii
        $s3 = ".?AV_Iostream_error_category@std@@" ascii
        $s4 = "input ack: sn=%lu rtt=%ld rto=%ld" ascii
        $s5 = "WaitForThreadpoolTimerCallbacks" ascii
        $s6 = "Windows\\System32\\tracerpt.exe" ascii
        $s7 = "GetFileInformationByHandleExW" ascii
        $s8 = "/dns-query?name=%s&type=TXT" wide
        $s9 = "connection_already_in_progress" ascii
        $s10 = "Accept: application/dns-json" wide
        $s11 = "SetFileInformationByHandleW" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
