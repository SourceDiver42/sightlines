rule Sightlines_tlsh_90fa1be2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-90fa1be2"
        date = "2026-12-24"
        campaign = "tlsh-90fa1be2"
        family = ""
        hash = "375c6f9974a8d2e0602d6b32d88907d4da37c6d35fce3a26f9825614d5be9a94"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-90fa1be2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The Visual Studio Performance Message library provides diagnostic messages for profiling tools.diagn" ascii
        $s1 = "vspmsg.dllPerformance data collection initializedLogLevel = 3" ascii
        $s2 = "osticModule loaded successfully. Initializing message catalog." ascii
        $s3 = "mance Tools - Message Library v17.0" ascii
        $s4 = "17.0.36015.10 built by: d17.14" wide
        $s5 = "GetErrorMessageModule" ascii
        $s6 = "SetErrorMessageModule" ascii
        $s7 = "VSPerf Messages DLL" wide
        $s8 = "VSPMsg.dll" ascii
        $s9 = "VSPMSG.DLL" ascii
        $s10 = "AVVWUSeH" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
