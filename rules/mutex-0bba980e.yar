rule Sightlines_mutex_0bba980e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-0bba980e"
        date = "2026-12-10"
        campaign = "mutex-0bba980e"
        family = ""
        hash = "07319152b8c36702a5e878aaa3e0c5424791eb4e74541c3dd113f39d72872aee"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-0bba980e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "PathFindExtensionA" ascii
        $s1 = "PathFindFileNameA" ascii
        $s2 = "RtlDecompressBuf" ascii
        $s3 = "PathIsRelativeA" ascii
        $s4 = "wvsprintfW" ascii
        $s5 = "StrCmpNIA" ascii
        $s6 = "StrToIntA" ascii
        $s7 = "MAIN_ICON" wide
        $s8 = "StrStrIA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 7 of them
}
