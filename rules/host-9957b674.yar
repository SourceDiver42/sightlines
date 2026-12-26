rule Sightlines_host_9957b674_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-9957b674"
        date = "2026-11-09"
        campaign = "host-9957b674"
        family = ""
        hash = "3985db4807bb12fae406312734cbeda9ccf84fb39a4aaffe86d2215b97b251c6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-9957b674.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\\BraveSoftware\\Brave-Browser\\User Data\\Local State" ascii
        $s1 = "\\Microsoft\\Edge\\User Data\\Local State" ascii
        $s2 = "\\Google\\Chrome\\User Data\\Local State" ascii
        $s3 = "unescaped control character in string" ascii
        $s4 = "JSON number is out of int64 range" ascii
        $s5 = "operator[] requires a JSON object" ascii
        $s6 = "push_back requires a JSON array" ascii
        $s7 = "JSON number is out of int range" ascii
        $s8 = "only utf-8 sqlite is supported" ascii
        $s9 = ".?AVJsonOutOfRange@gatejson@@" ascii
        $s10 = ".?AVJsonTypeError@gatejson@@" ascii
        $s11 = ".?AVJsonParseError@gatejson@@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1281024 and 12 of them
}
