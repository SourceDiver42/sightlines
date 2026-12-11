rule Sightlines_rich_header_hash_ea48cae9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-ea48cae9"
        date = "2026-12-03"
        campaign = "rich_header_hash-ea48cae9"
        family = ""
        hash = "3def3c70b1394c6fc8d2684cfe68054169d33d3e2c0384212bfe165c847f2b4b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-ea48cae9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "JLI_InitArgProcessing" ascii
        $s1 = "JLI_GetStdArgc" ascii
        $s2 = "JLI_GetStdArgs" ascii
        $s3 = "JLI_CmdToArgs" ascii
        $s4 = "kernelbase.dll" ascii
        $s5 = "JLI_MemAlloc" ascii
        $s6 = "JLI_Launch" ascii
        $s7 = "D$PHcX H" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 8 of them
}
