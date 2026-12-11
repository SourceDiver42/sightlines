rule Sightlines_imphash_2e363608_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-2e363608"
        date = "2026-12-07"
        campaign = "imphash-2e363608"
        family = ""
        hash = "b938073c85cf6b9fe80556d7899ed1901e5e60b7adea2832442376239fb36b36"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-2e363608.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " 2001 Python Software Foundation. Copyright " wide
        $s1 = "nShield TSS ESN:7A00-05E0-D9471503" ascii
        $s2 = "python314.dll" ascii
        $s3 = "PyLong_AsInt" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
