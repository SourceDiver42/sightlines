rule Sightlines_imphash_65171dc2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-65171dc2"
        date = "2026-12-05"
        campaign = "imphash-65171dc2"
        family = ""
        hash = "04c22c86466e7ad069ee120142ad828d0dd1dec3a47fb32274a2bccbc6aae6a5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-65171dc2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (GNU) 9.3-win32 20200320" ascii
        $s1 = "GCC: (GNU) 10-win32 20220113" ascii
        $s2 = "C:\\Windows\\Temp\\ns.dat" ascii
        $s3 = "AVAUATVSH" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
