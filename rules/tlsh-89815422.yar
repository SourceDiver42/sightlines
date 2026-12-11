rule Sightlines_tlsh_89815422_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-89815422"
        date = "2026-12-09"
        campaign = "tlsh-89815422"
        family = ""
        hash = "2336b257d5f39b040122e691eec0d5bfc08b8b4a7e95615456975f0bb0702cdf"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-89815422.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "t:Pj ShX" ascii
        $s1 = "t:Pj VhX" ascii
        $s2 = "Hu+QQj:V" ascii
        $s3 = "PPSVWRh@" ascii
        $s4 = "WL3G 3W$" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
