rule Sightlines_tlsh_9c9fb604_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9c9fb604"
        date = "2026-12-22"
        campaign = "tlsh-9c9fb604"
        family = ""
        hash = "46dd4c1d4d2ac3a2d591803563d4b550640c1ebf5d60bf7a987f3c8bfa054552"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9c9fb604.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Required key not available" ascii
        $s1 = "Key was rejected by service" ascii
        $s2 = "__vdso_clock_gettime64" ascii
        $s3 = "Key has been revoked" ascii
        $s4 = "Key has expired" ascii
        $s5 = ".MIPS.abiflags" ascii
        $s6 = ".reginfo" ascii
        $s7 = ".comment" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 8 of them
}
