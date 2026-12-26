rule Sightlines_tlsh_9a521b85_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9a521b85"
        date = "2026-12-22"
        campaign = "tlsh-9a521b85"
        family = "mirai"
        hash = "3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9a521b85.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "+`ar+BPS@P545[sepgl`kc" ascii
        $s1 = "+`ar+BPS@P545+sepgl`kc" ascii
        $s2 = "GCC: (GNU) 11.2.1 20211120" ascii
        $s3 = "+apg+`abeqhp+sepgl`kc" ascii
        $s4 = "__kernel_clock_gettime" ascii
        $s5 = "PWkqvga$Ajcmja$Uqav}" ascii
        $s6 = "+`ar+imwg+sepgl`kc" ascii
        $s7 = "+wfmj+sepgl`kc" ascii
        $s8 = "+`ar+sepgl`kc4" ascii
        $s9 = "+fmj+sepgl`kc" ascii
        $s10 = "+apg+sepgl`kc" ascii
        $s11 = "JGJHGJHGFTASKL" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
