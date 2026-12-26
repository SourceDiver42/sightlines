rule Sightlines_tlsh_2c1be18f_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2c1be18f"
        date = "2026-12-22"
        campaign = "tlsh-2c1be18f"
        family = "mirai"
        hash = "0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2c1be18f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "+`ar+BPS@P545[sepgl`kc" ascii
        $s1 = "+`ar+BPS@P545+sepgl`kc" ascii
        $s2 = "GCC: (GNU) 11.2.1 20211120" ascii
        $s3 = "__vdso_clock_gettime64" ascii
        $s4 = "+apg+`abeqhp+sepgl`kc" ascii
        $s5 = "PWkqvga$Ajcmja$Uqav}" ascii
        $s6 = "+`ar+imwg+sepgl`kc" ascii
        $s7 = "+wfmj+sepgl`kc" ascii
        $s8 = ".gnu.attributes" ascii
        $s9 = "+`ar+sepgl`kc4" ascii
        $s10 = ".MIPS.abiflags" ascii
        $s11 = "+fmj+sepgl`kc" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
