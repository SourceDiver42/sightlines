rule Sightlines_tlsh_0a86a360_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0a86a360"
        date = "2026-12-22"
        campaign = "tlsh-0a86a360"
        family = "mirai"
        hash = "02706688aa868fd0507e49b7adca2e6f2516d08c739b2188257062e540565e84"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0a86a360.json"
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
