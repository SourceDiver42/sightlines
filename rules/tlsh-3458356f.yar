rule Sightlines_tlsh_3458356f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3458356f"
        date = "2026-12-21"
        campaign = "tlsh-3458356f"
        family = ""
        hash = "8d2cd56c5e0cccd81608514c6537d9260a5043e2c7c0a69fac1253ece9cf9d65"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3458356f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "L$49L$Pt7kT$P" ascii
        $s1 = "t:92u6QQj" ascii
        $s2 = "u0<#t,Wj" ascii
        $s3 = "D$Hf+D$Pf" ascii
        $s4 = "D$D9D$Ls#" ascii
        $s5 = "D$83D$4!" ascii
        $s6 = "D$lH;D$4" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 7 of them
}
