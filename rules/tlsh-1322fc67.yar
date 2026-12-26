rule Sightlines_tlsh_1322fc67_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1322fc67"
        date = "2026-12-21"
        campaign = "tlsh-1322fc67"
        family = ""
        hash = "7f7ef09094a0deb75e58e21d11a2f99f7f43d7abddb4c32d292c523fc9f6244a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1322fc67.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "D$(1Cd#T$$1Sh" ascii
        $s1 = "L$49L$Pt7kT$P" ascii
        $s2 = "t:92u6QQj" ascii
        $s3 = "l$4EPWSU" ascii
        $s4 = "u0<#t,Wj" ascii
        $s5 = "|$ GPVWU" ascii
        $s6 = "D$Hf+D$Pf" ascii
        $s7 = "<2tWrU<7" ascii
        $s8 = "D$D9D$Ls#" ascii
        $s9 = "D$83D$4!" ascii
        $s10 = "D$lH;D$4" ascii
        $s11 = "D$P9D$$v" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
