rule Sightlines_tlsh_03bd7538_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-03bd7538"
        date = "2026-12-06"
        campaign = "tlsh-03bd7538"
        family = ""
        hash = "3833d48ddf8590fa8cff00fb9e6731998b0bf9788508f5a46e7cc5be9070123d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-03bd7538.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ltV*/H3D$0H" ascii
        $s1 = "%MIH3D$0H" ascii
        $s2 = "D$hH3E H" ascii
        $s3 = "H9D$0~\"H" ascii
        $s4 = "H9D$P~\"H" ascii
        $s5 = "H;D$0}OH" ascii
        $s6 = "HcD$<H+S" ascii
        $s7 = "D$T3D$hA" ascii
        $s8 = "L$`H9L$h" ascii
        $s9 = "TS3INIT1" ascii
        $s10 = "D$L3D$`3" ascii
        $s11 = "D$P3D$d3" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
