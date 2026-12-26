rule Sightlines_tlsh_c4b0b67f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c4b0b67f"
        date = "2026-12-06"
        campaign = "tlsh-c4b0b67f"
        family = ""
        hash = "2afc69311643ade1eb9b86cb128dcb34872fb198216de26e615969a68290271e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c4b0b67f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "E H9E8u%1" ascii
        $s1 = ")]XHcEXIc" ascii
        $s2 = "E H9E8u#H" ascii
        $s3 = "E H9E8uXH" ascii
        $s4 = "u$H;kP|T" ascii
        $s5 = "u[L9t$(H" ascii
        $s6 = "T$8H1D$8H" ascii
        $s7 = "T$XH1D$XH" ascii
        $s8 = "AT&TFORM" ascii
        $s9 = "C(H9C8u!" ascii
        $s10 = "H9D$0~\"H" ascii
        $s11 = "H9D$P~\"H" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
