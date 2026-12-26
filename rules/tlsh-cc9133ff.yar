rule Sightlines_tlsh_cc9133ff_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-cc9133ff"
        date = "2026-12-21"
        campaign = "tlsh-cc9133ff"
        family = ""
        hash = "54bf86316ebe17f9ab4040caf42618cf616452bb58bb8fb1ffd25d4e2636fd61"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-cc9133ff.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "D$>fD9t$>t" ascii
        $s1 = "D$THcD$LI" ascii
        $s2 = "AWAVAUATUL" ascii
        $s3 = "H9D$(r1H" ascii
        $s4 = "AWAVAUATM" ascii
        $s5 = "L$<9L$Ls" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 6 of them
}
