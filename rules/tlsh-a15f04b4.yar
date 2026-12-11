rule Sightlines_tlsh_a15f04b4_revstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a15f04b4"
        date = "2026-12-10"
        campaign = "tlsh-a15f04b4"
        family = "revstealer"
        hash = "17bce36e98c717bcf48fdd21dee0d4124ed0c49df67cb50c3e4a2d2756cb89a1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a15f04b4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "H9A8uBH9APu<H9Ahu6H9" ascii
        $s1 = "L9d$Xu7L9d$pu0L9e" ascii
        $s2 = "t,fD9(t&fD9+t" ascii
        $s3 = "thfD9(tbfD9+t" ascii
        $s4 = "t}D9l$0vvIc" ascii
        $s5 = "ucfD9t$0t[H" ascii
        $s6 = "x_fD9D$`tWH" ascii
        $s7 = "L9t$@u{L97H" ascii
        $s8 = "\\$hfD93t6H" ascii
        $s9 = "\\$pfD93t6H" ascii
        $s10 = "sWfD9cHv;L" ascii
        $s11 = "ta9L$0v[Hc" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
