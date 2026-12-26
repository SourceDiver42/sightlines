rule Sightlines_tlsh_772900b4_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-772900b4"
        date = "2026-12-24"
        campaign = "tlsh-772900b4"
        family = "mirai"
        hash = "3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-772900b4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "8domau=f" ascii
        $s1 = "9Traiu}f" ascii
        $s2 = ":OPTIuBf" ascii
        $s3 = ":SEARuYf" ascii
        $s4 = ":socku2f" ascii
        $s5 = ":windu\"f" ascii
        $s6 = "\\$ 9QDu3" ascii
        $s7 = "8listu8f" ascii
        $s8 = "9CONNuwf" ascii
        $s9 = "9acceu4f" ascii
        $s10 = ";CONNuIf" ascii
        $s11 = "T$$9J4t " ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 6000000 and 12 of them
}
