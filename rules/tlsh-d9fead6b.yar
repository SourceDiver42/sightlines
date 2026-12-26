rule Sightlines_tlsh_d9fead6b_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d9fead6b"
        date = "2026-12-25"
        campaign = "tlsh-d9fead6b"
        family = "mirai"
        hash = "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d9fead6b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "0X/8%00p'373a" ascii
        $s1 = "ru}4ogP[d{" ascii
        $s2 = "3G Z!noc#" ascii
        $s3 = "<U\\Y+WgX2" ascii
        $s4 = "B2$P{KNVG" ascii
        $s5 = "e|xtpl`#N" ascii
        $s6 = "7+SO=sLr" ascii
        $s7 = ";+cdHNp'" ascii
        $s8 = ";wTx/!cW" ascii
        $s9 = "Ns@OPsB=" ascii
        $s10 = "4Mcddeef" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
