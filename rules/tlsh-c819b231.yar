rule Sightlines_tlsh_c819b231_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c819b231"
        date = "2026-12-20"
        campaign = "tlsh-c819b231"
        family = "mirai"
        hash = "69225305f55695e794eeea545f45a9d1f4c1e4b0af77e982c7b6c434f98ac4d6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c819b231.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "0X/8%00p'373a" ascii
        $s1 = "ru}4ogP[d{" ascii
        $s2 = "3G Z!noc#" ascii
        $s3 = "<U\\Y+WgX2" ascii
        $s4 = "B2$P{KNVG" ascii
        $s5 = "e|xtpl`#N" ascii
        $s6 = "z{3OUp`.o" ascii
        $s7 = "RT\\.<R8RkA" ascii
        $s8 = "'op1`A{B" ascii
        $s9 = "7+SO=sLr" ascii
        $s10 = ";+cdHNp'" ascii
        $s11 = ";wTx/!cW" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
