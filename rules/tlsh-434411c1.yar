rule Sightlines_tlsh_434411c1_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-434411c1"
        date = "2026-12-24"
        campaign = "tlsh-434411c1"
        family = "mirai"
        hash = "51a431d334849c778a8d41a0d82ce61519e814a9a631c0c621585f4533eb0304"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-434411c1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "OST /cdn-cgi/7HTTP/1.1" ascii
        $s1 = "78#ABCDEFGHIJKLMN" ascii
        $s2 = " %d which means" ascii
        $s3 = "~gexacxJ4pCYeW" ascii
        $s4 = "C[4r0 w'th='4" ascii
        $s5 = "<rundev/shmp" ascii
        $s6 = "0X/8%00p'373a" ascii
        $s7 = "I2_96848GWOV" ascii
        $s8 = "User-Agent:-" ascii
        $s9 = "pmje9Y.p844g" ascii
        $s10 = "(86>5%)zfhc" ascii
        $s11 = "tctc$'BNtctca)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
