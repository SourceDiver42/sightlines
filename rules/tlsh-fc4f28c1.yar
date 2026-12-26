rule Sightlines_tlsh_fc4f28c1_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fc4f28c1"
        date = "2026-12-21"
        campaign = "tlsh-fc4f28c1"
        family = "mirai"
        hash = "34af19844936e24dc4710d3ca37c3f9545f9959552410be6e27cd71329464362"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fc4f28c1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/jp2,image/webp" ascii
        $s1 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/svg+xml,image/webp" ascii
        $s2 = "lication/signed-exchange;v=b3;q=0.7,application/xml;q=0.9,*/*;q=0.8" ascii
        $s3 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/jxl,image/webp" ascii
        $s4 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/x-ms-bmp" ascii
        $s5 = "\"Safari\";v=\"17.6\", \"Mozilla\";v=\"5.0\", \"(Macintosh; Intel Mac OS X 10_15_7)\"" ascii
        $s6 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/x-bmp" ascii
        $s7 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/webp" ascii
        $s8 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,application/json;q=0.5" ascii
        $s9 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/tiff,image/webp" ascii
        $s10 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/x-xbitmap" ascii
        $s11 = "lication/signed-exchange;v=b3;q=0.7,*/*;q=0.6,image/bmp" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1073704 and 12 of them
}
