rule Sightlines_tlsh_390a6d15_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-390a6d15"
        date = "2026-12-24"
        campaign = "tlsh-390a6d15"
        family = "mirai"
        hash = "0ef5cf69b3ae0b57b5773f1565d4307541435c6483a585520857a25bdf610d3b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-390a6d15.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8" ascii
        $s1 = "ftpget -v -u anonymous -p anonymous -P 21 %s %s %s" ascii
        $s2 = "Accept-Language: en-US,en;q=0.5" ascii
        $s3 = "5 Safari/537.36 Edge/12.10240" ascii
        $s4 = "obile/12H321 Safari/600.1.4" ascii
        $s5 = "ile/12H143 Safari/600.1.4" ascii
        $s6 = "Server: cloudflare-nginx" ascii
        $s7 = "ile/12F69 Safari/600.1.4" ascii
        $s8 = "Keep-Alive: timeout=5" ascii
        $s9 = "Transfer-Encoding: " ascii
        $s10 = "454.85 Safari/537.36" ascii
        $s11 = "/tmp/.instance_lock" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
