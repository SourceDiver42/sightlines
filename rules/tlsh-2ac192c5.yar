rule Sightlines_tlsh_2ac192c5_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2ac192c5"
        date = "2026-12-08"
        campaign = "tlsh-2ac192c5"
        family = "mirai"
        hash = "446e398648f86b1905108e11e11886e37718ac77f4e66ae1e6e230fa819e2341"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2ac192c5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\\K]6D3]4$T]^$DGD$DA3JO=*B4P&;7;1t.me/flylegit" ascii
        $s1 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s2 = "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"" ascii
        $s3 = "Iranbot-Ultimate-V1 init: join t.me/flylegit" ascii
        $s4 = "upgrade-insecure-requests" ascii
        $s5 = "Connection: keep-alive" ascii
        $s6 = "GET %s HTTP/1.1" ascii
        $s7 = "/proc/%d/maps" ascii
        $s8 = "/proc/%d/stat" ascii
        $s9 = "https-classic" ascii
        $s10 = "/proc/%d/comm" ascii
        $s11 = "/proc/%d/exe" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
