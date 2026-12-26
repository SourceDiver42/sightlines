rule Sightlines_host_839a55c4_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-839a55c4"
        date = "2026-12-23"
        campaign = "host-839a55c4"
        family = "mirai"
        hash = "01842bbde7abb2d977ffa275a50b2bba81464915459a2b69c9489cc0e5f785cc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-839a55c4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s2 = "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"" ascii
        $s3 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,app" ascii
        $s4 = "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"121\", \"Google Chrome\";v=\"121\"" ascii
        $s5 = "\"Chromium\";v=\"120\", \"Not A(Brand\";v=\"99\"" ascii
        $s6 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s7 = "cp %s %s 2>/dev/null && chmod 755 %s 2>/dev/null" ascii
        $s8 = "lication/signed-exchange;v=b3;q=0.7" ascii
        $s9 = "/etc/init.d/net-srv start 2>/dev/null" ascii
        $s10 = "Accept-Encoding: gzip, deflate, br" ascii
        $s11 = "qjwpefha[mw[pla[lmwpkv}[kb[qjmravwa" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
