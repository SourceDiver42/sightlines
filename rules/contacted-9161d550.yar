rule Sightlines_contacted_9161d550_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-9161d550"
        date = "2026-12-20"
        campaign = "contacted-9161d550"
        family = "mirai"
        hash = "5031b6eb3b60a3bf9d72ab0c22378056ba9347dc68458d99d87cc2efb3fa6c01"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-9161d550.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s2 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s3 = "Accept-Encoding: gzip, deflate, br" ascii
        $s4 = "qjwpefha[mw[pla[lmwpkv}[kb[qjmravwa" ascii
        $s5 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A" ascii
        $s6 = "SNQUERY: 127.0.0.1:AAAAAA:xsvr" ascii
        $s7 = "application/json,text/plain,*/*" ascii
        $s8 = "https://www.facebook.com/" ascii
        $s9 = "`mpgqie}fej`m*`arw*wqvb" ascii
        $s10 = "HOST: 239.255.255.250:1900" ascii
        $s11 = "https://duckduckgo.com/" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
