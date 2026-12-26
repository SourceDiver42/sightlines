rule Sightlines_contacted_564b613f_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-564b613f"
        date = "2026-12-07"
        campaign = "contacted-564b613f"
        family = "mirai"
        hash = "2f6a7a0094c887ec9b249dce9353d95a0a87beb81da7ba3f2a8ef70ced8b81df"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-564b613f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " #%&)*,/12478;=>@CEFIJLOQRTWX[]^abdghkmnpsuvyz|" ascii
        $s1 = "</title><style>body{font-family:monospace;background:#111;color:#ccc;margin:24px}a{color:#6cf;text-d" ascii
        $s2 = "cz2isg9l8u7b5xw0mr6jhfvpkteyo3nadq14" ascii
        $s3 = "Perform PSA-based ECDH/FFDH computation." ascii
        $s4 = "or:#888}</style></head><body><div class='d'>Index of " ascii
        $s5 = "ecoration:none}a:hover{text-decoration:underline}td{padding:3px 14px 3px 0}.d{font-size:14pt}.sz{col" ascii
        $s6 = "ssl_tls13_pick_key_cert:check signature algorithm %s [%04x]" ascii
        $s7 = "ssl_tls13_pick_key_cert:selected signature algorithm %s [%04x]" ascii
        $s8 = "Shouldn't happen: in_msglen=%zu > 0xffff" ascii
        $s9 = "</table><hr><div class=sz>dusknetwork file viewer</div></body></html>" ascii
        $s10 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8" ascii
        $s11 = "<!DOCTYPE html><html><head><meta charset='utf-8'><title>" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2691408 and 12 of them
}
