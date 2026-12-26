rule Sightlines_tlsh_1dcc5004_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1dcc5004"
        date = "2026-12-09"
        campaign = "tlsh-1dcc5004"
        family = ""
        hash = "83b23db056785b6db215a0f0ee1abd89aaf1102a334310da8fff45b029bab2b6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1dcc5004.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "main: persist_init returned unexpectedly" ascii
        $s1 = "flood start: %s %s:%s dur=%ds cons=%d threads=%d" ascii
        $s2 = "Accept-Encoding: gzip, deflate, br" ascii
        $s3 = "worker: persist_child_setup failed" ascii
        $s4 = "Accept-Language: en-US,en;q=0.5" ascii
        $s5 = "Cache-Control: no-cache, no-store" ascii
        $s6 = "X-Forwarded-For: %u.%u.%u.%u" ascii
        $s7 = "Required key not available" ascii
        $s8 = "Key was rejected by service" ascii
        $s9 = "GET /?%08x=%08x HTTP/1.1" ascii
        $s10 = "__vdso_clock_gettime64" ascii
        $s11 = "Connection: keep-alive" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
