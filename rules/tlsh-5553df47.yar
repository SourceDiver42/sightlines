rule Sightlines_tlsh_5553df47_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-5553df47"
        date = "2026-12-09"
        campaign = "tlsh-5553df47"
        family = ""
        hash = "217cad934173175c3f855e7caad4f9a8d857572b455b0bdb85a039240cbf9385"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-5553df47.json"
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
        $s10 = "Connection: keep-alive" ascii
        $s11 = "clang version 22.1.8" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
