rule Sightlines_tlsh_e79310af_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e79310af"
        date = "2026-12-09"
        campaign = "tlsh-e79310af"
        family = ""
        hash = "426218b82c06280194ffcc59a6e75ff6360c3660f598402b0e24e73c3de9e81e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e79310af.json"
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
