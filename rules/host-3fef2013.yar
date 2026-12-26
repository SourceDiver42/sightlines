rule Sightlines_host_3fef2013_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-3fef2013"
        date = "2026-12-06"
        campaign = "host-3fef2013"
        family = "mirai"
        hash = "0066cfea1d41241b2f21738467910b5b0178d4a9379b1015667fce06c47b7aeb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-3fef2013.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "The quick brown fox jumps over the lazy dog 0123456789" ascii
        $s1 = "Sec-Ch-Ua: \"Not A(Brand\";v=\"99\", \"Google Chrome\";v=\"121\", \"Chromium\";v=\"121\"" ascii
        $s2 = "=0.8,application/signed-exchange;v=b3;q=0.7" ascii
        $s3 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q" ascii
        $s4 = "vec[%zu] n=%zu  h32=%08x (want %08x)  h64=%016llx (want %016llx)%s" ascii
        $s5 = "[+] connected to %s:%d (conn_hash=0x%08X)" ascii
        $s6 = "[flood] atk=0x%08X method=%u dur=%u targets=%u props=%u" ascii
        $s7 = "cat /proc/cpuinfo 2>/dev/null | head -1" ascii
        $s8 = "[flood] method=%u dur=%u targets=%u started (pid=%d)" ascii
        $s9 = "__linuxthreads_pthread_key_2ndlevel_size" ascii
        $s10 = "9cde66de566bf0a0216d416aa4d37b78ce0b7f5675063d75dd1d0907e2924b17ec45823a46219b8c3094bc9c538f36ce47b4" ascii
        $s11 = "[flood] malformed payload (%zu bytes)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2186800 and 11 of them
}
