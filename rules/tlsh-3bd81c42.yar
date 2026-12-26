rule Sightlines_tlsh_3bd81c42_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3bd81c42"
        date = "2026-12-24"
        campaign = "tlsh-3bd81c42"
        family = "mirai"
        hash = "115ce2abeabcad9e38a2b620f4734fcfe6945c77dcb990a2d4115fb89aed40ad"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3bd81c42.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "udpmix: bad len='%s' - using minlen/maxlen" ascii
        $s1 = "udpplain: setup alloc failed (%u targets)" ascii
        $s2 = "PUSH attempt=%u sport=%u seq=%u due=%llu cnt=%u" ascii
        $s3 = "udp: batch alloc failed (%d slots, %dB)" ascii
        $s4 = "POP attempt=%u sport=%u seq=%u due=%llu now=%llu cnt=%u" ascii
        $s5 = "udp: raw socket failed (errno=%d)" ascii
        $s6 = "Accept: application/dns-message" ascii
        $s7 = "[attack] source invalido '%s' " ascii
        $s8 = "/proc/sys/kernel/random/boot_id" ascii
        $s9 = "udpplain: socket failed '%d'" ascii
        $s10 = "yJa$hIUxR)}~|*UxJJ}4(IUxR)}" ascii
        $s11 = "POST /dns-query HTTP/1.1" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
