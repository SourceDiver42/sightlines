rule Sightlines_tlsh_c49c2107_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c49c2107"
        date = "2026-12-24"
        campaign = "tlsh-c49c2107"
        family = "mirai"
        hash = "284239219e7f658c285ce2780372be8fb8fc5bebc65837d4856da717a59ed64c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c49c2107.json"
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
        $s10 = "POST /dns-query HTTP/1.1" ascii
        $s11 = "/var/lib/dbus/machine-id" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
