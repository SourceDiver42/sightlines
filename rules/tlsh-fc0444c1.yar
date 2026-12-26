rule Sightlines_tlsh_fc0444c1_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fc0444c1"
        date = "2026-12-24"
        campaign = "tlsh-fc0444c1"
        family = "mirai"
        hash = "013706e2ade37b34cc111b7ee1343caf9ac1453f3130c5fb64a3a3ce85107cc6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fc0444c1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "udpmix: bad len='%s' - using minlen/maxlen" ascii
        $s1 = "udpplain: setup alloc failed (%u targets)" ascii
        $s2 = "udp: batch alloc failed (%d slots, %dB)" ascii
        $s3 = " PUSH attempt=%u sport=%u seq=%u due=%llu cnt=%u" ascii
        $s4 = "POP attempt=%u sport=%u seq=%u due=%llu now=%llu cnt=%u" ascii
        $s5 = "udp: raw socket failed (errno=%d)" ascii
        $s6 = "Accept: application/dns-message" ascii
        $s7 = "/proc/sys/kernel/random/boot_id" ascii
        $s8 = "udpplain: socket failed '%d'" ascii
        $s9 = "POST /dns-query HTTP/1.1" ascii
        $s10 = "/var/lib/dbus/machine-id" ascii
        $s11 = "/proc/self/oom_score_adj" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
