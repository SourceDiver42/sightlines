rule Sightlines_tlsh_2ca27335_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2ca27335"
        date = "2026-12-24"
        campaign = "tlsh-2ca27335"
        family = "mirai"
        hash = "4415f32fc03842ea9908799ffdaccc82e672f0458adb151e36d3de1d0f984f03"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2ca27335.json"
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
