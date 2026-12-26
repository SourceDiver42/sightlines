rule Sightlines_tlsh_0b18f02a_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0b18f02a"
        date = "2026-12-24"
        campaign = "tlsh-0b18f02a"
        family = "mirai"
        hash = "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0b18f02a.json"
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
