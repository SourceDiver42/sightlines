rule Sightlines_tlsh_1f428772_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1f428772"
        date = "2026-12-21"
        campaign = "tlsh-1f428772"
        family = "mirai"
        hash = "0502fce39c49748444add0f83db6d38397cab2a0f9112346a4bf8201ba993b6d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1f428772.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "mHoIJPqGRSTUVWXL\\s]Yrp|{nzt[D&'()*+,-./0123456789:;<=@A%$FuvwxyE}~l" ascii
        $s1 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s2 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8" ascii
        $s3 = "systemctl disable systemd-network-helper.service >/dev/null 2>&1" ascii
        $s4 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8" ascii
        $s5 = "systemctl is-enabled systemd-network-helper.service >/dev/null 2>&1" ascii
        $s6 = "systemctl enable systemd-network-helper.service >/dev/null 2>&1" ascii
        $s7 = "nvram set rc_startup=\"%s\" >/dev/null 2>&1 && nvram commit >/dev/null 2>&1" ascii
        $s8 = "nvram set rc_startup=\"\" >/dev/null 2>&1 && nvram commit >/dev/null 2>&1" ascii
        $s9 = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s10 = "Content-Disposition: form-data; name=\"file\"; filename=\"%s.txt\"" ascii
        $s11 = "mount -o remount,rw /system >/dev/null 2>&1" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
