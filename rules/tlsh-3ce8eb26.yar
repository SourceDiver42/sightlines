rule Sightlines_tlsh_3ce8eb26_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3ce8eb26"
        date = "2026-12-21"
        campaign = "tlsh-3ce8eb26"
        family = "mirai"
        hash = "61f8477e51b92bb41cd8d012686c3503c5d0a6df91a1c838d10e252e8289d945"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3ce8eb26.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "%s():%i: Trying to dlopen '%s', RTLD_GLOBAL:%d RTLD_NOW:%d" ascii
        $s1 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s2 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8" ascii
        $s3 = "systemctl disable systemd-network-helper.service >/dev/null 2>&1" ascii
        $s4 = "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8" ascii
        $s5 = "systemctl is-enabled systemd-network-helper.service >/dev/null 2>&1" ascii
        $s6 = "systemctl enable systemd-network-helper.service >/dev/null 2>&1" ascii
        $s7 = "nvram set rc_startup=\"%s\" >/dev/null 2>&1 && nvram commit >/dev/null 2>&1" ascii
        $s8 = "%s: '%s' is not an ELF executable for ARCompact" ascii
        $s9 = "nvram set rc_startup=\"\" >/dev/null 2>&1 && nvram commit >/dev/null 2>&1" ascii
        $s10 = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s11 = "Content-Disposition: form-data; name=\"file\"; filename=\"%s.txt\"" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
