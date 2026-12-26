rule Sightlines_contacted_f1a52af6_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-f1a52af6"
        date = "2026-12-24"
        campaign = "contacted-f1a52af6"
        family = "mirai"
        hash = "67a614be4c75893b7c684c67d828fc7cc24e671b98b170820468bcbe9f0f951c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-f1a52af6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "cz2isg9l8u7b5xw0mr6jhfvpkteyo3nadq14" ascii
        $s1 = "uname -m; cat /proc/cpuinfo 2>/dev/null | head -5" ascii
        $s2 = "/etc/systemd/system/multi-user.target.wants" ascii
        $s3 = "/etc/systemd/system/%s-sora.service" ascii
        $s4 = "Description=Kernel worker helper" ascii
        $s5 = "crontab %s >/dev/null 2>&1" ascii
        $s6 = "@reboot %s >/dev/null 2>&1" ascii
        $s7 = "Accept-Encoding: identity" ascii
        $s8 = "telnet pwn %s:%d arch=%s" ascii
        $s9 = "killer: killed pid %d (%s)" ascii
        $s10 = "install copy failed: %s" ascii
        $s11 = "crontab -l 2>/dev/null" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
