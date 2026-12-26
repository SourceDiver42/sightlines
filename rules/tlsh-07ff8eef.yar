rule Sightlines_tlsh_07ff8eef_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-07ff8eef"
        date = "2026-12-03"
        campaign = "tlsh-07ff8eef"
        family = "mirai"
        hash = "1e5f6eabef7025a23e46215b357fcd21cb0020f7853d2dfe85da867f68861f8a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-07ff8eef.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s1 = "{\"operation\":\"set_wifi_client\",\"macaddr\":\"%s\"}" ascii
        $s2 = "/etc/systemd/system/multi-user.target.wants" ascii
        $s3 = "/proc/driver/nvidia/gpus/%s/information" ascii
        $s4 = "Accept-Language: en-US,en;q=0.9" ascii
        $s5 = "/proc/sys/kernel/random/boot_id" ascii
        $s6 = "Content-Type: application/json" ascii
        $s7 = "POST /cgi-bin/webapi HTTP/1.1" ascii
        $s8 = "/sys/class/drm/%s/device/uevent" ascii
        $s9 = "/sys/class/drm/%s/device/vendor" ascii
        $s10 = "!%)-159=AEIMQUY]aeimquy}" wide
        $s11 = "/sys/class/drm/%s/device/device" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1090056 and 12 of them
}
