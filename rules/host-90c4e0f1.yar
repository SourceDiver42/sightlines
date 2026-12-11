rule Sightlines_host_90c4e0f1_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-90c4e0f1"
        date = "2026-12-10"
        campaign = "host-90c4e0f1"
        family = "mirai"
        hash = "023df0f95c94e5d71640ab15f9f30da91e19205ed31f573fcafbbc93070fc4c5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-90c4e0f1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "crontab -l 2>/dev/null | grep -v 'meerkat\\|mirai\\|kaiten\\|gafgyt' | crontab - 2>/dev/null" ascii
        $s1 = "update-rc.d rupy defaults 2>/dev/null || chkconfig --add rupy 2>/dev/null" ascii
        $s2 = "chattr +i /tmp/.system-lock/.locked 2>/dev/null" ascii
        $s3 = "grep -q sysupd /etc/rc.local 2>/dev/null || echo '/usr/local/bin/.sysupd &' >> /etc/rc.local 2>/dev/" ascii
        $s4 = "[KILLER] Botnet killer started. Protecting your bot..." ascii
        $s5 = "cp %s /usr/bin/.systemd-update 2>/dev/null; cp %s /lib/.udev 2>/dev/null; cp %s /boot/.init 2>/dev/n" ascii
        $s6 = "chmod +x /usr/local/bin/.sysupd 2>/dev/null" ascii
        $s7 = "pgrep -f sysupd >/dev/null || /usr/local/bin/.sysupd &" ascii
        $s8 = "[PERSIST] Installing persistence for %s" ascii
        $s9 = "cat > /etc/systemd/system/rupy.service << 'EOF'" ascii
        $s10 = "dev/null 2>&1 &' /etc/rc.local 2>/dev/null; fi" ascii
        $s11 = "systemctl enable rupy.service 2>/dev/null" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
