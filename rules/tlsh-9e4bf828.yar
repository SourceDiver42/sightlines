rule Sightlines_tlsh_9e4bf828_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9e4bf828"
        date = "2026-12-22"
        campaign = "tlsh-9e4bf828"
        family = "mirai"
        hash = "02833f4a8efe44897037fa41443f663474c7eb4cc77a3db19d31fe31403b8739"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9e4bf828.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/etc/systemd/system/multi-user.target.wants" ascii
        $s1 = "/var/spool/cron/crontabs/root" ascii
        $s2 = "__vdso_clock_gettime64" ascii
        $s3 = "After=network.target" ascii
        $s4 = "/run/systemd/system" ascii
        $s5 = ".note.gnu.property" ascii
        $s6 = "/etc/crontabs/root" ascii
        $s7 = "Restart=always" ascii
        $s8 = "ExecStart=%s" ascii
        $s9 = ".eh_frame_hdr" ascii
        $s10 = "/etc/cron.d" ascii
        $s11 = "/etc/init.d" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
