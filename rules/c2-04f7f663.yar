rule Sightlines_c2_04f7f663_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-04f7f663"
        date = "2026-12-04"
        campaign = "c2-04f7f663"
        family = "mirai"
        hash = "0dafa5f4f87594f0770a0ee5ac584561665369777f530a47aadec8430db39376"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-04f7f663.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" ascii
        $s1 = "[killer/cpu] killed competing malware: %s ;; pid: %d" ascii
        $s2 = "[killer/mismatch] killed mismatched process: %s (exe: %s) ;; pid: %d" ascii
        $s3 = "[killer/stat] killed competing malware: %s ;; pid: %d" ascii
        $s4 = "systemctl enable %s.service >/dev/null 2>&1 || true" ascii
        $s5 = "[killer/maps-text] killed rival mapping: %s ;; pid: %d" ascii
        $s6 = "[killer/exe] killed competing malware: %s ;; pid: %d" ascii
        $s7 = "[killer/cmd] killed competing malware: %s ;; pid: %d" ascii
        $s8 = "[killer/stealth] killed hidden process: %s ;; pid: %d" ascii
        $s9 = "[killer/exe-sig] killed rival image: %s ;; pid: %d" ascii
        $s10 = "[killer/stat] killed process: %s ;; pid: %d" ascii
        $s11 = "[killer/maps] killed process: %s ;; pid: %d" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1917320 and 12 of them
}
