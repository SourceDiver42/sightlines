rule Sightlines_tlsh_0ced381d_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0ced381d"
        date = "2026-12-22"
        campaign = "tlsh-0ced381d"
        family = "mirai"
        hash = "19618a8d268c7996ad9aacfc935c885d659ed07f350ff73aa580215934697bb3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0ced381d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (GNU) 3.3.2 20031005 (Debian prerelease)" ascii
        $s1 = "POST /ultron/speed.php HTTP/1.1" ascii
        $s2 = "crypto_handshake_bot_finish" ascii
        $s3 = "Host: speed.hackforums.net" ascii
        $s4 = "crypto_handshake_parse_reply" ascii
        $s5 = "_pthread_cleanup_pop_restore" ascii
        $s6 = "cnc_build_redirect_payload" ascii
        $s7 = "_pthread_cleanup_push_defer" ascii
        $s8 = "crypto_handshake_bot_start" ascii
        $s9 = "__pthread_initialize_minimal" ascii
        $s10 = "cnc_parse_redirect_payload" ascii
        $s11 = "killer_watchdog_takeover" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
