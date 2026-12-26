rule Sightlines_contacted_c33a29b9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-c33a29b9"
        date = "2026-12-24"
        campaign = "contacted-c33a29b9"
        family = ""
        hash = "156609e769c03903c568801ceacdc4b05413ae0d090d432ae5be8dde7fe0b584"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-c33a29b9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s1 = "!(options->flags & ~(UV_PROCESS_DETACHED | UV_PROCESS_SETGID | UV_PROCESS_SETUID | UV_PROCESS_WINDOW" ascii
        $s2 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s4 = "      --argon2-impl=IMPL        argon2 implementation: x86_64, SSE2, SSSE3, XOP, AVX2, AVX-512F" ascii
        $s5 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s6 = "[1;33mthis CPU doesn't support cat_l3, cache QoS is unavailable" ascii
        $s7 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
        $s8 = "N9__gnu_cxx18stdio_sync_filebufIwSt11char_traitsIwEEE" ascii
        $s9 = "Invalid location of '-' within '[...]' in POSIX regular expression" ascii
        $s10 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIcEE" ascii
        $s11 = "N9__gnu_cxx13stdio_filebufIwSt11char_traitsIwEEE" ascii
    condition:
        filesize < 7545952 and 12 of them
}
