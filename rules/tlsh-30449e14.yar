rule Sightlines_tlsh_30449e14_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-30449e14"
        date = "2026-11-18"
        campaign = "tlsh-30449e14"
        family = ""
        hash = "124e35afd6aa319f7747756873a1340e5d045717ebb9445758bc53b68f92a2d1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-30449e14.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s1 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s2 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s4 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
        $s5 = "N9__gnu_cxx18stdio_sync_filebufIwSt11char_traitsIwEEE" ascii
        $s6 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIcEE" ascii
        $s7 = "N9__gnu_cxx13stdio_filebufIwSt11char_traitsIwEEE" ascii
        $s8 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIwEE" ascii
        $s9 = "basic_filebuf::underflow codecvt::max_length() is not valid" ascii
        $s10 = "[0;31mZMQ handshake failed: invalid greeting format 2" ascii
        $s11 = "*NSt13__facet_shims12_GLOBAL__N_113numpunct_shimIwEE" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 6513768 and 12 of them
}
