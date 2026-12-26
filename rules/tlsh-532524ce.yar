rule Sightlines_tlsh_532524ce_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-532524ce"
        date = "2026-12-24"
        campaign = "tlsh-532524ce"
        family = ""
        hash = "0b5bf3992df946c79b7c0d4982bcd6d661fcd564d1be34ab3ee7f28ae3bdc860"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-532524ce.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s1 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s2 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s4 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
        $s5 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIcEE" ascii
        $s6 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIwEE" ascii
        $s7 = "*NSt13__facet_shims12_GLOBAL__N_113numpunct_shimIwEE" ascii
        $s8 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIcEE" ascii
        $s9 = "*NSt13__facet_shims12_GLOBAL__N_112collate_shimIwEE" ascii
        $s10 = "*NSt13__facet_shims12_GLOBAL__N_113numpunct_shimIcEE" ascii
        $s11 = "NSt7__cxx119money_putIwSt19ostreambuf_iteratorIwSt11char_traitsIwEEEE" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5848092 and 12 of them
}
