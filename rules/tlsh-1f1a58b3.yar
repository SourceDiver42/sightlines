rule Sightlines_tlsh_1f1a58b3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1f1a58b3"
        date = "2026-12-11"
        campaign = "tlsh-1f1a58b3"
        family = ""
        hash = "35f9f66bceb193d28f6bc5de3e961b1174c8983fc5b4b7005b1dc8d33656af56"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1f1a58b3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "'&%$#\"! /.-,+*)(76543210?>=<;:98GFEDCBA@ONMLKJIHWVUTSRQP_^]\\[ZYXgfedcba`onmlkjihwvutsrqp" ascii
        $s1 = "~}|{zyxCBA@GFEDKJIHONMLSRQPWVUT[ZYX_^]\\cba`gfedkjihonmlsrqpwvut{zyx" ascii
        $s2 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s4 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s5 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s6 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
        $s7 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIcEE" ascii
        $s8 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIwEE" ascii
        $s9 = "basic_filebuf::underflow codecvt::max_length() is not valid" ascii
        $s10 = "*NSt13__facet_shims12_GLOBAL__N_113numpunct_shimIwEE" ascii
        $s11 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIcEE" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 12970952 and 12 of them
}
