rule Sightlines_imphash_e6f54896_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-e6f54896"
        date = "2026-11-28"
        campaign = "imphash-e6f54896"
        family = "coinminer"
        hash = "07b6b73c7148ef65998f3273db005af31d6d0de0cf69a49a96fa8489ae8b8feb"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-e6f54896.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "VIA Padlock x86_64 module, CRYPTOGAMS by <appro@openssl.org>" ascii
        $s1 = "Key type: 1=AT_KEYEXCHANGE (default), 2=AT_SIGNATURE" ascii
        $s2 = "GCC: (Rev5, Built by MSYS2 project) 15.1.0" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s4 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s5 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s6 = "Set list options (1=summary,2=friendly name, 4=full printout, 8=PEM output, 16=XXX, 32=private key i" ascii
        $s7 = "SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps" wide
        $s8 = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%d" wide
        $s9 = "      --argon2-impl=IMPL        argon2 implementation: x86_64, SSE2, SSSE3, XOP, AVX2, AVX-512F" ascii
        $s10 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s11 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 14771200 and 12 of them
}
