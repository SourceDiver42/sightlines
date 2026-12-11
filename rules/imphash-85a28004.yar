rule Sightlines_imphash_85a28004_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-85a28004"
        date = "2026-12-10"
        campaign = "imphash-85a28004"
        family = ""
        hash = "1e8c5ae136f3889ae1bf7fa85317a954fd1b17e9a0be389fcb18c3ae5f0beeb4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-85a28004.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "');$src=[Text.Encoding]::Unicode.GetString($b);Add-Type -TypeDefinition $src -Language CSharp;[DynEv" ascii
        $s1 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb0EEE" ascii
        $s2 = "'Continue';[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encod" ascii
        $s3 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb0EEE" ascii
        $s4 = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand" ascii
        $s5 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIwLb1EEE" ascii
        $s6 = "*NSt13__facet_shims12_GLOBAL__N_115moneypunct_shimIcLb1EEE" ascii
        $s7 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIwEE" ascii
        $s8 = "N9__gnu_cxx18stdio_sync_filebufIwSt11char_traitsIwEEE" ascii
        $s9 = "*NSt13__facet_shims12_GLOBAL__N_114money_put_shimIcEE" ascii
        $s10 = "N9__gnu_cxx13stdio_filebufIwSt11char_traitsIwEEE" ascii
        $s11 = "*NSt13__facet_shims12_GLOBAL__N_114money_get_shimIwEE" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2186240 and 12 of them
}
