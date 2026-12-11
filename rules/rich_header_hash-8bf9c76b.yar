rule Sightlines_rich_header_hash_8bf9c76b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-8bf9c76b"
        date = "2026-12-09"
        campaign = "rich_header_hash-8bf9c76b"
        family = ""
        hash = "09fd97384848722492e0cb5e8ab5689169c1f9ed24e138257d13d3a14e75cc2e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-8bf9c76b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "URL=www.palharesinformatica.com.br" ascii
        $s1 = "Versao.ini34501202044034" ascii
        $s2 = "Name=Palhares Inform" ascii
        $s3 = "d*wc-tu@vwppppppppp" ascii
        $s4 = "Intro=Atualiza" ascii
        $s5 = "PrintPedido.exe" ascii
        $s6 = "Xf7xEKtzu\\NL" ascii
        $s7 = "AdmVendas.exe" ascii
        $s8 = "DefaultPath=" ascii
        $s9 = "'lQgaCpK!-" ascii
        $s10 = ")oqW 7]O0n" ascii
        $s11 = "4<F@!duv2>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 11980764 and 7 of them
}
