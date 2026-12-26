rule Sightlines_tlsh_aa75cd39_wannacry
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-aa75cd39"
        date = "2026-12-25"
        campaign = "tlsh-aa75cd39"
        family = "wannacry"
        hash = "2bb3674dcc86423492f5d15e8f86c367cf4754b04360865475221a54f4c68443"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-aa75cd39.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "msg/m_chinese (simplified).wnryR9" ascii
        $s1 = "msg/m_chinese (traditional).wnry" ascii
        $s2 = "lMzD/5HeW^M}#}" ascii
        $s3 = "bX#aAZ0/O3R`+" ascii
        $s4 = "C57Q<=rN'*RV" ascii
        $s5 = "lD.yn)U_7<9C" ascii
        $s6 = "*d19_Zxp(Js" ascii
        $s7 = "CUip0,Yes8v" ascii
        $s8 = "EGBkV6\"rnL9" ascii
        $s9 = "]p,-WTj6Bg(" ascii
        $s10 = "fg|tLRKVj`Q" ascii
        $s11 = ")FD~p5PgPl{" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4123876 and 12 of them
}
