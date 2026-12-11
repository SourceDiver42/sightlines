rule Sightlines_imphash_695110ab_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-695110ab"
        date = "2026-12-03"
        campaign = "imphash-695110ab"
        family = ""
        hash = "1224fca3511bf4e00b7845114f66e5c1f8554552c9af15a92022f1b417c190c0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-695110ab.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SbieDll_GetTokenElevationType" ascii
        $s1 = "SbieDll_TranslateNtToDosPath" ascii
        $s2 = "SbieApi_DisableForceProcess" ascii
        $s3 = "SbieDll_IsReservedFileName" ascii
        $s4 = "SbieApi_QueryProcessInfo" ascii
        $s5 = "SbieDll_FormatMessage0" ascii
        $s6 = "SbieDll_FormatMessage1" ascii
        $s7 = "SbieDll_GetSysFunction" ascii
        $s8 = "SbieApi_EnumProcessEx" ascii
        $s9 = "SbieApi_QueryConfBool" ascii
        $s10 = "SbieApi_QueryBoxPath" ascii
        $s11 = "SbieApi_IsBoxEnabled" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
