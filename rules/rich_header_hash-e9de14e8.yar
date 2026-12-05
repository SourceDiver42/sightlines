rule Sightlines_rich_header_hash_e9de14e8_meterpreter
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-e9de14e8"
        date = "2026-12-04"
        campaign = "rich_header_hash-e9de14e8"
        family = "meterpreter"
        hash = "0f0080947f110697d97f168b3d13e74f523f2caac801edd9dbc46ac8742c7ad1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-e9de14e8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AV?$_Func_impl_no_alloc@V<lambda_7>@?1???R1?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basic_string@DU" ascii
        $s1 = ".?AV?$_Func_impl_no_alloc@V<lambda_8>@?OE@??RunClient@@YAHXZ@_NAEBV?$basic_string@DU?$char_traits@D@" ascii
        $s2 = ".?AV?$_Func_impl_no_alloc@V<lambda_9>@?OH@??RunClient@@YAHXZ@_NAEBV?$basic_string@DU?$char_traits@D@" ascii
        $s3 = ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1??ZipStoreDir@@YAX_KAEBV?$vector@V?$basic_string@DU?$char_tr" ascii
        $s4 = ".?AV?$_Func_impl_no_alloc@V<lambda_6>@?FE@??RunClient@@YAHXZ@XAEBV?$basic_string@_WU?$char_traits@_W" ascii
        $s5 = ".?AV?$_Func_impl_no_alloc@V<lambda_20>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s6 = ".?AV?$_Func_impl_no_alloc@V<lambda_23>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s7 = ".?AV?$_Func_impl_no_alloc@V<lambda_24>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s8 = ".?AV?$_Func_impl_no_alloc@V<lambda_25>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s9 = ".?AV?$_Func_impl_no_alloc@V<lambda_26>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s10 = ".?AV?$_Func_impl_no_alloc@V<lambda_28>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
        $s11 = ".?AV?$_Func_impl_no_alloc@V<lambda_29>@?1???R<lambda_7>@?FE@??RunClient@@YAHXZ@QEBA@_K@Z@XAEBV?$basi" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2053120 and 12 of them
}
