rule Sightlines_contacted_716aa525_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-716aa525"
        date = "2026-11-29"
        campaign = "contacted-716aa525"
        family = ""
        hash = "1140a6bc9f9f3c0ae88e6760ce39716397dd3d9e5d94bb81e04c0fcb64416f52"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-716aa525.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "INSERT INTO %s.sqlite_schema SELECT*FROM \"%w\".sqlite_schema WHERE type IN('view','trigger') OR(type=" ascii
        $s1 = "SELECT'INSERT INTO %s.'||quote(name)||' SELECT*FROM\"%w\".'||quote(name)FROM %s.sqlite_schema WHERE ty" ascii
        $s2 = ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?2??pack_pkg_to_buffer@@YA_NAEBV?$basic_string@DU?$char_traits" ascii
        $s3 = ".?AV<lambda_1>@?2??pack_pkg_to_buffer@@YA_NAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@" ascii
        $s4 = ".?AV?$_Func_impl_no_alloc@V<lambda_14>@?BB@??extract_browser_extensions@@YA?AV?$vector@UFileData@@V?" ascii
        $s5 = ".?AV?$_Func_impl_no_alloc@V<lambda_2>@?1??find_exodus_app_directories@@YA?AV?$vector@V?$basic_string" ascii
        $s6 = ".?AV<lambda_2>@?1??find_exodus_app_directories@@YA?AV?$vector@V?$basic_string@DU?$char_traits@D@std@" ascii
        $s7 = ".?AV<lambda_4>@?7???R<lambda_1>@?5??scan_discord_installation@@YAXAEBV?$basic_string@DU?$char_traits" ascii
        $s8 = ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?5??scan_discord_installation@@YAXAEBV?$basic_string@DU?$char_" ascii
        $s9 = ".?AV?$_Func_impl_no_alloc@V<lambda_4>@?7???R<lambda_1>@?5??scan_discord_installation@@YAXAEBV?$basic" ascii
        $s10 = ".?AV?$_Func_impl_no_alloc@P6A_NAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z_N" ascii
        $s11 = ".?AV<lambda_14>@?BB@??extract_browser_extensions@@YA?AV?$vector@UFileData@@V?$allocator@UFileData@@@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 32426188 and 5 of them
}
