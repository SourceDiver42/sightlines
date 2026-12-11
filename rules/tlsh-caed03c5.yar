rule Sightlines_tlsh_caed03c5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-caed03c5"
        date = "2026-12-10"
        campaign = "tlsh-caed03c5"
        family = ""
        hash = "0d44042288c2865dd6618a7117d6993d19c18d314a6eb297db0a3644af05a4a5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-caed03c5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "        var url = 'http://127.0.0.1:6968/__callback/refresh_token?masked=' + encodeURIComponent(jwt)" ascii
        $s1 = ".?AV?$_Func_impl_no_alloc@P6A_NAEBUTargetInfo@CDP@@@Z_NAEBU12@@std@@" ascii
        $s2 = ".?AV?$_Func_impl_no_alloc@V<lambda_2>@?1??connect_browser@Client@CDP@@AEAA_NAEBV?$basic_string@DU?$c" ascii
        $s3 = ".?AV?$_Func_impl_no_alloc@V<lambda_3>@?1??connect_browser@Client@CDP@@AEAA_NAEBV?$basic_string@DU?$c" ascii
        $s4 = ".?AV?$_Func_impl_no_alloc@V<lambda_4>@?1??connect_browser@Client@CDP@@AEAA_NAEBV?$basic_string@DU?$c" ascii
        $s5 = ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1??dispatch@ControlClient@Remote@@AEAAXAEBV?$basic_string@DU?" ascii
        $s6 = ".?AV<lambda_1>@?1???R0?1??fetch_all_cookies@Handlers@@YAXV?$shared_ptr@VSession@CDP@@@std@@@Z@QEBA@A" ascii
        $s7 = ".?AV?$_Func_impl_no_alloc@V<lambda_4>@?1??register_handlers@Server@@YAXAEAVCallbackServer@3@@Z@V?$ba" ascii
        $s8 = ".?AV?$_Func_impl_no_alloc@V<lambda_5>@?1??register_handlers@Server@@YAXAEAVCallbackServer@3@@Z@V?$ba" ascii
        $s9 = ".?AV?$_Func_impl_no_alloc@V<lambda_6>@?1??register_handlers@Server@@YAXAEAVCallbackServer@3@@Z@V?$ba" ascii
        $s10 = ".?AV?$_Func_impl_no_alloc@V<lambda_8>@?1??register_handlers@Server@@YAXAEAVCallbackServer@3@@Z@V?$ba" ascii
        $s11 = ".?AV?$_Func_impl_no_alloc@V<lambda_2>@?1??register_handlers@Server@@YAXAEAVCallbackServer@3@@Z@V?$ba" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6307840 and 12 of them
}
