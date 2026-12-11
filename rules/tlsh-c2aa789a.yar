rule Sightlines_tlsh_c2aa789a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c2aa789a"
        date = "2026-12-03"
        campaign = "tlsh-c2aa789a"
        family = ""
        hash = "20cea267e5b79404fe26f484020850a23ce6aa31f24cd8cc0000d4520bc3d39d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c2aa789a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " \"$&(*,.02468:<>@BDFHJLNPRTVXZ\\^`bdfhjlnprtvxz|~" ascii
        $s1 = "0365<?:9(+.-$'\"!`cfelojix{~}twrqPSVU\\_ZYHKNMDGBA" ascii
        $s2 = "Copyright (c) by P.J. Plauger, licensed by Dinkumware, Ltd. ALL RIGHTS RESERVED." ascii
        $s3 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_proxy_cmd@Client@@QEAAXAEBV?$basic" ascii
        $s4 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??MyThreadFunction@@YAHXZ@@std@@U?$default_del" ascii
        $s5 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_ablyProxy_cmd@Client@@QEAAXAEBV?$b" ascii
        $s6 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_keylogger_cmd@Client@@QEAAXAEBV?$b" ascii
        $s7 = "te@V?$tuple@V<lambda_1>@?0??determine_ablyProxy_cmd@Client@@QEAAXAEBV?$basic_string@DU?$char_traits@" ascii
        $s8 = "_delete@V?$tuple@V<lambda_1>@?0??determine_ablyProxy_cmd@Client@ably@@QEAAXAEBV?$basic_string@DU?$ch" ascii
        $s9 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_0>@?0??MyThreadFunction@@YAHXZ@@std@@U?$default_del" ascii
        $s10 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_proxy_cmd@Client@ably@@QEAAXAEBV?$" ascii
        $s11 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_keylogger_cmd@Client@ably@@QEAAXAE" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4105216 and 12 of them
}
