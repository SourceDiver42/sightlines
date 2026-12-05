rule Sightlines_tlsh_2feaebe3_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2feaebe3"
        date = "2026-12-03"
        campaign = "tlsh-2feaebe3"
        family = ""
        hash = "0109a33953266aa1738aadbd62647674afa61688dcb0c2cc94ec7a5364514512"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2feaebe3.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " \"$&(*,.02468:<>@BDFHJLNPRTVXZ\\^`bdfhjlnprtvxz|~" ascii
        $s1 = "0365<?:9(+.-$'\"!`cfelojix{~}twrqPSVU\\_ZYHKNMDGBA" ascii
        $s2 = "Copyright (c) by P.J. Plauger, licensed by Dinkumware, Ltd. ALL RIGHTS RESERVED." ascii
        $s3 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_proxy_cmd@Client@@QEAAXAEBV?$basic" ascii
        $s4 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??collect_keylog@Client@@QEAAXXZ@@std@@U?$defa" ascii
        $s5 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??MyThreadFunction@@YAHXZ@@std@@U?$default_del" ascii
        $s6 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_2>@?0??MyThreadFunction@@YAHXZ@@std@@U?$default_del" ascii
        $s7 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_ablyProxy_cmd@Client@@QEAAXAEBV?$b" ascii
        $s8 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??collect_keylog@Client@ably@@QEAAXXZ@@std@@U?" ascii
        $s9 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_proxy_cmd@Client@ably@@QEAAXAEBV?$" ascii
        $s10 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??determine_ablyProxy_cmd@Client@ably@@QEAAXAE" ascii
        $s11 = ".?AV?$_LaunchPad@V?$unique_ptr@V?$tuple@V<lambda_1>@?0??run_command@Client@@QEAAXV?$basic_string_vie" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2730068 and 12 of them
}
