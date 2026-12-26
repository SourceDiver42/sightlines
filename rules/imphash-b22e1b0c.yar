rule Sightlines_imphash_b22e1b0c_medusalocker
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-b22e1b0c"
        date = "2026-12-09"
        campaign = "imphash-b22e1b0c"
        family = "medusalocker"
        hash = "02a2fc1d67f41108f989ab668d02ca463462498f4d03fdb4156ecaeb36501a16"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-b22e1b0c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Yf4s9he52ZqhDLuOhNMUBNic1QOSBSLUzHd4HEtQmbQ87Tw5vPFNshUwPr86CPLxO/FnY6apjjOo+JdtWS3ZV0fgskKO0IqFnHBw" ascii
        $s1 = "IKPj9ysQIHdzqQa4p75+zjLGp0DvRRwFJqJccbj536n8my3k7sleC+IMD+FmOiq4xH0emCXJAzo2JzE4PO/e5WxHxfGce0fScZqF" ascii
        $s2 = "BgIAAACkAABSU0ExAAgAAAEAAQBxwNxFPoqSQyQVaq3KAqMlSW+DT+xxbyILBJmgSE1zYB0TGhmZPDXK4SHLIpEGH4iUw/8wh1RI" ascii
        $s3 = "68EVgNvb0UOTaO1hAmQxBtPrFVsNnmhArHk1Bnpz5FE+VHhv2XM5lknrYMm0M+4XfQfX" ascii
        $s4 = ".?AU?$_InitialTaskHandle@XV<lambda_e74fb4afc0fba7e17b39795b7fda5e92>@@U_TypeSelectorNoAsync@details@" ascii
        $s5 = ".?AU?$_PPLTaskHandle@EU?$_InitialTaskHandle@XV<lambda_e74fb4afc0fba7e17b39795b7fda5e92>@@U_TypeSelec" ascii
        $s6 = "Copyright (c) by P.J. Plauger, licensed by Dinkumware, Ltd. ALL RIGHTS RESERVED." ascii
        $s7 = "      <span style=\"width:1000px; color: #ffffff; font-size: 10px;\">{{IDENTIFIER}}</span> <br>" ascii
        $s8 = "QLADHLP,QBIDPService,Intuit.QuickBooks.FCS,QBCFMonitorService,sqlwriter,msmdsrv,tomcat6,zhudongfangy" ascii
        $s9 = ".?AV?$_Func_impl_no_alloc@V<lambda_5e5ab22ea98f4361dbf159481d01f54d>@@X$$V@std@@" ascii
        $s10 = ".?AV?$_CancellationTokenCallback@V<lambda_3b8ab8d2629adf61a42ee3fe177a046b>@@@details@Concurrency@@" ascii
        $s11 = ".?AV?$_Func_impl_no_alloc@V?$_Binder@U_Unforced@std@@P8MLCryptor@@AE_N$$QBV?$basic_string@_WU?$char_" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1399808 and 12 of them
}
