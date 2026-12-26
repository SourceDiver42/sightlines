rule Sightlines_tlsh_321f9292_meterpreter
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-321f9292"
        date = "2026-12-06"
        campaign = "tlsh-321f9292"
        family = "meterpreter"
        hash = "0f0080947f110697d97f168b3d13e74f523f2caac801edd9dbc46ac8742c7ad1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-321f9292.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1??ZipStoreDir@@YAX_KAEBV?$vector@V?$basic_string@DU?$char_tr" ascii
        $s1 = ".?AV<lambda_1>@?1??ZipStoreDir@@YAX_KAEBV?$vector@V?$basic_string@DU?$char_traits@D@std@@V?$allocato" ascii
        $s2 = "Global\\WSClient_A68FE4A0-6B7E-4F3E-969A-5C7CC7D801B2_" ascii
        $s3 = "SelfInject: cached DLL MD5 mismatch (local=%s expected=%s), re-downloading" ascii
        $s4 = "Heartbeat config: ping_base=%llu ms, jitter=0~%llu ms, pong_timeout=%llu ms, tcp_keepalive=20s/3sx3" ascii
        $s5 = ".?AV?$_Func_base@XAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@AEBVjson@nlohmann" ascii
        $s6 = "writeHklmRunKeyPersistence: RegSetValueEx failed, rc=%ld" ascii
        $s7 = "V?$allocator@D@2@@std@@AEBV34@00AEBV?$function@$$A6AXAEBV?$basic_string@DU?$char_traits@D@std@@V?$al" ascii
        $s8 = ".?AV?$_Func_base@XAEBV?$basic_string@_WU?$char_traits@_W@std@@V?$allocator@_W@2@@std@@AEAVjson@nlohm" ascii
        $s9 = "SelfInject: payload is encrypted (PLG1), decrypting..." ascii
        $s10 = "AEBV23@00AEBV?$function@$$A6AXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z@3@" ascii
        $s11 = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2077696 and 12 of them
}
