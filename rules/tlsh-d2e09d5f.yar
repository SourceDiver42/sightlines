rule Sightlines_tlsh_d2e09d5f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d2e09d5f"
        date = "2026-12-06"
        campaign = "tlsh-d2e09d5f"
        family = ""
        hash = "050084563e794755872cfe70b99a7654292674fbcf4a6dd11fdc7f2547af233c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d2e09d5f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "?_LogWorkItemCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" ascii
        $s1 = "?_Makeushloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z" ascii
        $s2 = "?_LogTaskExecutionCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" ascii
        $s3 = "?_IsNonBlockingThread@_Task_impl_base@details@Concurrency@@SA_NXZ" ascii
        $s4 = "?_LogScheduleTask@_TaskEventLogger@details@Concurrency@@QEAAX_N@Z" ascii
        $s5 = "?_LogWorkItemStarted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" ascii
        $s6 = "?_LogTaskCompleted@_TaskEventLogger@details@Concurrency@@QEAAXXZ" ascii
        $s7 = "?_CallInContext@_ContextCallback@details@Concurrency@@QEBAXV?$function@$$A6AXXZ@std@@_N@Z" ascii
        $s8 = "?_Makewloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z" ascii
        $s9 = "?_Makexloc@_Locimp@locale@std@@CAXAEBV_Locinfo@3@HPEAV123@PEBV23@@Z" ascii
        $s10 = "?register_callback@ios_base@std@@QEAAXP6AXW4event@12@AEAV12@H@ZH@Z" ascii
        $s11 = "AEAV?$istreambuf_iterator@_WU?$char_traits@_W@std@@@3@1HAEBVlocale@3@@Z@4QBDB" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1287024 and 12 of them
}
