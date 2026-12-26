rule Sightlines_tlsh_86a7cca2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-86a7cca2"
        date = "2026-12-23"
        campaign = "tlsh-86a7cca2"
        family = ""
        hash = "10db525e999d32ef9146d7ff41f4122e9c3f18690c6723e177fd03fd30e40159"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-86a7cca2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Java_sun_management_ThreadImpl_findMonitorDeadlockedThreads0" ascii
        $s1 = "Java_sun_management_MemoryPoolImpl_setCollectionThreshold0" ascii
        $s2 = "Java_sun_management_VMManagementImpl_isThreadAllocatedMemoryEnabled" ascii
        $s3 = "Java_sun_management_ThreadImpl_setThreadAllocatedMemoryEnabled0" ascii
        $s4 = "Java_sun_management_MemoryPoolImpl_setUsageThreshold0" ascii
        $s5 = "Java_sun_management_ThreadImpl_findDeadlockedThreads0" ascii
        $s6 = "Java_sun_management_ThreadImpl_setThreadContentionMonitoringEnabled0" ascii
        $s7 = "Java_sun_management_ThreadImpl_getThreadAllocatedMemory0" ascii
        $s8 = "Java_sun_management_ThreadImpl_getThreadAllocatedMemory1" ascii
        $s9 = "Java_sun_management_MemoryPoolImpl_getCollectionUsage0" ascii
        $s10 = "Java_sun_management_VMManagementImpl_isThreadCpuTimeEnabled" ascii
        $s11 = "Java_sun_management_ThreadImpl_setThreadCpuTimeEnabled0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
