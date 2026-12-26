rule Sightlines_tlsh_0b8f3582_neshta
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0b8f3582"
        date = "2026-12-20"
        campaign = "tlsh-0b8f3582"
        family = "neshta"
        hash = "474fde5e91fd0a3ba58df703bdbee4963af3ebc9387939012b87c7e24b149527"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0b8f3582.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AV<lambda_4>@?0??RequestBlockCapacity@NodeLinkMemory@ipcz@@AEAAX_KV?$function@$$A6AX_N@Z@__Cr@std@" ascii
        $s1 = ".?AV<lambda_14>@?0??NotifyFlushDoneForProducer@TracingServiceImpl@tracing_service@perfetto@@QEAAXG_K" ascii
        $s2 = "PERFETTO_CHECK(ptr <= chunk.end() - SharedMemoryABI::kPacketHeaderSize)" ascii
        $s3 = ".?AV<lambda_28>@?0??FlushDataSource_AsyncBegin@TracingMuxerImpl@internal@perfetto@@AEAA_N_K00VFlushF" ascii
        $s4 = ".?AV<lambda_1>@?0??FlushPendingCommitDataRequests@SharedMemoryArbiterImpl@perfetto@@UEAAXV?$function" ascii
        $s5 = ".?AV<lambda_26>@?0??StopDataSource_AsyncBeginImpl@TracingMuxerImpl@internal@perfetto@@AEAAXAEBUFindD" ascii
        $s6 = ".?AV<lambda_0>@?0??WaitForParcelFragmentToResolve@NodeLink@ipcz@@AEAAXV?$StrongAlias@VSublinkIdTag@i" ascii
        $s7 = ".?AV<lambda_32>@?0??QueryServiceState@TracingMuxerImpl@internal@perfetto@@QEAAX_KV?$function@$$A6AXU" ascii
        $s8 = ".?AV<lambda_3>@?0??TakePendingFlushCallbacksLocked@SharedMemoryArbiterImpl@perfetto@@AEAA?AV?$functi" ascii
        $s9 = ".?AV<lambda_17>@?0??PeriodicFlushTask@TracingServiceImpl@tracing_service@perfetto@@AEAAX_K_N@Z@" ascii
        $s10 = ".?AV<lambda_18>@?0??PeriodicFlushTask@TracingServiceImpl@tracing_service@perfetto@@AEAAX_K_N@Z@" ascii
        $s11 = ".?AV<lambda_1>@?0??PostDelayedTask@WeakRunner@base@perfetto@@QEBAXV?$function@$$A6AXXZ@__Cr@std@@I@Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 10150624 and 12 of them
}
