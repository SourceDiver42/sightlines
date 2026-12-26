rule Sightlines_tlsh_633803c2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-633803c2"
        date = "2026-12-24"
        campaign = "tlsh-633803c2"
        family = ""
        hash = "992b15b6d3c0f3e8e215deef76e47d551e7e8faa21236fead965e8bec0eb00e9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-633803c2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".?AV<lambda_14>@?0??NotifyFlushDoneForProducer@TracingServiceImpl@tracing_service@perfetto@@QEAAXG_K" ascii
        $s1 = "PERFETTO_CHECK(ptr <= chunk.end() - SharedMemoryABI::kPacketHeaderSize)" ascii
        $s2 = ".?AV<lambda_28>@?0??FlushDataSource_AsyncBegin@TracingMuxerImpl@internal@perfetto@@AEAA_N_K00VFlushF" ascii
        $s3 = ".?AV<lambda_1>@?0??FlushPendingCommitDataRequests@SharedMemoryArbiterImpl@perfetto@@UEAAXV?$function" ascii
        $s4 = ".?AV<lambda_26>@?0??StopDataSource_AsyncBeginImpl@TracingMuxerImpl@internal@perfetto@@AEAAXAEBUFindD" ascii
        $s5 = ".?AV<lambda_32>@?0??QueryServiceState@TracingMuxerImpl@internal@perfetto@@QEAAX_KV?$function@$$A6AXU" ascii
        $s6 = ".?AV<lambda_3>@?0??TakePendingFlushCallbacksLocked@SharedMemoryArbiterImpl@perfetto@@AEAA?AV?$functi" ascii
        $s7 = ".?AV<lambda_17>@?0??PeriodicFlushTask@TracingServiceImpl@tracing_service@perfetto@@AEAAX_K_N@Z@" ascii
        $s8 = ".?AV<lambda_18>@?0??PeriodicFlushTask@TracingServiceImpl@tracing_service@perfetto@@AEAAX_K_N@Z@" ascii
        $s9 = ".?AV<lambda_1>@?0??PostDelayedTask@WeakRunner@base@perfetto@@QEBAXV?$function@$$A6AXXZ@__Cr@std@@I@Z" ascii
        $s10 = ".?AV<lambda_20>@?0??ReadBuffersIntoConsumer@TracingServiceImpl@tracing_service@perfetto@@QEAA_N_KPEA" ascii
        $s11 = "PERFETTO_CHECK(reinterpret_cast<uintptr_t>(paged_memory_.Get()) % internal::k4KiloBytes == 0)" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5175008 and 12 of them
}
