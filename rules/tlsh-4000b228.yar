rule Sightlines_tlsh_4000b228_neshta
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4000b228"
        date = "2026-12-22"
        campaign = "tlsh-4000b228"
        family = "neshta"
        hash = "34b8662d38e7d3d6394fa6c965d943d2c82ea06ba9d7a0af4f8e0571fb5a9c48"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4000b228.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ScopedBlockingCallWithBaseSyncPrimitives" ascii
        $s1 = "ScopedMayLoadLibraryAtBackgroundPriority : Priority Increased" ascii
        $s2 = "v8/workers/heap/new_large_object_space/isolate_0x?" ascii
        $s3 = "v8/workers/zapped_for_debug/isolate_0x?" ascii
        $s4 = "v8/workers/heap/code_large_object_space/isolate_0x?" ascii
        $s5 = "v8/workers/heap/large_object_space/isolate_0x?" ascii
        $s6 = "v8/workers/heap/read_only_space/isolate_0x?" ascii
        $s7 = "history/usage_reports_buffer/leveldb_0x?" ascii
        $s8 = "disabled-by-default-viz.gpu_composite_time" ascii
        $s9 = "disabled-by-default-sequence_manager.verbose_snapshots" ascii
        $s10 = "disabled-by-default-memory-infra.v8.code_stats" ascii
        $s11 = "disabled-by-default-v8.runtime_stats_sampling" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2567248 and 6 of them
}
