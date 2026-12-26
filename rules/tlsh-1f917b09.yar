rule Sightlines_tlsh_1f917b09_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1f917b09"
        date = "2026-12-05"
        campaign = "tlsh-1f917b09"
        family = ""
        hash = "082f7b8e234068f6305c07296dc8f4a67b7855747720b71d3d5f014b0e5cd42a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1f917b09.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "x86_Thread_features_locked:" ascii
        $s1 = "nonvoluntary_ctxt_switches:" ascii
        $s2 = "SpeculationIndirectBranch:" ascii
        $s3 = "Speculation_Store_Bypass:" ascii
        $s4 = "x86_Thread_features:" ascii
        $s5 = "Cpus_allowed_list:" ascii
        $s6 = "Mems_allowed_list:" ascii
        $s7 = "conditional enabled" ascii
        $s8 = "Seccomp_filters:" ascii
        $s9 = "thread vulnerable" ascii
        $s10 = "7fefc1fe28014a03" ascii
        $s11 = "Cpus_allowed:" ascii
    condition:
        filesize < 1048576 and 12 of them
}
