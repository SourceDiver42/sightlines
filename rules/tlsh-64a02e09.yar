rule Sightlines_tlsh_64a02e09_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-64a02e09"
        date = "2026-12-21"
        campaign = "tlsh-64a02e09"
        family = ""
        hash = "0d1e424b753629f73f9edc98cd9631b6f9af99d4f331442082f42edce4a47d3b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-64a02e09.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "PskKeyExchangeModeKeyUpdateRequestCertificateStatusTypeAES_128_GCMAES_256_GCMCHACHA20_POLY_1305EXPOR" ascii
        $s1 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s2 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s3 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s4 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s5 = "libunwind: unwind_phase1(ex_obj=%p): __unw_step() reached bottom => _URC_END_OF_STACK" ascii
        $s6 = "orruptexpected MultiThread schedulerTOKIO_UNSTABLE_SHARDED_BLOCKING_QUEUERecvError/root/.cargo/regis" ascii
        $s7 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s8 = "libunwind: unwind_phase1(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s9 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s10 = "libunwind: unwind_phase2_forced(ex_obj=%p): calling stop function with _UA_END_OF_STACK" ascii
        $s11 = "libunwind: unwind_phase2(ex_obj=%p): _URC_INSTALL_CONTEXT" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 5982176 and 12 of them
}
