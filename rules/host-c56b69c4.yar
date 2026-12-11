rule Sightlines_host_c56b69c4_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-c56b69c4"
        date = "2026-12-08"
        campaign = "host-c56b69c4"
        family = ""
        hash = "40a93b343340564b7480acf1b5b9695539d2591bd7a6c7878f7bc244ec8b9e03"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-c56b69c4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SHA384_ASN1ECDSA_P384_SHA384_FIXEDassertion failed: key.len() <= digest_alg.block_len() / 2" ascii
        $s1 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s2 = "{invalid syntax}RSA_PKCS1_SHA384valid principals.debug_types.dwohostkeys-00@open////////" ascii
        $s3 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s4 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s5 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s6 = ".gnu_debugaltlin114.29.238.96:80RESOLVER_WORKERSUnsupportedEmpty" ascii
        $s7 = "Linker: LLD 23.1.5 (/checkout/src/llvm-project/llvm 0a5579eb649d3634a9c30ac873300cc2944fa070)" ascii
        $s8 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s9 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s10 = "libunwind: unwind_phase2_forced(ex_obj=%p): calling stop function with _UA_END_OF_STACK" ascii
        $s11 = "libunwind: unwind_phase2(ex_obj=%p): _URC_INSTALL_CONTEXT" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 13589424 and 12 of them
}
