rule Sightlines_tlsh_c28d1286_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c28d1286"
        date = "2026-12-20"
        campaign = "tlsh-c28d1286"
        family = ""
        hash = "11e69deea97774586dbbbbf01e74538f80d235c84b0690501faea54699f654ce"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c28d1286.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "SHA384_ASN1ECDSA_P384_SHA384_FIXEDassertion failed: key.len() <= digest_alg.block_len() / 2" ascii
        $s1 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s2 = "{invalid syntax}RSA_PKCS1_SHA384valid principals.debug_types.dwohostkeys-00@open////////" ascii
        $s3 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s4 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2() reached bottom => _URC_END_OF_STACK" ascii
        $s5 = "libunwind: unwind_phase2(ex_obj=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s6 = "Linker: LLD 23.1.5 (/checkout/src/llvm-project/llvm 0a5579eb649d3634a9c30ac873300cc2944fa070)" ascii
        $s7 = "libunwind: unwind_phase2(ex_obj=%p): __unw_step_stage2 failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s8 = "libunwind: unwind_phase2_forced(ex_obj=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s9 = "libunwind: unwind_phase2_forced(ex_obj=%p): calling stop function with _UA_END_OF_STACK" ascii
        $s10 = "libunwind: unwind_phase2(ex_obj=%p): _URC_INSTALL_CONTEXT" ascii
        $s11 = "libunwind: unwind_phase2_forced(ex_obj=%p): __unw_get_proc_info failed => _URC_END_OF_STACK" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 13617712 and 10 of them
}
