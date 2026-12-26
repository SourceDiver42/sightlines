rule Sightlines_tlsh_07e70895_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-07e70895"
        date = "2026-12-21"
        campaign = "tlsh-07e70895"
        family = "coinminer"
        hash = "00e8976e75c69d9451260781f496aa0df161767870c137b32bec868cf9d1d4e9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-07e70895.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "libunwind: unwind_phase2_forced(ex_ojb=%p): personality returned %d, _URC_FATAL_PHASE2_ERROR" ascii
        $s1 = "libunwind: unwind_phase2_forced(ex_ojb=%p): personality returned _URC_INSTALL_CONTEXT" ascii
        $s2 = "DateTimeRejectedNoVerifyexpectedUSERNAMEPreambleUnixTimeTUNHELLOsalt_lenIpv4AddrNulError169.254.NoKe" ascii
        $s3 = "SEQUENCEos_errorfinishedTD_DEBUGOverflowNotFoundTimedOutENCSTARTHpkeAeadfd != -1FinishedTD_PROTOHOST" ascii
        $s4 = "Linker: LLD 22.1.6 (https://github.com/rust-lang/llvm-project.git dcc3606807c989700e0ac1cac18c31741b" ascii
        $s5 = "ithmX25519CertificateTypeNamedGroupECCurveTypeHpkeKemDHKEM_P256_HKDF_SHA256DHKEM_P384_HKDF_SHA384DHK" ascii
        $s6 = "libunwind: unwind_phase2_forced(ex_ojb=%p): personality returned _URC_END_OF_STACK" ascii
        $s7 = "libunwind: unwind_phase2(ex_ojb=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE2_ERROR" ascii
        $s8 = "libunwind: unwind_phase1(ex_ojb=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE1_ERROR" ascii
        $s9 = "libunwind: unwind_phase2_forced(ex_ojb=%p): personality returned _URC_CONTINUE_UNWIND" ascii
        $s10 = "libunwind: unwind_phase2_forced(ex_ojb=%p): calling stop function with _UA_END_OF_STACK" ascii
        $s11 = "libunwind: unwind_phase2(ex_ojb=%p): _URC_INSTALL_CONTEXT" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 2967944 and 7 of them
}
