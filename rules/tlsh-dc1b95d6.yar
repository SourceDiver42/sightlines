rule Sightlines_tlsh_dc1b95d6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-dc1b95d6"
        date = "2026-12-09"
        campaign = "tlsh-dc1b95d6"
        family = ""
        hash = "5ad723d52f20ddc24af5c2936382946dbba0c8fafab22de2f6c5fa58505a65f7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-dc1b95d6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "64usizef32f64!..._R__R_ZNZN_$SPBPRFLTGTLPRP@{size limit reached}`fmt::Error` from `SizeLimitedFmtAda" ascii
        $s1 = "libunwind: unwind_phase2(ex_ojb=%p): __unw_get_proc_info failed => _URC_FATAL_PHASE2_ERROR" ascii
        $s2 = "libunwind: unwind_phase2(ex_ojb=%p): _URC_INSTALL_CONTEXT" ascii
        $s3 = "libunwind: unwind_phase2(ex_ojb=%p): _URC_CONTINUE_UNWIND" ascii
        $s4 = "libunwind: _Unwind_VRS_Set(context=%p, regclass=%d, reg=%d, rep=%d, value=0x%llX)" ascii
        $s5 = "mpossible without a `fmt::Formatter`> , unsafe C\" fn()- + {: punycode{}.llvm.{recursion limit reache" ascii
        $s6 = "d: (source_pos + 2) & out_buf_size_mask < out_slice.len()TryFromSliceError?`fmt::Error`s should be i" ascii
        $s7 = "ailed: key as usize != KEY_SENTVAL, aborting" ascii
        $s8 = "libunwind: _Unwind_VRS_Get(context=%p, regclass=%d, reg=%d, rep=%d, value=0x%llX, result = %d)" ascii
        $s9 = "UST_BACKTRACE=1` environment variable to display a backtrace" ascii
        $s10 = "/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/miniz_oxide-0.9.1/src/inflate/output_buff" ascii
        $s11 = "libunwind: _Unwind_GetLanguageSpecificData(context=%p) => 0x%llx" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
