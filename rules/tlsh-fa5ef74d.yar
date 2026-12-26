rule Sightlines_tlsh_fa5ef74d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-fa5ef74d"
        date = "2026-12-21"
        campaign = "tlsh-fa5ef74d"
        family = ""
        hash = "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-fa5ef74d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".rdata$.refptr._MINGW_INSTALL_DEBUG_MATHERR" ascii
        $s1 = "/usr/x86_64-w64-mingw32/include/psdk_inc" ascii
        $s2 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s3 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s4 = ".rdata$.refptr.__mingw_initltssuo_force" ascii
        $s5 = ".rdata$.refptr.__mingw_oldexcpt_handler" ascii
        $s6 = ".rdata$.refptr.__mingw_initltsdrot_force" ascii
        $s7 = ".rdata$.refptr.__mingw_initltsdyn_force" ascii
        $s8 = "JOB_OBJECT_NET_RATE_CONTROL_MAX_BANDWIDTH" ascii
        $s9 = "JOB_OBJECT_NET_RATE_CONTROL_VALID_FLAGS" ascii
        $s10 = ".rdata$.refptr._gnu_exception_handler" ascii
        $s11 = "Partial loss of significance (PLOSS)" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
