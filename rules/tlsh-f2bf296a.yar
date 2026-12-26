rule Sightlines_tlsh_f2bf296a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f2bf296a"
        date = "2026-12-24"
        campaign = "tlsh-f2bf296a"
        family = ""
        hash = "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f2bf296a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (x86_64-posix-seh-rev0, Built by MinGW-Builds project) 16.1.0" ascii
        $s1 = "C:/buildroot/x86_64-1610-posix-seh-ucrt-rt_v14-rev0/build/gcc-16.1.0/x86_64-w64-mingw32/libgcc" ascii
        $s2 = "C:\\buildroot\\x86_64-1610-posix-seh-ucrt-rt_v14-rev0\\build\\gcc-16.1.0\\x86_64-w64-mingw32\\libgcc" ascii
        $s3 = ".rdata$.refptr._MINGW_INSTALL_DEBUG_MATHERR" ascii
        $s4 = "GNU C23 16.1.0 -mtune=core2 -march=nocona -g -g -g -O2 -O2 -O2 -fno-ident -fbuilding-libgcc -fno-sta" ascii
        $s5 = "C:/buildroot/src/gcc-16.1.0/libgcc/config/i386\\cygwin.S" ascii
        $s6 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s7 = "C:/buildroot/src/gcc-16.1.0/gcc/config/i386" ascii
        $s8 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s9 = "X86_TUNE_SSE_PARTIAL_REG_FP_CONVERTS_DEPENDENCY" ascii
        $s10 = ".rdata$.refptr.__mingw_initltssuo_force" ascii
        $s11 = ".rdata$.refptr.__mingw_oldexcpt_handler" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
