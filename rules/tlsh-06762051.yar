rule Sightlines_tlsh_06762051_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-06762051"
        date = "2026-12-06"
        campaign = "tlsh-06762051"
        family = "mirai"
        hash = "401229ebbb64a258d5db2b67afdbb5f32f0d77e3e3b8a4becb924b5c789ef73d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-06762051.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (GNU) 3.3.2 20031005 (Debian prerelease)" ascii
        $s1 = "/home/firmware/build/temp-armv5l/gcc-core/gcc/config/arm/lib1funcs.asm" ascii
        $s2 = "/home/firmware/build/temp-armv5l/build-gcc/gcc" ascii
        $s3 = "__stdio_mutex_initializer.3929" ascii
        $s4 = "call___do_global_ctors_aux" ascii
        $s5 = "call___do_global_dtors_aux" ascii
        $s6 = "_vfprintf_internal.c" ascii
        $s7 = "Nubila-iot-Malware" ascii
        $s8 = "__errno_location.c" ascii
        $s9 = "GET /%s HTTP/1.0" ascii
        $s10 = "__EH_FRAME_BEGIN__" ascii
        $s11 = "deathstarpowerpc" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
