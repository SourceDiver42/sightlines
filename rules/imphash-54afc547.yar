rule Sightlines_imphash_54afc547_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-54afc547"
        date = "2026-12-04"
        campaign = "imphash-54afc547"
        family = ""
        hash = "94d530bacef4ef4e3451fe9bdedc4ff79b32ad694c8bcf3fcef29373aa2ca7dc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-54afc547.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (MinGW-W64 x86_64-msvcrt-posix-seh, built by Brecht Sanders, r3) 14.2.0" ascii
        $s1 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s2 = "__deregister_frame_info" ascii
        $s3 = "__register_frame_info" ascii
        $s4 = "libgcc_s_dw2-1.dll" ascii
        $s5 = "@.eh_fram" ascii
        $s6 = "RunNative" ascii
        $s7 = "lstrcatA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 8 of them
}
