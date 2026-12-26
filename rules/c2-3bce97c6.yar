rule Sightlines_c2_3bce97c6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-3bce97c6"
        date = "2026-12-07"
        campaign = "c2-3bce97c6"
        family = ""
        hash = "18d50d999f3dbbe9e1ea0f347792ae10c3d96723139239e81554aad9f66c1ec9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-3bce97c6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ".note.android.ident" ascii
        $s1 = ".relro_padding" ascii
        $s2 = ".gnu.version_r" ascii
        $s3 = "__cxa_atexit" ascii
        $s4 = "sigaction" ascii
        $s5 = ".gnu.hash" ascii
        $s6 = ".dynamic" ascii
        $s7 = "closedir" ascii
        $s8 = "libdl.so" ascii
        $s9 = "sendmmsg" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 6009800 and 7 of them
}
