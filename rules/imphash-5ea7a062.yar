rule Sightlines_imphash_5ea7a062_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-5ea7a062"
        date = "2026-12-23"
        campaign = "imphash-5ea7a062"
        family = ""
        hash = "0a319816a1a7e40b448bde3e5406c98394709debe8ba03f70e8ce28f99238a94"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-5ea7a062.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "awt_SynthesizeWindowActivation" ascii
        $s1 = "OpenJDK Platform binary" wide
        $s2 = "awt_CreateEmbeddedFrame" ascii
        $s3 = "DSFreeDrawingSurface" ascii
        $s4 = "DSGetDrawingSurface" ascii
        $s5 = "380114235959Z0i1" ascii
        $s6 = "awt_SetBounds" ascii
        $s7 = "DSGetComponent" ascii
        $s8 = "Full Version" wide
        $s9 = "DSUnlockAWT" ascii
        $s10 = "JAWT_GetAWT" ascii
        $s11 = "DSLockAWT" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
