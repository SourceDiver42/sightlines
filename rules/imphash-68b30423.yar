rule Sightlines_imphash_68b30423_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-68b30423"
        date = "2026-12-23"
        campaign = "imphash-68b30423"
        family = ""
        hash = "24d68ca16b05915a71325fa339216f7342e4731fb069f979bb5390a6c4cf3450"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-68b30423.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "j2d_mlib_ImageConvKernelConvert" ascii
        $s1 = "j2d_mlib_ImageCreateStruct" ascii
        $s2 = "OpenJDK Platform binary" wide
        $s3 = "j2d_mlib_ImageConvMxN" ascii
        $s4 = "\\$ UVWATAUAVAWHcYHLcaLL" ascii
        $s5 = "j2d_mlib_ImageLookUp" ascii
        $s6 = "j2d_mlib_ImageAffine" ascii
        $s7 = "j2d_mlib_ImageDelete" ascii
        $s8 = "380114235959Z0i1" ascii
        $s9 = "mlib_image.dll" ascii
        $s10 = "Full Version" wide
        $s11 = "ig~EvetC`WF" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1057472 and 11 of them
}
