rule Sightlines_tlsh_21588f40_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-21588f40"
        date = "2026-12-23"
        campaign = "tlsh-21588f40"
        family = ""
        hash = "0da5b250d90e7d5c0935a8ede3329a848a8c7bb19efc11b4bb97e2150c659bd3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-21588f40.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Java_jdk_internal_jimage_NativeImageBuffer_getNativeMap" ascii
        $s1 = "Failure, expecting %llu but getting %llu" ascii
        $s2 = ".?AVSharedStringDecompressor@@" ascii
        $s3 = "OpenJDK Platform binary" wide
        $s4 = "JIMAGE_PackageToModule" ascii
        $s5 = ".?AVImageDecompressor@@" ascii
        $s6 = "JIMAGE_ResourceIterator" ascii
        $s7 = ".?AVZipDecompressor@@" ascii
        $s8 = "JIMAGE_FindResource" ascii
        $s9 = ".?AVSwappingEndian@@" ascii
        $s10 = "JIMAGE_GetResource" ascii
        $s11 = ".?AVNativeEndian@@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
