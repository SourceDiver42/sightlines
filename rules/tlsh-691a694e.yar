rule Sightlines_tlsh_691a694e_silentnet
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-691a694e"
        date = "2026-12-10"
        campaign = "tlsh-691a694e"
        family = "silentnet"
        hash = "2f356268d8e71d541e2675970deb62008a926d742c826ba2bda205f8222a6ff4"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-691a694e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "org/newsclub/net/unix/AFUNIXSocketFactory$URIScheme.classPK" ascii
        $s1 = "com/github/weisj/jsvg/rh/nodes/filter/FeColorMatrix$NoAlphaMatrixRGBFilter.classPK" ascii
        $s2 = "com/github/weisj/jsvg/rh/nodes/filter/FeColorMatrix$AffineRGBImageFilter.classPK" ascii
        $s3 = "com/github/weisj/jsvg/rh/nodes/filter/FeGaussianBlur$MixedQualityConvolveOperation.classPK" ascii
        $s4 = "com/github/weisj/jsvg/rh/nodes/filter/FeColorMatrix$LuminanceToAlphaFilter.classPK" ascii
        $s5 = "org/newsclub/net/unix/AFUNIXSocketImpl$Lenient.classPK" ascii
        $s6 = "org/newsclub/net/unix/AFUNIXSocketFactory$SystemProperty.classPK" ascii
        $s7 = "org/newsclub/net/unix/AFTIPCSocketAddress$AddressType$DebugStringProvider.classPK" ascii
        $s8 = "org/newsclub/net/unix/AFSYSTEMSocketAddress$1.classPK" ascii
        $s9 = "org/newsclub/net/unix/AFUNIXSocketAddress$1.classPK" ascii
        $s10 = "org/newsclub/net/unix/AFUNIXSocket$1.classPK" ascii
        $s11 = "com/github/weisj/jsvg/rh/nodes/text/AbstractGlyphRun$PaintableEmoji.classPK" ascii
    condition:
        filesize < 33202690 and 12 of them
}
