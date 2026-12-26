rule Sightlines_tlsh_baccfbb6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-baccfbb6"
        date = "2026-12-11"
        campaign = "tlsh-baccfbb6"
        family = ""
        hash = "621ed067e8214758b584df19b7f9726559d32af16267e6217f878d0b96378a29"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-baccfbb6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/System/Library/Frameworks/CloudKit.framework/Versions/A/CloudKit" ascii
        $s1 = "Y{\"id\":1,\"method\":\"Page.setDownloadBehavior\",\"params\":{\"behavior\":\"allow\",\"downloadPath\":\"" ascii
        $s2 = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit" ascii
        $s3 = "\\{\"id\":1,\"method\":\"Browser.setDownloadBehavior\",\"params\":{\"behavior\":\"allow\",\"downloadPath\":\"" ascii
        $s4 = "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics" ascii
        $s5 = "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore" ascii
        $s6 = "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation" ascii
        $s7 = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation" ascii
        $s8 = "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText" ascii
        $s9 = "n limit (e.g. symlink loop)stale network file handleinvalid input parameterinvalid datatimed outwrit" ascii
        $s10 = "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage" ascii
        $s11 = "invalid stack size...failed to write the buffered datamust specify at least one of read, write, or a" ascii
    condition:
        filesize < 4121888 and 10 of them
}
