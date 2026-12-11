rule Sightlines_rich_header_hash_87251067_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-87251067"
        date = "2026-12-07"
        campaign = "rich_header_hash-87251067"
        family = ""
        hash = "10156be5a9240b1b3870eec881953f6563bdf8403b4760fd9c3c530e7bcfd251"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-87251067.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "DWMAPI.DwmGetGraphicsStreamTransformHint" ascii
        $s1 = "DWMAPI.DwmpDxgiIsThreadDesktopComposited" ascii
        $s2 = "DWMAPI.DwmModifyPreviousDxFrameDuration" ascii
        $s3 = "DWMAPI.DwmpDxUpdateWindowSharedSurface" ascii
        $s4 = "DWMAPI.DwmpUpdateProxyWindowForCapture" ascii
        $s5 = "WinHttpUnregisterProxyChangeNotification" ascii
        $s6 = "DWMAPI.DwmpAllocateSecurityDescriptor" ascii
        $s7 = "DWMAPI.DwmUpdateThumbnailProperties" ascii
        $s8 = "DWMAPI.DwmpDxGetWindowSharedSurface" ascii
        $s9 = "WinHttpRegisterProxyChangeNotification" ascii
        $s10 = "WinHttpSetSecureLegacyServersAppCompat" ascii
        $s11 = "DWMAPI.DwmpGetColorizationParameters" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 7682128 and 12 of them
}
