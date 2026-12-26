rule Sightlines_rich_header_hash_4899e550_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-4899e550"
        date = "2026-12-22"
        campaign = "rich_header_hash-4899e550"
        family = ""
        hash = "541d77917c9784b1b75a4faa5769fa384f2d41229fbbc97efa6aac1be15dc858"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-4899e550.json"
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
        uint16(0) == 0x5A4D and filesize < 8025168 and 12 of them
}
