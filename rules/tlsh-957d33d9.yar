rule Sightlines_tlsh_957d33d9_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-957d33d9"
        date = "2026-12-25"
        campaign = "tlsh-957d33d9"
        family = ""
        hash = "1c98383fa37d5169bfe07913fe67609948df7de28eb90d05df008929dc1d4e62"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-957d33d9.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "lambda_0>@?0??acquireGpuCompositionSurface@2345@QEAA_NAEAUGpuCompositionSurface@2345@AEAV?$basic_str" ascii
        $s1 = "GPU-composed frames are not supported with RDP_CLIENT_HIDDEN_GPU_NV12=0" wide
        $s2 = ".?AV?$_Func_impl_no_alloc@V<lambda_11>@?0??HiddenDesktopStreamStart@@9@XV?$basic_string_view@DU?$cha" ascii
        $s3 = ".?AV?$_Func_impl_no_alloc@V<lambda_8>@?0??HiddenDesktopStreamStart@@9@_NPEBDPEBD_K@std@@" ascii
        $s4 = ".?AV<lambda_0>@?0??scheduleChromiumHistoryMarkerCleanup@shell@rdp@@YAXW4ChromiumBrowser@23@Vpath@fil" ascii
        $s5 = ".?AV<lambda_4>@?0??scheduleRemovalAfterExit@FirefoxProfileManager@shell@rdp@@QEBAXAEBUFirefoxProfile" ascii
        $s6 = ".?AV?$_Func_impl_no_alloc@V<lambda_0>@?0??scheduleChromiumHistoryMarkerCleanup@shell@rdp@@YAXW4Chrom" ascii
        $s7 = ".?AV?$_Func_impl_no_alloc@V<lambda_7>@?0??HiddenDesktopStreamStart@@9@_NPEBE_K_K_N@std@@" ascii
        $s8 = ".?AV?$_Func_impl_no_alloc@V<lambda_9>@?0??HiddenDesktopStreamStart@@9@IPEBE_K@std@@" ascii
        $s9 = ".?AV?$_Func_impl_no_alloc@V<lambda_4>@?0??HiddenDesktopStreamStart@@9@UHiddenCursorSnapshot@windows@" ascii
        $s10 = "iumBrowser@34@QEAXKW4ChromiumProfileMode@34@Vpath@filesystem@std@@V?$basic_string@_WU?$char_traits@_" ascii
        $s11 = ".?AUtype@?$abi@U?$TypedEventHandler@UDirect3D11CaptureFramePool@Capture@Graphics@Windows@winrt@@UIIn" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8421376 and 12 of them
}
