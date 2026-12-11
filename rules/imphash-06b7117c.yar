rule Sightlines_imphash_06b7117c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-06b7117c"
        date = "2026-12-02"
        campaign = "imphash-06b7117c"
        family = ""
        hash = "235f03827c45c8e62b2cd61eb9747fc251a8f9c139253a500f8185e49fdbc8d7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-06b7117c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " \"$&(*,.02468:<>@BDFHJLNPRTVXZ\\^`bdfhjlnprtvxz|~" wide
        $s1 = "spWin32CoreProps->GetStringProperty(TS_PROP_WIN32CORE_AUDIO_PLAYBACK_DEVICE) failed. using default a" ascii
        $s2 = "m_spRendererActivate->SetUnknown( TSMMV_MF_SAMPLEGRABBERSINK_DXMANAGER ) failed.  Non-Fatal" ascii
        $s3 = "spAttributes->SetUINT32( CODECAPI_AVLowLatencyMode ) failed.  Non-Fatal." ascii
        $s4 = "GetBSTRPropertyInternal(TS_PROP_WIN32CORE_AUDIO_PLAYBACK_DEVICE) failed!" ascii
        $s5 = "SetIUnknownWin32Property(TS_PROP_WIN32CORE_TASKBAR_INTERFACE) NULL failed" ascii
        $s6 = "SetStringProperty(TS_PROP_WIN32CORE_AUDIO_PLAYBACK_DEVICE) failed!" ascii
        $s7 = "pPartialTopology->SetUINT32( MF_TOPOLOGY_DXVA_MODE, MFTOPOLOGY_DXVA_FULL ) failed" ascii
        $s8 = "GetVBOOLPropertyInternal(TS_PROP_WIN32CORE_DISABLE_TOUCH_REMOTING) failed!" ascii
        $s9 = "SetVBOOLWin32Property(TS_PROP_CORE_DISABLE_FULLSCREEN_HOTKEY) failed!" ascii
        $s10 = "ContinueProcessingCallback() for case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: GetResponseStatusCo" wide
        $s11 = "GetVBOOLPropertyInternal(TS_PROP_WIN32CORE_BBAR_SHOW_QUALITY_BTN) failed!" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 14510080 and 12 of them
}
