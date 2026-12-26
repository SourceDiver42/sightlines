rule Sightlines_tlsh_c618f7d5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c618f7d5"
        date = "2026-12-10"
        campaign = "tlsh-c618f7d5"
        family = ""
        hash = "177a52c92502c79bab7ea11263962c00c189744f1aa2feb6346b4f240e67fa48"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c618f7d5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon2" ascii
        $s1 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Query" ascii
        $s2 = "66RtlOverlay.Widget.AppCompat.PopupMenuItem.SubmenuArrow" ascii
        $s3 = "00RtlOverlay.Widget.AppCompat.Search.DropDown.Text" ascii
        $s4 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon1" ascii
        $s5 = "[[Zur Nutzung von %1$s sind Google Play-Dienste erforderlich, die gerade aktualisiert werden." ascii
        $s6 = "TUAplikacija %1$s ne deluje brez storitev Google Play, ki jih va" ascii
        $s7 = "00Widget.AppCompat.Light.ActionBar.TabView.Inverse" ascii
        $s8 = "22RtlUnderlay.Widget.AppCompat.ActionButton.Overflow" ascii
        $s9 = "22RtlOverlay.Widget.AppCompat.PopupMenuItem.Shortcut" ascii
        $s10 = "WWI-%1$s ngeke ize iqalise ngaphandle kwamasevisi we-Google Play, okwamanje abuyekezwayo." ascii
        $s11 = "..RtlOverlay.Widget.AppCompat.SearchView.MagIcon" ascii
    condition:
        filesize < 9588188 and 10 of them
}
