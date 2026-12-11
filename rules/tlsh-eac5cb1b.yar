rule Sightlines_tlsh_eac5cb1b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-eac5cb1b"
        date = "2026-12-05"
        campaign = "tlsh-eac5cb1b"
        family = ""
        hash = "0ef38494de4a2622f12ae6899c85c25a81db6c5b1f0759d8f852050ac6fffaa9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-eac5cb1b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon2" ascii
        $s1 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Query" ascii
        $s2 = ">>Widget.Material3.TextInputLayout.FilledBox.ExposedDropdownMenu" ascii
        $s3 = "66RtlOverlay.Widget.AppCompat.PopupMenuItem.SubmenuArrow" ascii
        $s4 = "00RtlOverlay.Widget.AppCompat.Search.DropDown.Text" ascii
        $s5 = "<<Widget.MaterialComponents.TimePicker.Display.TextInputLayout" ascii
        $s6 = ",,res/color-v31/m3_dynamic_hint_foreground.xml" ascii
        $s7 = "GGWidget.MaterialComponents.TextInputLayout.FilledBox.ExposedDropdownMenu" ascii
        $s8 = ";;ThemeOverlay.Material3.ExtendedFloatingActionButton.Surface" ascii
        $s9 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon1" ascii
        $s10 = "@@Widget.Material3.TextInputLayout.OutlinedBox.ExposedDropdownMenu" ascii
        $s11 = "00Widget.AppCompat.Light.ActionBar.TabView.Inverse" ascii
    condition:
        filesize < 6065662 and 12 of them
}
