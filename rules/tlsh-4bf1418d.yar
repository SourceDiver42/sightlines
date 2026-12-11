rule Sightlines_tlsh_4bf1418d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-4bf1418d"
        date = "2026-12-10"
        campaign = "tlsh-4bf1418d"
        family = ""
        hash = "11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-4bf1418d.json"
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
        filesize < 11451758 and 12 of them
}
