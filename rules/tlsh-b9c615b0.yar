rule Sightlines_tlsh_b9c615b0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b9c615b0"
        date = "2026-12-08"
        campaign = "tlsh-b9c615b0"
        family = ""
        hash = "10bb79310da8592fee743cd95b78f36dfac6753a43e223457f0060850dccd89e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b9c615b0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "::res/drawable-xxxhdpi/abc_btn_switch_to_on_mtrl_00012.9.png" ascii
        $s1 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon2" ascii
        $s2 = "::res/drawable-xxxhdpi/abc_btn_switch_to_on_mtrl_00001.9.png" ascii
        $s3 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Query" ascii
        $s4 = ">>Widget.Material3.TextInputLayout.FilledBox.ExposedDropdownMenu" ascii
        $s5 = "66RtlOverlay.Widget.AppCompat.PopupMenuItem.SubmenuArrow" ascii
        $s6 = "00RtlOverlay.Widget.AppCompat.Search.DropDown.Text" ascii
        $s7 = "<<Widget.MaterialComponents.TimePicker.Display.TextInputLayout" ascii
        $s8 = ",,res/color-v31/m3_dynamic_hint_foreground.xml" ascii
        $s9 = "GGWidget.MaterialComponents.TextInputLayout.FilledBox.ExposedDropdownMenu" ascii
        $s10 = ";;ThemeOverlay.Material3.ExtendedFloatingActionButton.Surface" ascii
        $s11 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon1" ascii
    condition:
        filesize < 15356698 and 12 of them
}
