rule Sightlines_dotnet_typelib_guid_a0fafdbe_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-a0fafdbe"
        date = "2026-12-10"
        campaign = "dotnet_typelib_guid-a0fafdbe"
        family = "agenttesla"
        hash = "8c436b7e9f8af754dd24a41ad0d4904381ebf8adb792e886257894ef3ef9b8aa"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-a0fafdbe.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "System.Windows.Forms.DataGridViewColumnHeadersHeightSizeMode, System.Windows.Forms, Version=4.0.0.0," ascii
        $s1 = "System.Windows.Forms.DataGridViewAutoSizeColumnsMode, System.Windows.Forms, Version=4.0.0.0, Culture" ascii
        $s2 = "System.Windows.Forms.DataGridViewHeaderBorderStyle, System.Windows.Forms, Version=4.0.0.0, Culture=n" ascii
        $s3 = "System.Windows.Forms.DataGridViewCellBorderStyle, System.Windows.Forms, Version=4.0.0.0, Culture=neu" ascii
        $s4 = "System.Windows.Forms.DataGridViewSelectionMode, System.Windows.Forms, Version=4.0.0.0, Culture=neutr" ascii
        $s5 = "U7Guna.UI2.WinForms.Guna2BorderlessForm+AnimateWindowType" ascii
        $s6 = "Guna.UI2.AnimatorNS.IFakeControl.set_BgBmp" ascii
        $s7 = "U&Guna.UI2.WinForms.Enums.ControlBoxType" ascii
        $s8 = "U+Guna.UI2.WinForms.Enums.ProgressBarTextMode" ascii
        $s9 = "Guna.UI2.AnimatorNS.IFakeControl.get_BgBmp" ascii
        $s10 = "U0Guna.UI2.WinForms.Enums.DataGridViewPresetThemes" ascii
        $s11 = "xtFormatNoPrefix = true), this processing is turned off. For example, an input string of \"A & amp;bc" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5663744 and 12 of them
}
