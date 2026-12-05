rule Sightlines_tlsh_31283146_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-31283146"
        date = "2026-12-03"
        campaign = "tlsh-31283146"
        family = ""
        hash = "00d4b135bad5b31649101d3edb7269eea500bb4caa203deacf3fda1c09d19ce1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-31283146.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "((TextAppearance.Compat.Notification.Line2" ascii
        $s1 = "--To use this app, download the latest version." ascii
        $s2 = "33androidx_core_secondary_text_default_material_light" ascii
        $s3 = "''TextAppearance.Compat.Notification.Info" ascii
        $s4 = "((TextAppearance.Compat.Notification.Title" ascii
        $s5 = "))compat_button_padding_horizontal_material" ascii
        $s6 = "''compat_button_padding_vertical_material" ascii
        $s7 = "**notification_small_icon_background_padding" ascii
        $s8 = "''TextAppearance.Compat.Notification.Time" ascii
        $s9 = "((compat_notification_large_icon_max_width" ascii
        $s10 = "''compat_button_inset_horizontal_material" ascii
        $s11 = "))Widget.Compat.NotificationActionContainer" ascii
    condition:
        filesize < 3710112 and 12 of them
}
