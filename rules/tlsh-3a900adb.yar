rule Sightlines_tlsh_3a900adb_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3a900adb"
        date = "2026-12-07"
        campaign = "tlsh-3a900adb"
        family = ""
        hash = "1aa3417b66d2b520fc271dd7dbd53ace5f890d338cb5c530b1774ddd6d1588ff"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3a900adb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "4android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK" wide
        $s1 = "4androidx.profileinstaller.action.BENCHMARK_OPERATION" wide
        $s2 = "-androidx.work.diagnostics.REQUEST_DIAGNOSTICS" wide
        $s3 = "7android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" wide
        $s4 = "+android.provider.Telephony.WAP_PUSH_DELIVER" wide
        $s5 = "@android.app.action.SCHEDULE_EXACT_ALARM_PERMISSION_STATE_CHANGED" wide
        $s6 = "1android.permission.FOREGROUND_SERVICE_SPECIAL_USE" wide
        $s7 = "0androidx.profileinstaller.action.INSTALL_PROFILE" wide
        $s8 = "<com.google.android.gms.cloudmessaging.FINISHED_AFTER_HANDLED" wide
        $s9 = "-androidx.profileinstaller.action.SAVE_PROFILE" wide
        $s10 = "+android.permission.BIND_QUICK_SETTINGS_TILE" wide
        $s11 = "5android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" wide
    condition:
        filesize < 2359486 and 12 of them
}
