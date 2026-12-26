rule Sightlines_tlsh_388b65fd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-388b65fd"
        date = "2026-12-24"
        campaign = "tlsh-388b65fd"
        family = ""
        hash = "08e23a70c073162810f6c931240d4b2f1b7ed31d0f40105eb6adb412416b6725"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-388b65fd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "44androidx.profileinstaller.action.BENCHMARK_OPERATION" ascii
        $s1 = "//android.permission.FOREGROUND_SERVICE_DATA_SYNC" ascii
        $s2 = "55android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED" ascii
        $s3 = "11android.permission.FOREGROUND_SERVICE_SPECIAL_USE" ascii
        $s4 = "++android.permission.REQUEST_INSTALL_PACKAGES" ascii
        $s5 = "00androidx.profileinstaller.action.INSTALL_PROFILE" ascii
        $s6 = "''res/values/strings.xml/@rjo8+27h4&7.png" ascii
        $s7 = "--androidx.profileinstaller.action.SAVE_PROFILE" ascii
        $s8 = "&&res/values/public.xml/5d~jqf3u%gen.png" ascii
        $s9 = "$$AndroidManifest.xml/aw2u283-pr57.jpg" ascii
        $s10 = "((res/values/integers.xml/im9=_zi@ydbq.png" ascii
        $s11 = "''android.permission.SCHEDULE_EXACT_ALARM" ascii
    condition:
        filesize < 6461008 and 4 of them
}
