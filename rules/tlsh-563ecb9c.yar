rule Sightlines_tlsh_563ecb9c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-563ecb9c"
        date = "2026-12-22"
        campaign = "tlsh-563ecb9c"
        family = ""
        hash = "16d2a3dbcca304c56566b339a78462d507b0e2a8b047c172df1363df6bdf4f7e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-563ecb9c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "44androidx.profileinstaller.action.BENCHMARK_OPERATION" ascii
        $s1 = "//android.permission.FOREGROUND_SERVICE_DATA_SYNC" ascii
        $s2 = "''/AndroidManifest.xml/o07!7eph@@63.9.png" ascii
        $s3 = "55android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED" ascii
        $s4 = "&&res/values/public.xml/8#2g4%d_6&w9.png" ascii
        $s5 = "11android.permission.FOREGROUND_SERVICE_SPECIAL_USE" ascii
        $s6 = "++android.permission.REQUEST_INSTALL_PACKAGES" ascii
        $s7 = "00androidx.profileinstaller.action.INSTALL_PROFILE" ascii
        $s8 = "&&res/values/colors.xml/1i0khgz@3$zv.png" ascii
        $s9 = "--androidx.profileinstaller.action.SAVE_PROFILE" ascii
        $s10 = "%%/AndroidManifest.xml/@rjo8+27h4&7.xml" ascii
        $s11 = "%%res/values/ids.xml/$++&t3f~2=x#.9.png" ascii
    condition:
        filesize < 3659066 and 12 of them
}
