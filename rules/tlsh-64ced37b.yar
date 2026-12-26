rule Sightlines_tlsh_64ced37b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-64ced37b"
        date = "2026-12-22"
        campaign = "tlsh-64ced37b"
        family = ""
        hash = "209cf3b7a392cb9b8dc52eb8c1ce1aeec8171187819858a4efde8bcd67413157"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-64ced37b.json"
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
        filesize < 3666992 and 12 of them
}
