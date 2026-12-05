rule Sightlines_tlsh_6be15a5c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6be15a5c"
        date = "2026-12-03"
        campaign = "tlsh-6be15a5c"
        family = ""
        hash = "01f5ee4fb48f4aedfaa0bb9840d044b92862029a0246c962e3bd974c14d01d62"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6be15a5c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "==com.huawei.appmarket.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION" ascii
        $s1 = "//android.permission.FOREGROUND_SERVICE_DATA_SYNC" ascii
        $s2 = "77android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" ascii
        $s3 = "++android.permission.REQUEST_INSTALL_PACKAGES" ascii
        $s4 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Icon2" ascii
        $s5 = "&&res/values/public.xml/5d~jqf3u%gen.png" ascii
        $s6 = "**res/values/integers.xml/flb&6x1%c+8s.9.png" ascii
        $s7 = "''res/values/strings.xml/qf8h&cwbhy+8.xml" ascii
        $s8 = "''res/values/strings.xml/k1!z_04t#p#6.xml" ascii
        $s9 = "11RtlOverlay.Widget.AppCompat.Search.DropDown.Query" ascii
        $s10 = "$$AndroidManifest.xml/uq1&@4+ekv8g.xml" ascii
        $s11 = "%%/AndroidManifest.xml/zw8ov~96yzo4.xml" ascii
    condition:
        filesize < 10332280 and 10 of them
}
