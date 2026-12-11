rule Sightlines_tlsh_95b306f0_rustystealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-95b306f0"
        date = "2026-12-10"
        campaign = "tlsh-95b306f0"
        family = "rustystealer"
        hash = "07990e09d523e059a25b3cab63025286140ea08faa458d2c1fdf29ad443d66bd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-95b306f0.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "echo-offline-shutdown.mixins.jsonPK" ascii
        $s1 = "echo-offline-shutdown.mixins.json-" ascii
        $s2 = "dev/jadyen/drm/echo/loader/PK" ascii
        $s3 = "dev/jadyen/drm/echo/PK" ascii
        $s4 = ">GSjfzfnjz^jzfjc~nUnv" ascii
        $s5 = "fabric.mod.jsonPK" ascii
        $s6 = "echonative.dllPK" ascii
        $s7 = "dev/jadyen/drm/PK" ascii
        $s8 = "W\\-'dxj?VSC?z:Q" ascii
        $s9 = "u4=YUbx3U+~qgD}" ascii
        $s10 = "8.x39dp7AUI_/q" ascii
        $s11 = "Cxe:--.(aCOg:Hc" ascii
    condition:
        filesize < 20777382 and 12 of them
}
