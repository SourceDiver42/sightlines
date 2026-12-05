rule Sightlines_rich_header_hash_647f1f0b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-647f1f0b"
        date = "2026-11-29"
        campaign = "rich_header_hash-647f1f0b"
        family = ""
        hash = "1991d1d22391d34190659f78945e964dec853cd373b070d9b66775269f94b677"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-647f1f0b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "?GetProcessName@BeaconClient@@SAAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ" ascii
        $s1 = "?set_common_param_getters@BeaconClient@@SAXAEBV?$map@V?$basic_string@DU?$char_traits@D@std@@V?$alloc" ascii
        $s2 = "?Report@BeaconClient@@SAXAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@AEBV?$map@" ascii
        $s3 = "?BeaconDeviceId@BeaconClient@@SAAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ" ascii
        $s4 = "?set_common_params@BeaconClient@@SAXAEBV?$map@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@" ascii
        $s5 = "?BeaconSessionId@BeaconClient@@SAAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@XZ" ascii
        $s6 = "?common_param_getters@BeaconClient@@SAAEBV?$map@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@" ascii
        $s7 = "?common_params@BeaconClient@@SAAEBV?$map@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@st" ascii
        $s8 = "?BeaconDeviceIdForce@BeaconClient@@SA?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@" ascii
        $s9 = "?PrepareParams@BeaconClient@@KA?AV?$map@V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std" ascii
        $s10 = "?s_processName@BeaconClient@@0V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@A" ascii
        $s11 = "?s_deviceId@BeaconClient@@0V?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@A" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 4385872 and 12 of them
}
