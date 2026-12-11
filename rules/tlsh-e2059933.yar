rule Sightlines_tlsh_e2059933_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e2059933"
        date = "2026-12-06"
        campaign = "tlsh-e2059933"
        family = ""
        hash = "69b2f03211ea1215be3fc11770b2187037d5db065021be886f5f4738aac3de15"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e2059933.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "UPDATE cookies SET encrypted_value=? WHERE rowid=?" ascii
        $s1 = "SELECT rowid, host_key, name, encrypted_value FROM cookies" ascii
        $s2 = "UPDATE token_service SET encrypted_token=?, binding_key=? WHERE rowid=?" ascii
        $s3 = "UPDATE token_service SET encrypted_token=? WHERE rowid=?" ascii
        $s4 = "user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);" ascii
        $s5 = "SELECT rowid, encrypted_token, binding_key FROM token_service" ascii
        $s6 = "user_pref(\"widget.windows.window_occlusion_tracking_display_state.enabled\", false);" ascii
        $s7 = "s=CalculateNativeWinOcclusion,EnableChromeRefreshTokenBinding,EnableBoundSessionCredentials,DeviceBo" wide
        $s8 = "user_pref(\"widget.windows.window_occlusion_tracking.enabled\", false);" ascii
        $s9 = "SELECT value FROM meta WHERE key = 'version'" ascii
        $s10 = ".?AV?$_Func_base@HPEBDAEBV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@std@@" ascii
        $s11 = ".?AV?$_Ref_count_obj2@U_Dir_enum_impl@filesystem@std@@@std@@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2306048 and 12 of them
}
