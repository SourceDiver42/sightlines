rule Sightlines_tlsh_86092c88_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-86092c88"
        date = "2026-12-22"
        campaign = "tlsh-86092c88"
        family = ""
        hash = "5356fc50e044f868be825d9f5efc204c838b952b0bcfe1f2e3d8883de7f498ca"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-86092c88.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "-66647c0bb4.001;RSMS;Inter-MediumRegularInter MediumCopyright 2016 The Inter Project Authors (https:" wide
        $s1 = "[io] Calling Platform_SetImeDataFn(): WantVisible: %d, InputPos (%.2f,%.2f)" ascii
        $s2 = "SetShortcutRouting(%s, flags=%04X, owner_id=0x%08X) -> always, no register" ascii
        $s3 = "SetShortcutRouting(%s, flags=%04X, owner_id=0x%08X) -> score %d" ascii
        $s4 = "[nav] NavInitRequest: ApplyResult: NavID 0x%08X in Layer %d Window \"%s\"" ascii
        $s5 = "SetShortcutRouting(%s, flags=%04X, owner_id=0x%08X) -> filtered as potential char input" ascii
        $s6 = "[nav] NavInitRequest: from NavInitWindow(), init_for_nav=%d, window=\"%s\", layer=%d" ascii
        $s7 = "[focus] FocusWindow(\"%s\", UnlessBelowModal): prevented by \"%s\"." ascii
        $s8 = "RomanItalic14ptOptical SizeWeightMediumInterhttps://openfontlicense.orgInter-MediumVersion 4.001;git" wide
        $s9 = "[nav] NavMoveRequest: result NavID 0x%08X in Layer %d Window \"%s\"" ascii
        $s10 = "[selection] %s: Request: SetRange %I64d..%I64d (0x%I64X..0x%I64X) = %d (dir %d)" ascii
        $s11 = "[nav] NavInitRequest: from move, window \"%s\", layer=%d" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6673408 and 12 of them
}
