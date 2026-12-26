rule Sightlines_tlsh_a5184b56_rathat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-a5184b56"
        date = "2026-12-23"
        campaign = "tlsh-a5184b56"
        family = "rathat"
        hash = "0d745d5b0b638d8da2456de2ef4a3527e4c12111a7c013f70139bdffb268cf92"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-a5184b56.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "CCONFLATED capacity cannot be used with non-default onBufferOverflow" ascii
        $s1 = "(Ljava/security/NoSuchAlgorithmException;" ascii
        $s2 = "+android.settings.MANAGE_UNKNOWN_APP_SOURCES" ascii
        $s3 = "3Ljava/util/concurrent/ConcurrentHashMap$KeySetView;" ascii
        $s4 = "FStep must be greater than Int.MIN_VALUE to avoid overflow on negation." ascii
        $s5 = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'self' 'unsafe-in" ascii
        $s6 = ")android.permission.WRITE_EXTERNAL_STORAGE" ascii
        $s7 = "//cmncmawos/wwwtxridp/yzjlpeths/xkvovjagqtciv.png" ascii
        $s8 = "+Ljava/lang/Thread$UncaughtExceptionHandler;" ascii
        $s9 = "2net.nimbus.note.app.install.SESSION_INSTALL_RESULT" ascii
        $s10 = "4Landroid/content/pm/PackageManager$ResolveInfoFlags;" ascii
        $s11 = "invokeSuspend$suspendConversion0(Lkotlin/jvm/functions/Function1;Lcom/shell/template/core/install/In" ascii
    condition:
        filesize < 39356010 and 12 of them
}
