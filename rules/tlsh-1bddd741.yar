rule Sightlines_tlsh_1bddd741_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1bddd741"
        date = "2026-12-10"
        campaign = "tlsh-1bddd741"
        family = ""
        hash = "1efccb426c08a1e63abbe9f0af6b64be1bfeb166b13338a10d485689663c9479"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1bddd741.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "N*struct { F uintptr; X0 *ByPMwkuiW.WnBiabd; X1 chan<- ByPMwkuiW.f35F72EsH3EA }" ascii
        $s1 = "@*struct { F uintptr; X0 lzaGOtdg.G6YIvE; X1 *pkFTkaly.GVhLgpcZ }" ascii
        $s2 = "F*interface { Network() k5nOTt.BiBwtD58Dk; PollFD() *k5nOTt.CUZzQIlba }" ascii
        $s3 = "C*struct { F uintptr; X0 *pkFTkaly.GVhLgpcZ; X1 *ByPMwkuiW.WnBiabd }" ascii
        $s4 = "+SIGUSR1: user-defined signal 1SIGUSR2: user-defined signal 2SIGVTALRM: virtual alarm clockSIGPROF: " ascii
        $s5 = "(*func(lzaGOtdg.Fpnsv_c0L) (int64, error)" ascii
        $s6 = "$Id: UPX 4.24 Copyright (C) 1996-2024 the UPX Team. All Rights Reserved. $" ascii
        $s7 = "]*struct { F uintptr; X0 *fUaALtz0u9R.H_LaXyunb; X1 uintptr; X2 *abi.Type; X3 unsafe.Pointer }" ascii
        $s8 = "SIGHUP: terminal line hangupSIGWINCH: window size changecomparing uncomparable type /gc/heap/frees-b" ascii
        $s9 = "decommitdumping heapchan receivelfstack.pushbad flushGentimer_deletebad recoveryGOTRACEBACK=bad g st" ascii
        $s10 = "al 64LINUX_2.6interfacebad prunenewosprocctxt != 0atomicor8traceback&" ascii
        $s11 = "K*struct { F uintptr; X0 *int64; X1 *error; X2 *bool; X3 *k5nOTt.CUZzQIlba }" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 41935118 and 7 of them
}
