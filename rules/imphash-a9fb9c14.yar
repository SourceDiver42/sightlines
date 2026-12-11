rule Sightlines_imphash_a9fb9c14_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-a9fb9c14"
        date = "2026-12-06"
        campaign = "imphash-a9fb9c14"
        family = ""
        hash = "027cc80eef84900477dedcb5d42b9d169a32f91db7aefbd327c339b559252b08"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-a9fb9c14.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ">.TList`1.Pack[1]$0$Intf<Setup.WizardForm.CustomPages.TArchive>`'@" ascii
        $s1 = ">.TList`1.Pack[0]$0$Intf<Setup.WizardForm.CustomPages.TArchive>`'@" ascii
        $s2 = "C.TList`1.Pack[0]$0$Intf<Setup.WizardForm.CustomPages.TDownloadFile>`'@" ascii
        $s3 = "C.TList`1.Pack[1]$0$Intf<Setup.WizardForm.CustomPages.TDownloadFile>`'@" ascii
        $s4 = "C@TList`1.Pack[0]$ActRec<Setup.WizardForm.CustomPages.TDownloadFile>" ascii
        $s5 = "C@TList`1.Pack[1]$ActRec<Setup.WizardForm.CustomPages.TDownloadFile>" ascii
        $s6 = "9.TList`1.Pack[0]$0$Intf<System.HelpIntfs.THelpViewerNode>`'@" ascii
        $s7 = "9.TList`1.Pack[1]$0$Intf<System.HelpIntfs.THelpViewerNode>`'@" ascii
        $s8 = "2.TList`1.Pack[0]$0$Intf<System.Classes.TPropFixup>`'@" ascii
        $s9 = "2.TList`1.Pack[1]$0$Intf<System.Classes.TPropFixup>`'@" ascii
        $s10 = "I.TList`1.Pack[0]$0$Intf<Compression.SevenZipDLLDecoder.TArchiveFindState>`'@" ascii
        $s11 = "I.TList`1.Pack[1]$0$Intf<Compression.SevenZipDLLDecoder.TArchiveFindState>`'@" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 9128960 and 12 of them
}
