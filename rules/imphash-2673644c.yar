rule Sightlines_imphash_2673644c_connectwise
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-2673644c"
        date = "2026-12-04"
        campaign = "imphash-2673644c"
        family = "connectwise"
        hash = "04655f7230284562f582dcf4b5d9fd371bd3d7d28aaa891e90abab39462ffdd3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-2673644c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " !\"#$%%&'()*+,-../0123456789:;<=>?@ABCDEFGHIJKLLMNOPQRSTUVWXY[]_`bdefhjlnprtvz|~" ascii
        $s1 = "  !\"\"##$%%&&'(())**+,,--.//00122334556677899::;<<==>??@@AABCCDDEFFGGHIIJJKLLMMNNOPPQQRSSTTUVVWWXXYZZ" ascii
        $s2 = "}{ywusqonkigfdb`^\\[YVVSRPMLJIGECB@?=;976431/.,+)(&$#! " wide
        $s3 = " \"#%&()+,.0134679:<>?ABDEGHJKMOPRSUVXY]`cfilorux|" wide
        $s4 = "24?69<>BNPREDHKMY_aTVX[]dftsihlnprvw$&($&(|{" wide
        $s5 = "394821E67B}NOT EXCLUDE_BACKSTAGE_SHELLScreenConnect.WindowsBackstageShell.exeFileManagerFiles{80C42F" ascii
        $s6 = "egBDC14EC8E8F2DDA4276A9994A9590EFCSoftware\\Microsoft\\NET Framework Setup\\NDP\\v2.0.50727InstallSOFTWA" ascii
        $s7 = "E1-27A8-4EB1-896F-161D3237D864}NOT EXCLUDE_FILE_MANAGERScreenConnect.WindowsFileManager.exeServiceFi" ascii
        $s8 = "LSID\\[CREDENTIAL_PROVIDER_CLASS_ID][ProductName] Credential Providerreg484EC307914B152DDA21A85E972FF" ascii
        $s9 = "E69CE5D835D523FB365C82C36B[URL_SCHEME]\\shell\\open\\command\"[INSTALLLOCATION]ScreenConnect.WindowsClie" ascii
        $s10 = "TNetFramework40ClientCustomActionLibraryWixCAMainFiles{E0EF5F66-7B92-40DE-8B20-EB91E1C859BB}INSTALLL" ascii
        $s11 = "lCredentialProviderFilesX86_64{595C1B10-5F3C-42F7-B006-5D9C44DEC4FF}NOT EXCLUDE_CREDENTIAL_PROVIDER " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 29985904 and 4 of them
}
